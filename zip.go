// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 The ipswfetch contributors

package main

import (
	"compress/flate"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
)

// This file implements a minimal remote ZIP reader in the spirit of
// partialZipBrowser (https://github.com/tihmstar/partialZipBrowser) and
// libfragmentzip: only the end-of-central-directory record and the central
// directory are fetched initially, then individual entries are pulled down
// with HTTP Range requests. It is an independent implementation in Go using
// only the standard library; no source from partialZipBrowser or
// libfragmentzip is included. See NOTICE.

const (
	sigEndOfCentralDir      = 0x06054b50
	sigZip64EndOfCentralDir = 0x06064b50
	sigZip64EOCDLocator     = 0x07064b50
	sigCentralDirEntry      = 0x02014b50
	sigLocalFileHeader      = 0x04034b50

	zip64ExtraField = 0x0001

	methodStore   = 0
	methodDeflate = 8

	eocdSearchSize = 1 << 17 // 128 KiB; EOCD + max comment is ~64 KiB
)

// ZipEntry describes a single file inside the remote archive.
type ZipEntry struct {
	Name              string
	Method            uint16
	CRC32             uint32
	CompressedSize    uint64
	UncompressedSize  uint64
	LocalHeaderOffset uint64
}

type RemoteZip struct {
	url     string
	client  *http.Client
	size    int64
	Entries []ZipEntry
}

func httpRange(client *http.Client, url string, start, length int64) (io.ReadCloser, error) {
	if length <= 0 {
		length = 1
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, start+length-1))
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("range request failed: %w", err)
	}
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("range request bytes=%d-%d failed with HTTP %d", start, start+length-1, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK {
		// Server ignored the Range header; we'd have to swallow the whole body.
		resp.Body.Close()
		return nil, fmt.Errorf("server does not support HTTP Range requests (refusing to download the whole IPSW)")
	}
	return resp.Body, nil
}

func fetchRange(client *http.Client, url string, start, length int64) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("invalid negative range length %d", length)
	}
	if length == 0 {
		return []byte{}, nil
	}
	body, err := httpRange(client, url, start, length)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	lr := &limitedReader{r: body, n: length}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != length {
		return nil, fmt.Errorf("short read for range bytes=%d-%d: got %d bytes, want %d",
			start, start+length-1, len(data), length)
	}
	return data, nil
}

type limitedReader struct {
	r io.Reader
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// detectSize figures out the total size of the remote file using a
// bytes=-1 range probe and the Content-Range header.
func detectSize(client *http.Client, url string) (int64, error) {
	// First try HEAD.
	req, err := http.NewRequest(http.MethodHead, url, nil)
	if err == nil {
		req.Header.Set("User-Agent", userAgent)
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && resp.ContentLength > 0 {
				return resp.ContentLength, nil
			}
		}
	}

	// Fall back to a 1-byte range probe. A prefix range is more widely
	// supported than a suffix range (bytes=-1).
	req, err = http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Range", "bytes=0-0")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusPartialContent {
		cr := resp.Header.Get("Content-Range") // "bytes 0-0/789"
		if i := strings.LastIndex(cr, "/"); i != -1 {
			var total int64
			if _, err := fmt.Sscanf(cr[i+1:], "%d", &total); err == nil && total > 0 {
				return total, nil
			}
		}
		return 0, fmt.Errorf("could not parse Content-Range header %q", cr)
	}
	if resp.StatusCode == http.StatusOK {
		if resp.ContentLength > 0 {
			// The server sent the whole file; don't consume the body here.
			// We can't do partial reads, so bail out early.
			return 0, fmt.Errorf("server does not support HTTP Range requests")
		}
		return 0, fmt.Errorf("server does not support HTTP Range requests")
	}
	return 0, fmt.Errorf("range probe failed with HTTP %d", resp.StatusCode)
}

// OpenRemoteZip fetches the end-of-central-directory and central directory
// of the given remote ZIP file and returns its entries.
func OpenRemoteZip(url string) (*RemoteZip, error) {
	client := &http.Client{}

	size, err := detectSize(client, url)
	if err != nil {
		return nil, fmt.Errorf("could not determine size of remote file: %w", err)
	}

	tailLen := int64(eocdSearchSize)
	if size < tailLen {
		tailLen = size
	}
	tail, err := fetchRange(client, url, size-tailLen, tailLen)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch end of archive: %w", err)
	}

	eocd := findEOCD(tail)
	if eocd < 0 {
		return nil, fmt.Errorf("end of central directory not found; is this a ZIP file?")
	}

	cdSize := uint64(binary.LittleEndian.Uint32(tail[eocd+12:]))
	cdOffset := uint64(binary.LittleEndian.Uint32(tail[eocd+16:]))
	entriesOnDisk := uint64(binary.LittleEndian.Uint16(tail[eocd+8:]))
	totalEntries := uint64(binary.LittleEndian.Uint16(tail[eocd+10:]))
	_ = entriesOnDisk

	// ZIP64 handling: if any of the 32-bit fields are saturated, parse the
	// ZIP64 EOCD locator + record instead.
	if cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF || totalEntries == 0xFFFF {
		// The ZIP64 locator normally sits immediately before the EOCD record.
		loc := -1
		if eocd >= 20 && binary.LittleEndian.Uint32(tail[eocd-20:]) == sigZip64EOCDLocator {
			loc = eocd - 20
		} else if p := findSignature(tail[:eocd], sigZip64EOCDLocator); p >= 0 && p+20 <= len(tail) {
			loc = p
		}
		if loc < 0 || loc+20 > len(tail) {
			return nil, fmt.Errorf("ZIP64 end of central directory locator not found")
		}
		zip64Offset := binary.LittleEndian.Uint64(tail[loc+8:])
		if zip64Offset > uint64(size) {
			return nil, fmt.Errorf("ZIP64 end of central directory offset %d is past end of archive", zip64Offset)
		}
		z64, err := fetchRange(client, url, int64(zip64Offset), 56)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch ZIP64 end of central directory: %w", err)
		}
		if len(z64) < 56 || binary.LittleEndian.Uint32(z64) != sigZip64EndOfCentralDir {
			return nil, fmt.Errorf("invalid ZIP64 end of central directory signature")
		}
		totalEntries = binary.LittleEndian.Uint64(z64[32:])
		cdSize = binary.LittleEndian.Uint64(z64[40:])
		cdOffset = binary.LittleEndian.Uint64(z64[48:])
	}

	if cdOffset > uint64(size) || cdSize > uint64(size)-cdOffset {
		return nil, fmt.Errorf("central directory (offset %d, size %d) extends past end of archive (%d)",
			cdOffset, cdSize, size)
	}

	cd, err := fetchRange(client, url, int64(cdOffset), int64(cdSize))
	if err != nil {
		return nil, fmt.Errorf("failed to fetch central directory: %w", err)
	}

	entries, err := parseCentralDirectory(cd, totalEntries)
	if err != nil {
		return nil, err
	}

	return &RemoteZip{url: url, client: client, size: size, Entries: entries}, nil
}

func findSignature(buf []byte, sig uint32) int {
	for i := len(buf) - 4; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) == sig {
			return i
		}
	}
	return -1
}

func findEOCD(buf []byte) int {
	for i := len(buf) - 22; i >= 0; i-- {
		if binary.LittleEndian.Uint32(buf[i:]) != sigEndOfCentralDir {
			continue
		}
		commentLen := int(binary.LittleEndian.Uint16(buf[i+20:]))
		if i+22+commentLen == len(buf) {
			return i
		}
	}
	return -1
}

func parseCentralDirectory(cd []byte, expected uint64) ([]ZipEntry, error) {
	var entries []ZipEntry
	off := 0
	for off+46 <= len(cd) {
		sig := binary.LittleEndian.Uint32(cd[off:])
		if sig != sigCentralDirEntry {
			return nil, fmt.Errorf("invalid central directory entry signature 0x%08x at offset %d", sig, off)
		}

		method := binary.LittleEndian.Uint16(cd[off+10:])
		crc := binary.LittleEndian.Uint32(cd[off+16:])
		compSize := uint64(binary.LittleEndian.Uint32(cd[off+20:]))
		uncompSize := uint64(binary.LittleEndian.Uint32(cd[off+24:]))
		nameLen := int(binary.LittleEndian.Uint16(cd[off+28:]))
		extraLen := int(binary.LittleEndian.Uint16(cd[off+30:]))
		commentLen := int(binary.LittleEndian.Uint16(cd[off+32:]))
		localOffset := uint64(binary.LittleEndian.Uint32(cd[off+42:]))

		nameStart := off + 46
		extraStart := nameStart + nameLen
		nextEntry := extraStart + extraLen + commentLen
		if nextEntry > len(cd) {
			return nil, fmt.Errorf("truncated central directory entry at offset %d", off)
		}

		// ZIP64 extra field fills in any fields that were 0xFFFFFFFF, in order:
		// uncompressed size, compressed size, local header offset, disk start.
		needZip64 := uncompSize == 0xFFFFFFFF || compSize == 0xFFFFFFFF || localOffset == 0xFFFFFFFF
		foundZip64 := false
		extra := cd[extraStart : extraStart+extraLen]
		for eoff := 0; eoff+4 <= len(extra); {
			headerID := binary.LittleEndian.Uint16(extra[eoff:])
			dataSize := int(binary.LittleEndian.Uint16(extra[eoff+2:]))
			dataStart := eoff + 4
			if dataStart+dataSize > len(extra) {
				break
			}
			if headerID == zip64ExtraField {
				foundZip64 = true
				need := 0
				if uncompSize == 0xFFFFFFFF {
					need += 8
				}
				if compSize == 0xFFFFFFFF {
					need += 8
				}
				if localOffset == 0xFFFFFFFF {
					need += 8
				}
				if dataStart+need > len(extra) {
					return nil, fmt.Errorf("truncated ZIP64 extra field in central directory entry %q", string(cd[nameStart:extraStart]))
				}
				p := dataStart
				read64 := func() uint64 {
					v := binary.LittleEndian.Uint64(extra[p:])
					p += 8
					return v
				}
				if uncompSize == 0xFFFFFFFF {
					uncompSize = read64()
				}
				if compSize == 0xFFFFFFFF {
					compSize = read64()
				}
				if localOffset == 0xFFFFFFFF {
					localOffset = read64()
				}
				break
			}
			eoff = dataStart + dataSize
		}
		if needZip64 && !foundZip64 {
			return nil, fmt.Errorf("missing ZIP64 extra field in central directory entry %q", string(cd[nameStart:extraStart]))
		}

		entries = append(entries, ZipEntry{
			Name:              string(cd[nameStart:extraStart]),
			Method:            method,
			CRC32:             crc,
			CompressedSize:    compSize,
			UncompressedSize:  uncompSize,
			LocalHeaderOffset: localOffset,
		})
		off = nextEntry
	}
	if uint64(len(entries)) != expected {
		return nil, fmt.Errorf("central directory contains %d entries, expected %d", len(entries), expected)
	}
	return entries, nil
}

// Download streams the given entry to dst, verifying its CRC32.
func (z *RemoteZip) Download(entry ZipEntry, dst io.Writer, progress func(done, total uint64)) error {
	if entry.Method != methodStore && entry.Method != methodDeflate {
		return fmt.Errorf("unsupported compression method %d for %s", entry.Method, entry.Name)
	}
	if entry.CompressedSize == 0 {
		// Nothing to fetch. Only an empty stored entry is valid here; an empty
		// deflate stream is truncated. Still verify the recorded sizes/CRC.
		if entry.Method == methodDeflate {
			return fmt.Errorf("truncated deflate stream for %s", entry.Name)
		}
		if entry.UncompressedSize != 0 {
			return fmt.Errorf("size mismatch for %s (got 0, want %d)", entry.Name, entry.UncompressedSize)
		}
		if entry.CRC32 != 0 {
			return fmt.Errorf("CRC32 mismatch for %s (got 0x00000000, want 0x%08x)", entry.Name, entry.CRC32)
		}
		return nil
	}

	// Local file header: fixed 30 bytes, then variable name/extra.
	head, err := fetchRange(z.client, z.url, int64(entry.LocalHeaderOffset), 30)
	if err != nil {
		return fmt.Errorf("failed to fetch local file header for %s: %w", entry.Name, err)
	}
	if binary.LittleEndian.Uint32(head) != sigLocalFileHeader {
		return fmt.Errorf("invalid local file header signature for %s", entry.Name)
	}
	lNameLen := uint64(binary.LittleEndian.Uint16(head[26:]))
	lExtraLen := uint64(binary.LittleEndian.Uint16(head[28:]))
	dataOffset := entry.LocalHeaderOffset + 30 + lNameLen + lExtraLen

	body, err := httpRange(z.client, z.url, int64(dataOffset), int64(entry.CompressedSize))
	if err != nil {
		return fmt.Errorf("failed to fetch data for %s: %w", entry.Name, err)
	}
	defer body.Close()

	// Never read past the entry's compressed size, even if the server sends
	// more bytes than requested.
	lr := &limitedReader{r: body, n: int64(entry.CompressedSize)}
	pr := &progressReader{r: lr, total: entry.CompressedSize, progress: progress}

	var src io.Reader = pr
	if entry.Method == methodDeflate {
		fr := flate.NewReader(pr)
		defer fr.Close()
		src = fr
	}

	h := crc32.NewIEEE()
	n, err := io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return fmt.Errorf("failed to write %s: %w", entry.Name, err)
	}
	if uint64(n) != entry.UncompressedSize {
		return fmt.Errorf("size mismatch for %s (got %d bytes, want %d)", entry.Name, n, entry.UncompressedSize)
	}
	if got := h.Sum32(); got != entry.CRC32 {
		return fmt.Errorf("CRC32 mismatch for %s (got 0x%08x, want 0x%08x)", entry.Name, got, entry.CRC32)
	}
	return nil
}

type progressReader struct {
	r        io.Reader
	total    uint64
	done     uint64
	progress func(done, total uint64)
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	p.done += uint64(n)
	if p.progress != nil && p.total > 0 {
		p.progress(p.done, p.total)
	}
	return n, err
}
