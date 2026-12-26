package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func buildTestZip(t *testing.T) ([]byte, map[string][]byte) {
	t.Helper()
	files := map[string][]byte{
		"hello.txt":        []byte("hello ipswfetch\n"),
		"Firmware/LLB.bin": bytes.Repeat([]byte("LLB-data-"), 1000),
		"empty.bin":        {},
		"kernelcache":      bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 2048),
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if name == "empty.bin" {
			h.Method = zip.Store
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), files
}

func serveZip(t *testing.T, data []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "test.ipsw", time.Unix(1, 0), bytes.NewReader(data))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRemoteZipDownload(t *testing.T) {
	data, files := buildTestZip(t)
	srv := serveZip(t, data)

	rz, err := OpenRemoteZip(srv.URL)
	if err != nil {
		t.Fatalf("OpenRemoteZip: %v", err)
	}
	if len(rz.Entries) != len(files) {
		t.Fatalf("got %d entries, want %d", len(rz.Entries), len(files))
	}
	for _, entry := range rz.Entries {
		var out bytes.Buffer
		progressCalls := 0
		if err := rz.Download(entry, &out, func(done, total uint64) {
			progressCalls++
			if total == 0 {
				t.Errorf("progress total is zero for %s", entry.Name)
			}
			if done > total {
				t.Errorf("progress done %d > total %d", done, total)
			}
		}); err != nil {
			t.Fatalf("Download(%s): %v", entry.Name, err)
		}
		want := files[entry.Name]
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("content mismatch for %s: got %d bytes, want %d", entry.Name, out.Len(), len(want))
		}
		if len(want) > 0 && progressCalls == 0 {
			t.Errorf("progress callback not called for %s", entry.Name)
		}
	}
}

func TestRemoteZipCRCAndSizeMismatch(t *testing.T) {
	data, _ := buildTestZip(t)
	srv := serveZip(t, data)
	rz, err := OpenRemoteZip(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var entry ZipEntry
	for _, e := range rz.Entries {
		if e.Name == "hello.txt" {
			entry = e
		}
	}

	badCRC := entry
	badCRC.CRC32 ^= 1
	if err := rz.Download(badCRC, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "CRC32") {
		t.Fatalf("expected CRC32 error, got %v", err)
	}

	badSize := entry
	badSize.UncompressedSize++
	if err := rz.Download(badSize, io.Discard, nil); err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("expected size mismatch error, got %v", err)
	}
}

func TestRemoteZipShortRangeRead(t *testing.T) {
	data, _ := buildTestZip(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			return
		}
		// Claim partial content but only send a few bytes.
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(data)-1, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(data[:10])
	}))
	defer srv.Close()

	if _, err := OpenRemoteZip(srv.URL); err == nil || !strings.Contains(err.Error(), "short read") {
		t.Fatalf("expected short read error, got %v", err)
	}
}

func TestRemoteZipNoRangeSupport(t *testing.T) {
	data, _ := buildTestZip(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
			return
		}
		w.Write(data)
	}))
	defer srv.Close()

	if _, err := OpenRemoteZip(srv.URL); err == nil || !strings.Contains(err.Error(), "Range") {
		t.Fatalf("expected range unsupported error, got %v", err)
	}
}

func buildZip64(t *testing.T) ([]byte, []byte) {
	t.Helper()
	name := []byte("z64.txt")
	data := []byte("zip64 data")
	crc := crc32.ChecksumIEEE(data)

	var buf bytes.Buffer
	w16 := func(v uint16) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	w32 := func(v uint32) { _ = binary.Write(&buf, binary.LittleEndian, v) }
	w64 := func(v uint64) { _ = binary.Write(&buf, binary.LittleEndian, v) }

	// Local file header.
	w32(sigLocalFileHeader)
	w16(45)
	w16(0)
	w16(methodStore)
	w16(0)
	w16(0)
	w32(crc)
	w32(uint32(len(data)))
	w32(uint32(len(data)))
	w16(uint16(len(name)))
	w16(0)
	buf.Write(name)
	buf.Write(data)

	cdOffset := buf.Len()
	// Central directory entry with ZIP64 extra field.
	w32(sigCentralDirEntry)
	w16(45)
	w16(45)
	w16(0)
	w16(methodStore)
	w16(0)
	w16(0)
	w32(crc)
	w32(0xFFFFFFFF)
	w32(0xFFFFFFFF)
	w16(uint16(len(name)))
	w16(4 + 24)
	w16(0)
	w16(0)
	w16(0)
	w32(0)
	w32(0xFFFFFFFF)
	buf.Write(name)
	w16(zip64ExtraField)
	w16(24)
	w64(uint64(len(data)))
	w64(uint64(len(data)))
	w64(0)
	cdSize := buf.Len() - cdOffset

	z64Offset := uint64(buf.Len())
	// ZIP64 end of central directory record.
	w32(sigZip64EndOfCentralDir)
	w64(44)
	w16(45)
	w16(45)
	w32(0)
	w32(0)
	w64(1)
	w64(1)
	w64(uint64(cdSize))
	w64(uint64(cdOffset))
	// ZIP64 EOCD locator.
	w32(sigZip64EOCDLocator)
	w32(0)
	w64(z64Offset)
	w32(1)
	// Classic EOCD with saturated fields.
	w32(sigEndOfCentralDir)
	w16(0)
	w16(0)
	w16(0xFFFF)
	w16(0xFFFF)
	w32(0xFFFFFFFF)
	w32(0xFFFFFFFF)
	w16(0)
	return buf.Bytes(), data
}

func TestRemoteZip64(t *testing.T) {
	data, want := buildZip64(t)
	srv := serveZip(t, data)
	rz, err := OpenRemoteZip(srv.URL)
	if err != nil {
		t.Fatalf("OpenRemoteZip: %v", err)
	}
	if len(rz.Entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(rz.Entries))
	}
	var out bytes.Buffer
	if err := rz.Download(rz.Entries[0], &out, nil); err != nil {
		t.Fatalf("Download: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Errorf("content = %q, want %q", out.Bytes(), want)
	}
}

func TestParseCentralDirectoryMissingZip64Extra(t *testing.T) {
	cd := make([]byte, 0, 64)
	w16 := func(v uint16) { b := make([]byte, 2); binary.LittleEndian.PutUint16(b, v); cd = append(cd, b...) }
	w32 := func(v uint32) { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); cd = append(cd, b...) }
	name := []byte("a.txt")
	w32(sigCentralDirEntry)
	w16(45)
	w16(45)
	w16(0)
	w16(methodStore)
	w16(0)
	w16(0)
	w32(0)
	w32(0xFFFFFFFF)
	w32(uint32(len(name)))
	w16(uint16(len(name)))
	w16(0)
	w16(0)
	w16(0)
	w16(0)
	w32(0)
	w32(0)
	cd = append(cd, name...)
	if _, err := parseCentralDirectory(cd, 1); err == nil || !strings.Contains(err.Error(), "ZIP64") {
		t.Fatalf("expected missing ZIP64 extra error, got %v", err)
	}
}

func TestSelectIdentitiesVariants(t *testing.T) {
	ident := func(class, variant string) interface{} {
		return map[string]interface{}{
			"Info": map[string]interface{}{
				"DeviceClass": class,
				"Variant":     variant,
			},
		}
	}
	ids := []interface{}{
		ident("d101ap", "Customer Erase Install (IPSW)"),
		ident("d101ap", "Customer Upgrade Install (IPSW)"),
		ident("d20ap", "Customer Upgrade Install (IPSW)"),
	}

	all := selectIdentities(ids, "D101AP", nil)
	if len(all) != 2 {
		t.Fatalf("all variants: got %d, want 2", len(all))
	}
	if got := identityVariant(all[0]); !strings.Contains(got, "Upgrade") {
		t.Errorf("Upgrade variant should be ordered first, got %q", got)
	}
	if got := identityVariant(all[1]); !strings.Contains(got, "Erase") {
		t.Errorf("second variant = %q, want Erase", got)
	}

	erase := selectIdentities(ids, "d101", []string{"erase"})
	if len(erase) != 1 || !strings.Contains(identityVariant(erase[0]), "Erase") {
		t.Fatalf("erase filter = %+v", erase)
	}
	upgrade := selectIdentities(ids, "D101AP", []string{"Upgrade Install"})
	if len(upgrade) != 1 || !strings.Contains(identityVariant(upgrade[0]), "Upgrade") {
		t.Fatalf("upgrade filter = %+v", upgrade)
	}
	if got := selectIdentities(ids, "D101AP", []string{"nonexistent"}); len(got) != 0 {
		t.Errorf("non-matching variant filter returned %d identities", len(got))
	}
	if got := selectIdentities(ids, "D101AP", []string{"all"}); len(got) != 2 {
		t.Errorf("-variant all returned %d identities, want 2", len(got))
	}
}

func TestUniqueOutputPath(t *testing.T) {
	seen := map[string]bool{}
	avail := func(p string) bool { return !seen[p] }
	first := uniqueOutputPath("/out", "Firmware/dfu/foo.bin", avail)
	if first != "/out/Firmware_dfu_foo.bin" {
		t.Fatalf("first = %q", first)
	}
	seen[first] = true
	second := uniqueOutputPath("/out", "Firmware/dfu/foo.bin", avail)
	if second == first || !strings.HasPrefix(second, "/out/Firmware_dfu_foo-") {
		t.Fatalf("second = %q", second)
	}
}

func TestParseKeyWikitext(t *testing.T) {
	text := `{{lowercase}}
{{keys
 | Version             = 15.4 [[Release Candidate|RC]] and 15.4
 | Build               = 19E241
 | Device              = iPhone9,3
 | Codename            = {{date|2022|03|14}}
 | DownloadURL         = [https://example.com/iPhone.ipsw download]
 | iBSS                = iBSS.d10.RELEASE.im4p
 | iBSSIV              = 00112233445566778899aabbccddeeff
 | iBSSKey             = ffeeddccbbaa99887766554433221100
}}`
	page := parseKeyWikitext(text)
	if got := page["Version"]; got != "15.4 [[Release Candidate|RC]] and 15.4" {
		t.Errorf("Version = %q", got)
	}
	if got := page["Build"]; got != "19E241" {
		t.Errorf("Build = %q", got)
	}
	if got := page["Device"]; got != "iPhone9,3" {
		t.Errorf("Device = %q", got)
	}
	if got := page["Codename"]; got != "{{date|2022|03|14}}" {
		t.Errorf("Codename = %q", got)
	}
	if got := extractURL(page["DownloadURL"]); got != "https://example.com/iPhone.ipsw" {
		t.Errorf("DownloadURL = %q", got)
	}
	if got := page["iBSSIV"]; got != "00112233445566778899aabbccddeeff" {
		t.Errorf("iBSSIV = %q", got)
	}
}

func TestKeysForTag(t *testing.T) {
	page := map[string]string{
		"Version":        "15.4",
		"OS":             "018-27250-312",
		"OSIV":           "unknown",
		"OSKey":          "aabbccdd",
		"iBSS":           "iBSS.d10.RELEASE.im4p",
		"iBSSIV":         "00112233",
		"iBSSKey":        "aabbccdd",
		"iBSSKBAG":       "n/a",
		"RestoreRamdisk": "018-27120-343",
		"SEPFirmware":    "sep-firmware.d101.RELEASE.im4p",
		"SEPFirmwareIV":  "not encrypted",
		"SEPFirmwareKey": "not encrypted",
	}

	osKeys := keysForTag(page, "rootfs")
	if osKeys == nil {
		t.Fatal("rootfs alias not found")
	}
	if osKeys.Filename != "018-27250-312.dmg" {
		t.Errorf("rootfs filename = %q", osKeys.Filename)
	}
	if osKeys.IV != "" || osKeys.Key != "aabbccdd" || osKeys.KBAG != "" {
		t.Errorf("rootfs keys = %+v", osKeys)
	}

	ibss := keysForTag(page, "iBSS")
	if ibss == nil || ibss.IV != "00112233" || ibss.Key != "aabbccdd" {
		t.Fatalf("iBSS keys = %+v", ibss)
	}
	if ibss.KBAG != "00112233aabbccdd" {
		t.Errorf("iBSS KBAG = %q", ibss.KBAG)
	}

	sep := keysForTag(page, "SEP")
	if sep == nil || sep.IV != "" || sep.Key != "" {
		t.Errorf("SEP keys = %+v", sep)
	}

	rd := keysForTag(page, "RestoreRamDisk")
	if rd == nil || rd.Filename != "018-27120-343.dmg" {
		t.Errorf("RestoreRamDisk = %+v", rd)
	}
}

func TestBoardconfigMatch(t *testing.T) {
	cases := []struct {
		path, board string
		want        bool
	}{
		{"Firmware/dfu/iBSS.d10.RELEASE.im4p", "d10", true},
		{"Firmware/dfu/iBSS.d10.RELEASE.im4p", "d10ap", true},
		{"Firmware/all_flash/DeviceTree.d101ap.im4p", "D101AP", true},
		{"Firmware/all_flash/sep-firmware.d101.RELEASE.im4p", "D101AP", true},
		{"Firmware/all_flash/DeviceTree.d101ap.im4p", "d10", false},
		{"Firmware/all_flash/DeviceTree.n82ap.img3", "m68ap", false},
		{"Firmware/all_flash/DeviceTree.n82ap.img3", "N82AP", true},
		{"Firmware/all_flash/DeviceTree.n82ap.img3", "n82", true},
		{"kernelcache.release.iphone9", "d101ap", true},
		{"kernelcache.release.n71", "N71AP", true},
		{"kernelcache.release.n71m", "N71AP", false},
		{"kernelcache.release.s5l8900x", "N82AP", true},
		{"018-3783-2.dmg", "n82ap", false},
	}
	for _, tc := range cases {
		if got := boardconfigMatch(tc.path, tc.board); got != tc.want {
			t.Errorf("boardconfigMatch(%q, %q) = %v, want %v", tc.path, tc.board, got, tc.want)
		}
	}
}

func TestFilterEntriesByBoard(t *testing.T) {
	entries := []ZipEntry{
		{Name: "Firmware/dfu/iBSS.m68ap.RELEASE.dfu"},
		{Name: "Firmware/dfu/iBSS.n82ap.RELEASE.dfu"},
		{Name: "018-3783-2.dmg"},
		{Name: "applelogo.s5l8900x.img3"},
	}
	got := filterEntriesByBoard(entries, "m68ap")
	if len(got) != 1 || got[0].Name != "Firmware/dfu/iBSS.m68ap.RELEASE.dfu" {
		t.Errorf("filtered = %v", got)
	}
	generic := filterEntriesByBoard(entries[2:], "m68ap")
	if len(generic) != 2 {
		t.Errorf("board-agnostic entries should be kept, got %v", generic)
	}

	if got := filterEntriesByBoard(entries[:2], "d101ap"); len(got) != 0 {
		t.Errorf("expected no matches for d101ap, got %v", got)
	}
}

func TestRequestedComponents(t *testing.T) {
	comps := requestedComponents([]string{"rootfs", "OS", "LLB", "llb", "restore ram disk"})
	if len(comps) != 3 {
		t.Fatalf("got %d components: %+v", len(comps), comps)
	}
	if comps[0].name != "rootfs" || comps[1].name != "LLB" {
		t.Errorf("unexpected components: %+v", comps)
	}
	if !comps[1].match("LLB.d10.RELEASE.im4p") {
		t.Error("LLB should match its filename")
	}
	if comps[1].match("Firmware/other/NotLLB.bin") {
		t.Error("LLB should not match a filename merely containing llb")
	}
}

func TestDeriveZipTagsSkipsNoise(t *testing.T) {
	entries := []ZipEntry{
		{Name: "Restore.plist"},
		{Name: "manifest.mbdb"},
		{Name: "Info.plist"},
		{Name: "Firmware/dfu/iBSS.m68ap.RELEASE.dfu"},
		{Name: "Firmware/all_flash/DeviceTree.m68ap.img3"},
		{Name: "kernelcache.release.s5l8900x"},
	}
	got := deriveZipTags(entries)
	want := []string{"DeviceTree", "KernelCache", "iBSS"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("deriveZipTags = %v, want %v", got, want)
	}
}

func TestWikiResolvingTagsExcludesMeta(t *testing.T) {
	entries := []ZipEntry{
		{Name: "DeviceTree.n71ap.im4p"},
		{Name: "RestoreRamdisk.dmg"},
	}
	page := map[string]string{
		"Version":    "9.3.5",
		"Device":     "iPhone8,1",
		"Model":      "N71AP",
		"Model2":     "N71mAP",
		"DeviceTree": "DeviceTree.n71ap.im4p",
		"RootFS":     "RestoreRamdisk.dmg",
	}
	tags := wikiResolvingTags(page, entries)
	for _, tag := range tags {
		if strings.EqualFold(tag, "Model") || strings.EqualFold(tag, "Model2") {
			t.Errorf("metadata tag %q listed as downloadable", tag)
		}
	}
	if strings.Join(tags, ",") != "DeviceTree,RootFS" {
		t.Errorf("tags = %v", tags)
	}
}

func TestBoardCandidatesFromKeysPage(t *testing.T) {
	page := map[string]string{
		"Model":  "N71AP",
		"Model2": "N71mAP",
		"Model3": "not-a-board",
	}
	got := boardCandidatesFromKeysPage(page)
	if strings.Join(got, ",") != "N71AP,N71mAP" {
		t.Errorf("got %v", got)
	}
}

func TestFindManifestTag(t *testing.T) {
	manifest := map[string]interface{}{
		"RootFS": map[string]interface{}{
			"Info": map[string]interface{}{"Path": ""},
		},
		"OS": map[string]interface{}{
			"Info": map[string]interface{}{"Path": "018-27250-312.dmg"},
		},
	}
	for i := 0; i < 20; i++ {
		p, ok := findManifestTag(manifest, "rootfs")
		if !ok || p != "018-27250-312.dmg" {
			t.Fatalf("findManifestTag = %q, %v", p, ok)
		}
	}
}

func TestParsePlistXML(t *testing.T) {
	data := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>BuildIdentities</key>
  <array>
    <dict>
      <key>Info</key>
      <dict>
        <key>DeviceClass</key>
        <string>d101ap</string>
        <key>Variant</key>
        <string>Customer Upgrade Install (IPSW)</string>
      </dict>
      <key>Manifest</key>
      <dict>
        <key>OS</key>
        <dict>
          <key>Info</key>
          <dict>
            <key>Path</key>
            <string>018-27250-312.dmg</string>
          </dict>
        </dict>
      </dict>
    </dict>
  </array>
  <key>ProductBuildVersion</key>
  <string>19E241</string>
  <key>Count</key>
  <integer>3</integer>
  <key>Flag</key>
  <true/>
  <key>Blob</key>
  <data>aGVsbG8=</data>
</dict>
</plist>`)
	root, err := parsePlistXML(data)
	if err != nil {
		t.Fatal(err)
	}
	rootDict := plistDict(root)
	if got := plistString(dictGetCI(rootDict, "ProductBuildVersion")); got != "19E241" {
		t.Errorf("build = %q", got)
	}
	if got := rootDict["Count"]; got != int64(3) {
		t.Errorf("count = %#v", got)
	}
	if got := rootDict["Flag"]; got != true {
		t.Errorf("flag = %#v", got)
	}
	if got, ok := rootDict["Blob"].([]byte); !ok || string(got) != "hello" {
		t.Errorf("blob = %#v", rootDict["Blob"])
	}
	ids := plistArray(dictGetCI(rootDict, "BuildIdentities"))
	if len(ids) != 1 {
		t.Fatalf("identities = %d", len(ids))
	}
	ident := selectIdentity(ids, "D101AP")
	if ident == nil {
		t.Fatal("selectIdentity returned nil")
	}
	manifest := plistDict(dictGetCI(ident, "Manifest"))
	if p, ok := findManifestTag(manifest, "rootfs"); !ok || p != "018-27250-312.dmg" {
		t.Errorf("manifest path = %q, %v", p, ok)
	}

	if _, err := parsePlistXML([]byte(`<plist><dict><key>a</key></dict></plist>`)); err == nil {
		t.Error("expected parse error for key without value")
	}
}

func TestHumanSize(t *testing.T) {
	cases := map[uint64]string{
		0:           "0 B",
		1023:        "1023 B",
		1024:        "1.0 KB",
		1536:        "1.5 KB",
		1024 * 1024: "1.0 MB",
	}
	for n, want := range cases {
		if got := humanSize(n); got != want {
			t.Errorf("humanSize(%d) = %q, want %q", n, got, want)
		}
	}
}
