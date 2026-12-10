package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestParseS3ChecksumAlgorithmAndFlagValidation(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		raw  string
		want types.ChecksumAlgorithm
	}{
		{"CRC32", types.ChecksumAlgorithmCrc32},
		{"crc32", types.ChecksumAlgorithmCrc32},
		{"  CrC32c  ", types.ChecksumAlgorithmCrc32c},
		{"sha1", types.ChecksumAlgorithmSha1},
		{"SHA256", types.ChecksumAlgorithmSha256},
		{"crc64nvme", types.ChecksumAlgorithmCrc64nvme},
	}
	for _, tc := range validCases {
		got, err := parseS3ChecksumAlgorithm(tc.raw)
		if err != nil {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"", "   ", "MD5", "SHA512", "CRC64", "invalid"} {
		_, err := parseS3ChecksumAlgorithm(bad)
		if err == nil {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) expected error, got nil", bad)
		}
		if strings.ContainsAny(err.Error(), "\r\n") {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) error must be single-line: %q", bad, err.Error())
		}
		if !strings.Contains(err.Error(), "CRC32C") || !strings.Contains(err.Error(), "CRC64NVME") {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) error missing supported algorithms: %q", bad, err.Error())
		}
	}

	// Flag validation rejects invalid algorithm and local destinations before contacting S3.
	localFile := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(localFile, []byte("abc"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}

	if _, _, err := execS3Cmd(nil, "cp", "--checksum-algorithm", "MD5", localFile, "s3://docs/a.txt"); err == nil || !strings.Contains(err.Error(), "invalid --checksum-algorithm") {
		t.Fatalf("cp invalid --checksum-algorithm err = %v, want invalid --checksum-algorithm", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--checksum-algorithm", "", localFile, "s3://docs/a.txt"); err == nil || !strings.Contains(err.Error(), "invalid --checksum-algorithm") {
		t.Fatalf("cp empty --checksum-algorithm err = %v, want invalid --checksum-algorithm", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--checksum-algorithm", "CRC32C", "s3://docs/a.txt", filepath.Join(t.TempDir(), "dl.txt")); err == nil || !strings.Contains(err.Error(), "s3:// destination") {
		t.Fatalf("cp download --checksum-algorithm err = %v, want s3:// destination error", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--checksum-algorithm", "SHA256", "s3://docs/a.txt", "-"); err == nil || !strings.Contains(err.Error(), "s3:// destination") {
		t.Fatalf("cp stdout --checksum-algorithm err = %v, want s3:// destination error", err)
	}

	// Verify static completion for --checksum-algorithm.
	s3Cmd := newS3Cmd()
	cpCmd, _, err := s3Cmd.Find([]string{"cp"})
	if err != nil {
		t.Fatalf("find s3 cp: %v", err)
	}
	fn, ok := cpCmd.GetFlagCompletionFunc("checksum-algorithm")
	if !ok {
		t.Fatal("missing flag completion func for --checksum-algorithm")
	}
	comps, dir := fn(cpCmd, nil, "")
	if dir != cobra.ShellCompDirectiveNoFileComp {
		t.Fatalf("completion directive = %v, want NoFileComp", dir)
	}
	if strings.Join(comps, ",") != "CRC32,CRC32C,SHA1,SHA256,CRC64NVME" {
		t.Fatalf("completions = %v", comps)
	}
}

func TestS3StatChecksumExtractionAndTableSanitization(t *testing.T) {
	t.Parallel()

	if alg, typ, val := extractHeadObjectChecksum(nil); alg != "" || typ != "" || val != "" {
		t.Fatalf("extractHeadObjectChecksum(nil) = (%q, %q, %q), want empty", alg, typ, val)
	}
	if alg, typ, val := extractHeadObjectChecksum(&s3.HeadObjectOutput{}); alg != "" || typ != "" || val != "" {
		t.Fatalf("extractHeadObjectChecksum(empty) = (%q, %q, %q), want empty", alg, typ, val)
	}

	headCases := []struct {
		name    string
		out     *s3.HeadObjectOutput
		wantAlg string
		wantTyp string
		wantVal string
	}{
		{
			name:    "crc32",
			out:     &s3.HeadObjectOutput{ChecksumCRC32: aws.String("AAAAAA=="), ChecksumType: types.ChecksumTypeFullObject},
			wantAlg: "CRC32", wantTyp: "FULL_OBJECT", wantVal: "AAAAAA==",
		},
		{
			name:    "crc32c",
			out:     &s3.HeadObjectOutput{ChecksumCRC32C: aws.String("BBBBBB=="), ChecksumType: types.ChecksumTypeComposite},
			wantAlg: "CRC32C", wantTyp: "COMPOSITE", wantVal: "BBBBBB==",
		},
		{
			name:    "sha1",
			out:     &s3.HeadObjectOutput{ChecksumSHA1: aws.String("CCCCCC=="), ChecksumType: types.ChecksumTypeFullObject},
			wantAlg: "SHA1", wantTyp: "FULL_OBJECT", wantVal: "CCCCCC==",
		},
		{
			name:    "sha256",
			out:     &s3.HeadObjectOutput{ChecksumSHA256: aws.String("DDDDDD=="), ChecksumType: types.ChecksumTypeComposite},
			wantAlg: "SHA256", wantTyp: "COMPOSITE", wantVal: "DDDDDD==",
		},
		{
			name:    "crc64nvme",
			out:     &s3.HeadObjectOutput{ChecksumCRC64NVME: aws.String("EEEEEE=="), ChecksumType: types.ChecksumTypeFullObject},
			wantAlg: "CRC64NVME", wantTyp: "FULL_OBJECT", wantVal: "EEEEEE==",
		},
	}
	for _, tc := range headCases {
		t.Run(tc.name, func(t *testing.T) {
			alg, typ, val := extractHeadObjectChecksum(tc.out)
			if alg != tc.wantAlg || typ != tc.wantTyp || val != tc.wantVal {
				t.Fatalf("extractHeadObjectChecksum = (%q, %q, %q), want (%q, %q, %q)", alg, typ, val, tc.wantAlg, tc.wantTyp, tc.wantVal)
			}
		})
	}

	// shouldProbePartsCount checks multipart ETag suffix and COMPOSITE checksum type.
	if shouldProbePartsCount("d41d8cd98f00b204e9800998ecf8427e", "") {
		t.Fatal("single-part MD5 ETag should not trigger parts probe")
	}
	if !shouldProbePartsCount("d41d8cd98f00b204e9800998ecf8427e-2", "") {
		t.Fatal("multipart ETag -2 should trigger parts probe")
	}
	if !shouldProbePartsCount("opaque-etag", string(types.ChecksumTypeComposite)) {
		t.Fatal("COMPOSITE checksum type should trigger parts probe")
	}
	if shouldProbePartsCount("abc-0", "") || shouldProbePartsCount("abc-xyz", "") {
		t.Fatal("non-positive or non-numeric ETag suffix should not trigger parts probe")
	}

	// Control characters in checksum fields are escaped in table output.
	var tblBuf bytes.Buffer
	tblCmd := &cobra.Command{}
	tblCmd.SetOut(&tblBuf)
	if err := writeS3StatTable(tblCmd, s3StatResult{
		Bucket:            "bkt",
		Key:               "obj.bin",
		Size:              12,
		ETag:              "abc-2",
		ContentType:       "application/octet-stream",
		LastModified:      "2026-12-07T00:00:00Z",
		ChecksumAlgorithm: "SHA256\x1b[31m",
		ChecksumType:      "COMPOSITE\n",
		ChecksumValue:     "val\t\x1b[0m",
		PartsCount:        2,
	}); err != nil {
		t.Fatalf("writeS3StatTable with checksum: %v", err)
	}
	tbl := tblBuf.String()
	if strings.ContainsRune(tbl, '\x1b') {
		t.Fatalf("table output leaked raw ESC byte: %q", tbl)
	}
	for _, want := range []string{
		`CHECKSUM_ALGORITHM`,
		`SHA256\x1b[31m`,
		`CHECKSUM_TYPE`,
		`COMPOSITE\n`,
		`CHECKSUM_VALUE`,
		`val\t\x1b[0m`,
		`PARTS_COUNT`,
		"2",
	} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("table output missing %q:\n%s", want, tbl)
		}
	}

	// Empty checksum fields and zero PartsCount are omitted in table, JSON, and YAML.
	plain := s3StatResult{
		Bucket:       "bkt",
		Key:          "plain.txt",
		Size:         5,
		ETag:         "deadbeef",
		ContentType:  "text/plain",
		LastModified: "2026-12-07T00:00:00Z",
	}
	tblBuf.Reset()
	if err := writeS3StatTable(tblCmd, plain); err != nil {
		t.Fatalf("writeS3StatTable plain: %v", err)
	}
	for _, forbidden := range []string{"CHECKSUM_ALGORITHM", "CHECKSUM_TYPE", "CHECKSUM_VALUE", "PARTS_COUNT"} {
		if strings.Contains(tblBuf.String(), forbidden) {
			t.Fatalf("plain stat table unexpectedly contained %q:\n%s", forbidden, tblBuf.String())
		}
	}
	rawJSON, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("json.Marshal plain: %v", err)
	}
	for _, forbidden := range []string{"checksum_algorithm", "checksum_type", "checksum_value", "parts_count"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("plain stat JSON unexpectedly contained %q: %s", forbidden, string(rawJSON))
		}
	}
	rawYAML, err := yaml.Marshal(plain)
	if err != nil {
		t.Fatalf("yaml.Marshal plain: %v", err)
	}
	for _, forbidden := range []string{"checksum_algorithm", "checksum_type", "checksum_value", "parts_count"} {
		if strings.Contains(string(rawYAML), forbidden) {
			t.Fatalf("plain stat YAML unexpectedly contained %q:\n%s", forbidden, string(rawYAML))
		}
	}
}

func TestS3StatSendsChecksumModeHeader(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	var sawChecksumMode atomic.Value
	var headCount atomic.Int32
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		headCount.Add(1)
		if r.URL.Query().Get("partNumber") == "" {
			sawChecksumMode.Store(r.Header.Get("x-amz-checksum-mode"))
			w.Header().Set("Content-Length", "42")
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("ETag", `"0123456789abcdef0123456789abcdef"`)
			w.Header().Set("x-amz-checksum-crc32c", "AAAAAA==")
			w.Header().Set("x-amz-checksum-type", "FULL_OBJECT")
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Error(w, "unexpected partNumber probe on single-part object", http.StatusBadRequest)
	}))
	defer spy.Close()

	t.Setenv("SNOWY_ADDR", spy.URL)
	t.Setenv("SNOWY_ACCESS_KEY_ID", "SPY_AK")
	t.Setenv("SNOWY_SECRET_ACCESS_KEY", "SPY_SK")
	t.Setenv("SNOWY_PROFILE", "")

	out, _, err := execS3Cmd(nil, "stat", "s3://bkt/obj.bin", "-o", "json")
	if err != nil {
		t.Fatalf("stat spy: %v", err)
	}
	if got, _ := sawChecksumMode.Load().(string); got != "ENABLED" {
		t.Fatalf("x-amz-checksum-mode = %q, want ENABLED", got)
	}
	if headCount.Load() != 1 {
		t.Fatalf("HEAD count = %d, want 1 for single-part object", headCount.Load())
	}
	var st s3StatResult
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("unmarshal stat json: %v", err)
	}
	if st.ChecksumAlgorithm != "CRC32C" || st.ChecksumType != "FULL_OBJECT" || st.ChecksumValue != "AAAAAA==" || st.PartsCount != 0 {
		t.Fatalf("unexpected stat result: %+v", st)
	}
}

func TestS3CLICpChecksumAndStatLive(t *testing.T) {
	env := startS3TestServer(t)
	env.setS3Env(t)
	env.createBucket("cs-bkt")

	payload := []byte("snowys3-cli-checksum-test-payload-2026")
	localFile := filepath.Join(t.TempDir(), "guide.txt")
	if err := os.WriteFile(localFile, payload, 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}

	// 1. Plain upload without --checksum-algorithm omits checksum fields and parts_count in all formats.
	if _, _, err := execS3Cmd(nil, "cp", localFile, "s3://cs-bkt/plain.txt"); err != nil {
		t.Fatalf("cp plain: %v", err)
	}
	assertStatPlainAllFormats(t, "s3://cs-bkt/plain.txt")

	// 2. Local file -> S3 PutObject for all 5 algorithms (mixed case exercises normalization).
	algCases := []struct {
		flagVal    string
		wantAlg    string
		storageAlg storage.ChecksumAlgorithm
	}{
		{"crc32", "CRC32", storage.ChecksumCRC32},
		{"CrC32c", "CRC32C", storage.ChecksumCRC32C},
		{"sha1", "SHA1", storage.ChecksumSHA1},
		{"SHA256", "SHA256", storage.ChecksumSHA256},
		{"crc64nvme", "CRC64NVME", storage.ChecksumCRC64NVME},
	}
	for _, tc := range algCases {
		key := "single-" + strings.ToLower(tc.wantAlg) + ".txt"
		uri := "s3://cs-bkt/" + key
		wantDigest, err := storage.ComputeChecksumBase64(tc.storageAlg, payload)
		if err != nil {
			t.Fatalf("ComputeChecksumBase64(%s): %v", tc.storageAlg, err)
		}
		if _, _, err := execS3Cmd(nil, "cp", "--checksum-algorithm", tc.flagVal, localFile, uri); err != nil {
			t.Fatalf("cp --checksum-algorithm %s: %v", tc.flagVal, err)
		}
		assertStatChecksumAllFormats(t, uri, tc.wantAlg, "FULL_OBJECT", wantDigest, 0)
	}

	// 3. Small stdin `-` -> S3 PutObject with --checksum-algorithm.
	stdinSmall := []byte("small-stdin-checksum-payload")
	wantSmallCRC32C, err := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, stdinSmall)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64 small stdin: %v", err)
	}
	if _, _, err := execS3Cmd(bytes.NewReader(stdinSmall), "cp", "--checksum-algorithm", "CRC32C", "-", "s3://cs-bkt/stdin-small.bin"); err != nil {
		t.Fatalf("cp stdin small CRC32C: %v", err)
	}
	assertStatChecksumAllFormats(t, "s3://cs-bkt/stdin-small.bin", "CRC32C", "FULL_OBJECT", wantSmallCRC32C, 0)

	// 4. S3 -> S3 CopyObject: explicit --checksum-algorithm recomputes; omitting preserves source checksum.
	wantSHA256, err := storage.ComputeChecksumBase64(storage.ChecksumSHA256, payload)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64 SHA256: %v", err)
	}
	wantCRC32C, err := storage.ComputeChecksumBase64(storage.ChecksumCRC32C, payload)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64 CRC32C: %v", err)
	}
	if _, _, err := execS3Cmd(nil, "cp", "--checksum-algorithm", "sha256", "s3://cs-bkt/single-crc32c.txt", "s3://cs-bkt/copied-sha256.txt"); err != nil {
		t.Fatalf("cp s3->s3 --checksum-algorithm sha256: %v", err)
	}
	assertStatChecksumAllFormats(t, "s3://cs-bkt/copied-sha256.txt", "SHA256", "FULL_OBJECT", wantSHA256, 0)

	if _, _, err := execS3Cmd(nil, "cp", "s3://cs-bkt/single-crc32c.txt", "s3://cs-bkt/copied-preserve.txt"); err != nil {
		t.Fatalf("cp s3->s3 preserve checksum: %v", err)
	}
	assertStatChecksumAllFormats(t, "s3://cs-bkt/copied-preserve.txt", "CRC32C", "FULL_OBJECT", wantCRC32C, 0)

	// 5. Multipart stdin `-` uploads (> 5 MiB -> 2 parts): COMPOSITE SHA256, FULL_OBJECT CRC64NVME, and plain multipart.
	mpPayload := make([]byte, 5*1024*1024+4096)
	for i := range mpPayload {
		mpPayload[i] = byte((i*17 + 3) & 0xff)
	}
	part1 := mpPayload[:5*1024*1024]
	part2 := mpPayload[5*1024*1024:]

	p1SHA256, err := storage.ComputeChecksumBase64(storage.ChecksumSHA256, part1)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64 part1 SHA256: %v", err)
	}
	p2SHA256, err := storage.ComputeChecksumBase64(storage.ChecksumSHA256, part2)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64 part2 SHA256: %v", err)
	}
	wantCompSHA256, err := storage.CombineCompositeChecksum(storage.ChecksumSHA256, []string{p1SHA256, p2SHA256})
	if err != nil {
		t.Fatalf("CombineCompositeChecksum SHA256: %v", err)
	}
	if _, _, err := execS3Cmd(bytes.NewReader(mpPayload), "cp", "--checksum-algorithm", "SHA256", "-", "s3://cs-bkt/mp-sha256.bin"); err != nil {
		t.Fatalf("cp stdin multipart SHA256: %v", err)
	}
	assertStatChecksumAllFormats(t, "s3://cs-bkt/mp-sha256.bin", "SHA256", "COMPOSITE", wantCompSHA256, 2)

	wantFullCRC64, err := storage.ComputeChecksumBase64(storage.ChecksumCRC64NVME, mpPayload)
	if err != nil {
		t.Fatalf("ComputeChecksumBase64 full CRC64NVME: %v", err)
	}
	if _, _, err := execS3Cmd(bytes.NewReader(mpPayload), "cp", "--checksum-algorithm", "CRC64NVME", "-", "s3://cs-bkt/mp-crc64.bin"); err != nil {
		t.Fatalf("cp stdin multipart CRC64NVME: %v", err)
	}
	assertStatChecksumAllFormats(t, "s3://cs-bkt/mp-crc64.bin", "CRC64NVME", "FULL_OBJECT", wantFullCRC64, 2)

	// Plain multipart upload without --checksum-algorithm reports PartsCount=2 and omits checksum fields.
	if _, _, err := execS3Cmd(bytes.NewReader(mpPayload), "cp", "-", "s3://cs-bkt/mp-plain.bin"); err != nil {
		t.Fatalf("cp stdin multipart plain: %v", err)
	}
	assertStatPlainMultipart(t, "s3://cs-bkt/mp-plain.bin", 2)
}

func assertStatPlainAllFormats(t *testing.T, uri string) {
	t.Helper()

	tbl, _, err := execS3Cmd(nil, "stat", uri)
	if err != nil {
		t.Fatalf("stat table %s: %v", uri, err)
	}
	for _, forbidden := range []string{"CHECKSUM_ALGORITHM", "CHECKSUM_TYPE", "CHECKSUM_VALUE", "PARTS_COUNT"} {
		if strings.Contains(tbl, forbidden) {
			t.Fatalf("stat table %s unexpectedly contained %q:\n%s", uri, forbidden, tbl)
		}
	}

	rawJSON, _, err := execS3Cmd(nil, "stat", uri, "-o", "json")
	if err != nil {
		t.Fatalf("stat json %s: %v", uri, err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &m); err != nil {
		t.Fatalf("unmarshal stat json %s: %v", uri, err)
	}
	for _, forbidden := range []string{"checksum_algorithm", "checksum_type", "checksum_value", "parts_count"} {
		if _, exists := m[forbidden]; exists {
			t.Fatalf("stat json %s unexpectedly contained %q: %s", uri, forbidden, rawJSON)
		}
	}

	rawYAML, _, err := execS3Cmd(nil, "stat", uri, "-o", "yaml")
	if err != nil {
		t.Fatalf("stat yaml %s: %v", uri, err)
	}
	for _, forbidden := range []string{"checksum_algorithm", "checksum_type", "checksum_value", "parts_count"} {
		if strings.Contains(rawYAML, forbidden) {
			t.Fatalf("stat yaml %s unexpectedly contained %q:\n%s", uri, forbidden, rawYAML)
		}
	}
}

func assertStatPlainMultipart(t *testing.T, uri string, wantParts int32) {
	t.Helper()

	tbl, _, err := execS3Cmd(nil, "stat", uri)
	if err != nil {
		t.Fatalf("stat table %s: %v", uri, err)
	}
	for _, forbidden := range []string{"CHECKSUM_ALGORITHM", "CHECKSUM_TYPE", "CHECKSUM_VALUE"} {
		if strings.Contains(tbl, forbidden) {
			t.Fatalf("plain multipart stat table %s unexpectedly contained %q:\n%s", uri, forbidden, tbl)
		}
	}
	if !strings.Contains(tbl, "PARTS_COUNT") {
		t.Fatalf("plain multipart stat table %s missing PARTS_COUNT:\n%s", uri, tbl)
	}

	rawJSON, _, err := execS3Cmd(nil, "stat", uri, "-o", "json")
	if err != nil {
		t.Fatalf("stat json %s: %v", uri, err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &m); err != nil {
		t.Fatalf("unmarshal stat json %s: %v", uri, err)
	}
	for _, forbidden := range []string{"checksum_algorithm", "checksum_type", "checksum_value"} {
		if _, exists := m[forbidden]; exists {
			t.Fatalf("plain multipart stat json %s unexpectedly contained %q: %s", uri, forbidden, rawJSON)
		}
	}
	if m["parts_count"] != float64(wantParts) {
		t.Fatalf("plain multipart stat json %s parts_count = %v, want %d", uri, m["parts_count"], wantParts)
	}
}

func assertStatChecksumAllFormats(t *testing.T, uri, wantAlg, wantType, wantVal string, wantParts int32) {
	t.Helper()

	tbl, _, err := execS3Cmd(nil, "stat", uri)
	if err != nil {
		t.Fatalf("stat table %s: %v", uri, err)
	}
	for _, want := range []string{"CHECKSUM_ALGORITHM", wantAlg, "CHECKSUM_TYPE", wantType, "CHECKSUM_VALUE", wantVal} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("stat table %s missing %q:\n%s", uri, want, tbl)
		}
	}
	if wantParts > 0 && !strings.Contains(tbl, "PARTS_COUNT") {
		t.Fatalf("stat table %s missing PARTS_COUNT:\n%s", uri, tbl)
	}
	if wantParts == 0 && strings.Contains(tbl, "PARTS_COUNT") {
		t.Fatalf("stat table %s unexpectedly showed PARTS_COUNT for single-part object:\n%s", uri, tbl)
	}

	rawJSON, _, err := execS3Cmd(nil, "stat", uri, "-o", "json")
	if err != nil {
		t.Fatalf("stat json %s: %v", uri, err)
	}
	var stJSON s3StatResult
	if err := json.Unmarshal([]byte(rawJSON), &stJSON); err != nil {
		t.Fatalf("unmarshal stat json %s: %v", uri, err)
	}
	if stJSON.ChecksumAlgorithm != wantAlg || stJSON.ChecksumType != wantType || stJSON.ChecksumValue != wantVal || stJSON.PartsCount != wantParts {
		t.Fatalf("stat json %s = (%q, %q, %q, parts=%d), want (%q, %q, %q, parts=%d)",
			uri, stJSON.ChecksumAlgorithm, stJSON.ChecksumType, stJSON.ChecksumValue, stJSON.PartsCount,
			wantAlg, wantType, wantVal, wantParts)
	}
	if wantParts == 0 && strings.Contains(rawJSON, "parts_count") {
		t.Fatalf("stat json %s unexpectedly emitted parts_count: %s", uri, rawJSON)
	}

	rawYAML, _, err := execS3Cmd(nil, "stat", uri, "-o", "yaml")
	if err != nil {
		t.Fatalf("stat yaml %s: %v", uri, err)
	}
	var stYAML s3StatResult
	if err := yaml.Unmarshal([]byte(rawYAML), &stYAML); err != nil {
		t.Fatalf("unmarshal stat yaml %s: %v", uri, err)
	}
	if stYAML.ChecksumAlgorithm != wantAlg || stYAML.ChecksumType != wantType || stYAML.ChecksumValue != wantVal || stYAML.PartsCount != wantParts {
		t.Fatalf("stat yaml %s = (%q, %q, %q, parts=%d), want (%q, %q, %q, parts=%d)",
			uri, stYAML.ChecksumAlgorithm, stYAML.ChecksumType, stYAML.ChecksumValue, stYAML.PartsCount,
			wantAlg, wantType, wantVal, wantParts)
	}
	if wantParts == 0 && strings.Contains(rawYAML, "parts_count") {
		t.Fatalf("stat yaml %s unexpectedly emitted parts_count:\n%s", uri, rawYAML)
	}
}
