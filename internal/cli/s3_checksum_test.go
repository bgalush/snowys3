package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func TestParseS3ChecksumAlgorithmAndFlagValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		want types.ChecksumAlgorithm
	}{
		{"CRC32", types.ChecksumAlgorithmCrc32},
		{"crc32", types.ChecksumAlgorithmCrc32},
		{"  CrC32c  ", types.ChecksumAlgorithmCrc32c},
		{"sha1", types.ChecksumAlgorithmSha1},
		{"SHA256", types.ChecksumAlgorithmSha256},
		{"crc64nvme", types.ChecksumAlgorithmCrc64nvme},
	} {
		if got, err := parseS3ChecksumAlgorithm(tc.raw); err != nil || got != tc.want {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) = (%q, %v), want %q", tc.raw, got, err, tc.want)
		}
	}

	for _, bad := range []string{"", "   ", "MD5", "SHA512", "CRC64", "invalid"} {
		_, err := parseS3ChecksumAlgorithm(bad)
		if err == nil || strings.ContainsAny(err.Error(), "\r\n") || !strings.Contains(err.Error(), "CRC32C") || !strings.Contains(err.Error(), "CRC64NVME") {
			t.Fatalf("parseS3ChecksumAlgorithm(%q) err = %v", bad, err)
		}
	}

	localFile := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(localFile, []byte("abc"), 0o600); err != nil {
		t.Fatalf("write localFile: %v", err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"cp", "--checksum-algorithm", "MD5", localFile, "s3://docs/a.txt"}, "invalid --checksum-algorithm"},
		{[]string{"cp", "--checksum-algorithm", "", localFile, "s3://docs/a.txt"}, "invalid --checksum-algorithm"},
		{[]string{"cp", "--checksum-algorithm", "CRC32C", "s3://docs/a.txt", filepath.Join(t.TempDir(), "dl.txt")}, "s3:// destination"},
		{[]string{"cp", "--checksum-algorithm", "SHA256", "s3://docs/a.txt", "-"}, "s3:// destination"},
	} {
		if _, _, err := execS3Cmd(nil, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("s3 %v err = %v, want substring %q", tc.args, err, tc.want)
		}
	}

	cpCmd, _, err := newS3Cmd().Find([]string{"cp"})
	if err != nil {
		t.Fatalf("find s3 cp: %v", err)
	}
	fn, ok := cpCmd.GetFlagCompletionFunc("checksum-algorithm")
	if !ok {
		t.Fatal("missing flag completion func for --checksum-algorithm")
	}
	if comps, dir := fn(cpCmd, nil, ""); dir != cobra.ShellCompDirectiveNoFileComp || strings.Join(comps, ",") != "CRC32,CRC32C,SHA1,SHA256,CRC64NVME" {
		t.Fatalf("completions = (%v, %v)", comps, dir)
	}
}

func TestS3StatChecksumExtractionAndTableSanitization(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		out     *s3.HeadObjectOutput
		wantAlg string
		wantTyp string
		wantVal string
	}{
		{"nil", nil, "", "", ""},
		{"empty", &s3.HeadObjectOutput{}, "", "", ""},
		{"crc32", &s3.HeadObjectOutput{ChecksumCRC32: aws.String("AAAAAA=="), ChecksumType: types.ChecksumTypeFullObject}, "CRC32", "FULL_OBJECT", "AAAAAA=="},
		{"crc32c", &s3.HeadObjectOutput{ChecksumCRC32C: aws.String("BBBBBB=="), ChecksumType: types.ChecksumTypeComposite}, "CRC32C", "COMPOSITE", "BBBBBB=="},
		{"sha1", &s3.HeadObjectOutput{ChecksumSHA1: aws.String("CCCCCC=="), ChecksumType: types.ChecksumTypeFullObject}, "SHA1", "FULL_OBJECT", "CCCCCC=="},
		{"sha256", &s3.HeadObjectOutput{ChecksumSHA256: aws.String("DDDDDD=="), ChecksumType: types.ChecksumTypeComposite}, "SHA256", "COMPOSITE", "DDDDDD=="},
		{"crc64nvme", &s3.HeadObjectOutput{ChecksumCRC64NVME: aws.String("EEEEEE=="), ChecksumType: types.ChecksumTypeFullObject}, "CRC64NVME", "FULL_OBJECT", "EEEEEE=="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alg, typ, val := extractHeadObjectChecksum(tc.out)
			if alg != tc.wantAlg || typ != tc.wantTyp || val != tc.wantVal {
				t.Fatalf("extractHeadObjectChecksum = (%q, %q, %q), want (%q, %q, %q)", alg, typ, val, tc.wantAlg, tc.wantTyp, tc.wantVal)
			}
		})
	}

	for _, tc := range []struct {
		etag, typ string
		want      bool
	}{
		{"d41d8cd98f00b204e9800998ecf8427e", "", false},
		{"d41d8cd98f00b204e9800998ecf8427e-2", "", true},
		{"opaque-etag", string(types.ChecksumTypeComposite), true},
		{"abc-0", "", false},
		{"abc-xyz", "", false},
	} {
		if got := shouldProbePartsCount(tc.etag, tc.typ); got != tc.want {
			t.Fatalf("shouldProbePartsCount(%q, %q) = %v, want %v", tc.etag, tc.typ, got, tc.want)
		}
	}

	// Control characters escaped in table output; empty fields omitted in table/JSON/YAML.
	var tblBuf bytes.Buffer
	tblCmd := &cobra.Command{}
	tblCmd.SetOut(&tblBuf)
	if err := writeS3StatTable(tblCmd, s3StatResult{
		Bucket: "bkt", Key: "obj.bin", Size: 12, ETag: "abc-2", ContentType: "application/octet-stream", LastModified: "2026-12-07T00:00:00Z",
		ChecksumAlgorithm: "SHA256\x1b[31m", ChecksumType: "COMPOSITE\n", ChecksumValue: "val\t\x1b[0m", PartsCount: 2,
	}); err != nil {
		t.Fatalf("writeS3StatTable with checksum: %v", err)
	}
	tbl := tblBuf.String()
	if strings.ContainsRune(tbl, '\x1b') {
		t.Fatalf("table leaked raw ESC: %q", tbl)
	}
	for _, want := range []string{`SHA256\x1b[31m`, `COMPOSITE\n`, `val\t\x1b[0m`, "PARTS_COUNT"} {
		if !strings.Contains(tbl, want) {
			t.Fatalf("table missing %q:\n%s", want, tbl)
		}
	}

	plain := s3StatResult{Bucket: "bkt", Key: "plain.txt", Size: 5, ETag: "deadbeef", ContentType: "text/plain", LastModified: "2026-12-07T00:00:00Z"}
	tblBuf.Reset()
	_ = writeS3StatTable(tblCmd, plain)
	rawJSON, _ := json.Marshal(plain)
	rawYAML, _ := yaml.Marshal(plain)
	for _, forbidden := range []string{"CHECKSUM_", "PARTS_COUNT"} {
		if strings.Contains(tblBuf.String(), forbidden) {
			t.Fatalf("plain stat table unexpectedly contained %q", forbidden)
		}
	}
	for _, forbidden := range []string{"checksum_", "parts_count"} {
		if strings.Contains(string(rawJSON), forbidden) || strings.Contains(string(rawYAML), forbidden) {
			t.Fatalf("plain stat JSON/YAML unexpectedly contained %q", forbidden)
		}
	}
}

func TestS3LsStructuredOutputIncludesChecksums(t *testing.T) {
	env := startLiveCLIEnv(t).WithS3Key(t)
	env.SetEnv(t)
	env.CreateBucket(t, "cs-ls", "cas")

	if res := execCLI(strings.NewReader("plain-body"), "s3", "cp", "-", "s3://cs-ls/plain.txt"); res.Code != 0 {
		t.Fatalf("cp plain: %s", res.Stderr)
	}
	if res := execCLI(strings.NewReader("checked-body"), "s3", "cp", "--checksum-algorithm", "SHA256", "-", "s3://cs-ls/checked.txt"); res.Code != 0 {
		t.Fatalf("cp checked: %s", res.Stderr)
	}

	jsonRes := execCLI(nil, "s3", "ls", "s3://cs-ls/", "-o", "json")
	var itemsJSON []s3ObjectListItem
	if jsonRes.Code != 0 || json.Unmarshal([]byte(jsonRes.Stdout), &itemsJSON) != nil || len(itemsJSON) != 2 {
		t.Fatalf("s3 ls -o json = (%+v, parsed=%+v)", jsonRes, itemsJSON)
	}
	if itemsJSON[0].Key != "checked.txt" || itemsJSON[0].ChecksumAlgorithm != "SHA256" || itemsJSON[0].ChecksumType != "FULL_OBJECT" {
		t.Fatalf("checked.txt JSON item = %+v, want SHA256/FULL_OBJECT", itemsJSON[0])
	}
	if itemsJSON[1].Key != "plain.txt" || itemsJSON[1].ChecksumAlgorithm != "" || itemsJSON[1].ChecksumType != "" {
		t.Fatalf("plain.txt JSON item = %+v, want empty checksum fields", itemsJSON[1])
	}

	yamlRes := execCLI(nil, "s3", "ls", "s3://cs-ls/", "-o", "yaml")
	var itemsYAML []s3ObjectListItem
	if yamlRes.Code != 0 || yaml.Unmarshal([]byte(yamlRes.Stdout), &itemsYAML) != nil || len(itemsYAML) != 2 {
		t.Fatalf("s3 ls -o yaml = (%+v, parsed=%+v)", yamlRes, itemsYAML)
	}
	if itemsYAML[0].ChecksumAlgorithm != "SHA256" || itemsYAML[0].ChecksumType != "FULL_OBJECT" {
		t.Fatalf("checked.txt YAML item = %+v, want SHA256/FULL_OBJECT", itemsYAML[0])
	}
}
