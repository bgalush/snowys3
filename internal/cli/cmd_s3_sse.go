package cli

import (
	"bytes"
	"crypto/md5" //nolint:gosec // G501: S3 SSE-C protocol requires MD5 digest of customer key
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/sse"
)

const maxSSECKeyFileBytes = 4096

type cliSSECustomerKey struct {
	raw    []byte
	keyMD5 string
}

func (k *cliSSECustomerKey) Clear() {
	if k == nil {
		return
	}
	clear(k.raw)
	k.raw = nil
}

func (k *cliSSECustomerKey) Base64() string {
	if k == nil || len(k.raw) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(k.raw)
}

type parsedTransferSSE struct {
	algorithm     types.ServerSideEncryption
	customerKey   *cliSSECustomerKey
	copySourceKey *cliSSECustomerKey
}

func (p *parsedTransferSSE) Clear() {
	if p == nil {
		return
	}
	p.customerKey.Clear()
	p.copySourceKey.Clear()
}

func parseS3SSEAlgorithm(raw string) (types.ServerSideEncryption, error) {
	if strings.TrimSpace(raw) == string(types.ServerSideEncryptionAes256) {
		return types.ServerSideEncryptionAes256, nil
	}
	return "", usageErrorf("invalid --sse %q: only AES256 is supported", raw)
}

func completeS3SSEAlgorithms(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
	return []string{string(types.ServerSideEncryptionAes256)}, cobra.ShellCompDirectiveNoFileComp
}

func parseSSECKeyInput(keyFlag, fileFlag string, hasKey bool, keyVal string, hasFile bool, filePath string) (*cliSSECustomerKey, error) {
	if !hasKey && !hasFile {
		return nil, nil
	}
	if hasKey && hasFile {
		return nil, usageErrorf("%s and %s are mutually exclusive", keyFlag, fileFlag)
	}
	if hasKey {
		raw, err := decodeBase64SSECKey(keyVal)
		if err != nil {
			return nil, usageErrorf("invalid %s: must be a base64-encoded 32-byte AES-256 key", keyFlag)
		}
		return newCLISSECustomerKey(raw), nil
	}
	return loadSSECKeyFile(fileFlag, filePath)
}

func decodeBase64SSECKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty key")
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil || len(decoded) != sse.KeySize {
		clear(decoded)
		return nil, errors.New("invalid base64 32-byte key")
	}
	return decoded, nil
}

func loadSSECKeyFile(fileFlag, filePath string) (*cliSSECustomerKey, error) {
	trimmedPath := strings.TrimSpace(filePath)
	if trimmedPath == "" {
		return nil, usageErrorf("%s requires a file path", fileFlag)
	}
	cleanPath := filepath.Clean(trimmedPath)
	f, err := os.Open(cleanPath) //nolint:gosec // G304: user-specified SSE-C key file path
	if err != nil {
		return nil, fmt.Errorf("open %s %s: %w", fileFlag, filePath, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxSSECKeyFileBytes+1))
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("read %s %s: %w", fileFlag, filePath, err)
	}
	defer clear(data)

	if len(data) > maxSSECKeyFileBytes {
		return nil, usageErrorf("invalid %s %s: key file is too large (expected 32 raw bytes or base64-encoded 32-byte key)", fileFlag, filePath)
	}
	if len(data) == sse.KeySize {
		raw := make([]byte, sse.KeySize)
		copy(raw, data)
		return newCLISSECustomerKey(raw), nil
	}

	trimmed := bytes.TrimSpace(data)
	decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil || len(decoded) != sse.KeySize {
		clear(decoded)
		return nil, usageErrorf("invalid %s %s: expected 32 raw bytes or base64-encoded 32-byte AES-256 key", fileFlag, filePath)
	}
	return newCLISSECustomerKey(decoded), nil
}

func newCLISSECustomerKey(raw []byte) *cliSSECustomerKey {
	sum := md5.Sum(raw) //nolint:gosec // G401: S3 SSE-C protocol requires MD5 digest of customer key
	return &cliSSECustomerKey{
		raw:    raw,
		keyMD5: base64.StdEncoding.EncodeToString(sum[:]),
	}
}

func validateS3TransferSSEOptions(opts s3TransferOptions, srcIsS3, dstIsS3 bool) (parsedTransferSSE, error) {
	var out parsedTransferSSE
	if opts.hasSSE {
		if !dstIsS3 {
			return parsedTransferSSE{}, usageError("--sse requires an s3:// destination URI")
		}
		if opts.hasSSECKey || opts.hasSSECKeyFile {
			return parsedTransferSSE{}, usageError("--sse cannot be combined with --sse-c-key or --sse-c-key-file")
		}
		alg, err := parseS3SSEAlgorithm(opts.sseAlg)
		if err != nil {
			return parsedTransferSSE{}, err
		}
		out.algorithm = alg
	}

	custKey, err := parseSSECKeyInput(
		"--sse-c-key", "--sse-c-key-file",
		opts.hasSSECKey, opts.sseCKey,
		opts.hasSSECKeyFile, opts.sseCKeyFile,
	)
	if err != nil {
		return parsedTransferSSE{}, err
	}
	out.customerKey = custKey

	if opts.hasSSECCopySourceKey || opts.hasSSECCopySourceKeyFile {
		if !srcIsS3 || !dstIsS3 {
			out.Clear()
			return parsedTransferSSE{}, usageError("--sse-c-copy-source-key and --sse-c-copy-source-key-file require both source and destination to be s3:// URIs")
		}
		srcKey, err := parseSSECKeyInput(
			"--sse-c-copy-source-key", "--sse-c-copy-source-key-file",
			opts.hasSSECCopySourceKey, opts.sseCCopySourceKey,
			opts.hasSSECCopySourceKeyFile, opts.sseCCopySourceKeyFile,
		)
		if err != nil {
			out.Clear()
			return parsedTransferSSE{}, err
		}
		out.copySourceKey = srcKey
	}

	return out, nil
}

func applyHeadObjectSSEC(input *s3.HeadObjectInput, key *cliSSECustomerKey) {
	if key == nil {
		return
	}
	input.SSECustomerAlgorithm = aws.String(sse.AlgorithmAES256)
	input.SSECustomerKey = aws.String(key.Base64())
	input.SSECustomerKeyMD5 = aws.String(key.keyMD5)
}
