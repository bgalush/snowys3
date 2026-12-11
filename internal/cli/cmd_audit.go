package cli

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/sse"
)

const maxAuditHashStdinLineBytes = 1 << 20 // 1 MiB

type auditHashFlagValues struct {
	masterKey     string
	masterKeyFile string
	fromStdin     bool
}

func (f *auditHashFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.masterKey, "master-key", "", "Persistent server master encryption key (SNOWY_SERVER_MASTER_KEY / *_FILE)")
	fs.StringVar(&f.masterKeyFile, "master-key-file", "", "Path to file containing persistent server master encryption key (SNOWY_SERVER_MASTER_KEY_FILE)")
	fs.BoolVar(&f.fromStdin, "stdin", false, "Read newline-delimited values from standard input")
}

type auditHashResult struct {
	Value string `json:"value" yaml:"value"`
	Hash  string `json:"hash" yaml:"hash"`
}

func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Offline audit log utilities",
		Long:  "Offline utilities for working with SnowyS3 JSONL audit logs without network or SQLite access.",
		Example: "  # Compute a PII lookup digest matching --audit-redact-pii=hmac\n" +
			"  snowy audit hash hr/alice-passport.pdf --master-key-file ./master.key",
	}
	cmd.AddCommand(newAuditHashCmd())
	return cmd
}

func newAuditHashCmd() *cobra.Command {
	var flags auditHashFlagValues

	cmd := &cobra.Command{
		Use:   "hash [value]",
		Short: "Compute deterministic hmac-sha256:<hex> PII lookup hashes",
		Long: "Compute deterministic hmac-sha256:<hex> digests matching `snowy serve --audit-redact-pii=hmac`\n" +
			"(HKDF-SHA256 derived from the persistent master key). Operates strictly offline without\n" +
			"contacting a server or opening SQLite.",
		Example: "  # Hash a single object key or IP address\n" +
			"  snowy audit hash hr/alice-passport.pdf --master-key-file ./master.key\n\n" +
			"  # Hash newline-delimited values from stdin as JSON\n" +
			"  printf '198.51.100.42\\nhr/doc.pdf\\n' | snowy audit hash --stdin -o json",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAuditHash(cmd, &flags, args, lookupEnv(cmd))
		},
	}

	flags.bind(cmd.Flags())
	bindOutputAndQuietFlags(cmd, false)
	_ = cmd.MarkFlagFilename("master-key-file")
	registerNoFileFlagCompletions(cmd, "master-key")
	return cmd
}

func runAuditHash(cmd *cobra.Command, flags *auditHashFlagValues, args []string, lookup envLookup) error {
	fs := cmd.Flags()
	if flags.fromStdin && len(args) > 0 {
		return usageError("cannot specify both a positional value and --stdin")
	}
	if !flags.fromStdin && len(args) == 0 {
		return usageError("provide a value argument or pass --stdin")
	}

	outFormat, err := resolveCmdOutputFormat(cmd)
	if err != nil {
		return err
	}

	rawKey, err := resolveAuditHashSecretKey(fs, flags, lookup)
	if err != nil {
		return err
	}
	masterKey, err := sse.ParseSecretKey(rawKey)
	if err != nil {
		return usageErrorf("invalid master key: %v", err)
	}
	defer clear(masterKey)

	hmacKey, err := audit.DeriveHMACKey(masterKey)
	if err != nil {
		return err
	}
	defer clear(hmacKey)

	if !flags.fromStdin {
		val := args[0]
		if val == "" {
			return usageError("value must not be empty")
		}
		digest := audit.HashPII(hmacKey, val)
		if outFormat == OutputTable {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), digest)
			return err
		}
		return WriteStructured(cmd.OutOrStdout(), outFormat, auditHashResult{
			Value: val,
			Hash:  digest,
		})
	}

	results, err := hashStdinValues(cmd.InOrStdin(), hmacKey)
	if err != nil {
		return err
	}
	if outFormat == OutputTable {
		for _, res := range results {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), res.Hash); err != nil {
				return err
			}
		}
		return nil
	}
	return WriteStructured(cmd.OutOrStdout(), outFormat, results)
}

func resolveAuditHashSecretKey(fs *pflag.FlagSet, flags *auditHashFlagValues, lookup envLookup) (string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if err := rejectLegacyMasterKeyEnvVars(lookup, true); err != nil {
		return "", usageError(err.Error())
	}
	keyChanged := fs.Changed("master-key")
	fileChanged := fs.Changed("master-key-file")
	if keyChanged && fileChanged {
		return "", usageError("--master-key and --master-key-file cannot be set together")
	}

	if keyChanged {
		if strings.TrimSpace(flags.masterKey) == "" {
			return "", usageError("--master-key must not be empty")
		}
		return strings.TrimSpace(flags.masterKey), nil
	}
	if fileChanged {
		return readSecretKeyFile("--master-key-file", flags.masterKeyFile)
	}

	if v, ok := lookup("SNOWY_SERVER_MASTER_KEY"); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v), nil
	}
	if path, ok := lookup("SNOWY_SERVER_MASTER_KEY_FILE"); ok && strings.TrimSpace(path) != "" {
		return readSecretKeyFile("SNOWY_SERVER_MASTER_KEY_FILE", path)
	}
	return "", usageError("--master-key, --master-key-file, SNOWY_SERVER_MASTER_KEY, or SNOWY_SERVER_MASTER_KEY_FILE is required")
}

func readSecretKeyFile(source, path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", usageErrorf("%s path must not be empty", source)
	}
	cleanPath := filepath.Clean(trimmed)
	data, err := os.ReadFile(cleanPath) //nolint:gosec // G304: operator-configured secret key file path
	if err != nil {
		return "", fmt.Errorf("read %s (%s): %w", source, path, err)
	}
	defer clear(data)
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", usageErrorf("%s (%s) is empty", source, path)
	}
	return key, nil
}

func hashStdinValues(in io.Reader, hmacKey []byte) ([]auditHashResult, error) {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 4096), maxAuditHashStdinLineBytes)
	results := make([]auditHashResult, 0)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		results = append(results, auditHashResult{
			Value: line,
			Hash:  audit.HashPII(hmacKey, line),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	return results, nil
}
