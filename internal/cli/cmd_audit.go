package cli

import (
	"bufio"
	"errors"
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
	asJSON        bool
	output        string
}

func (f *auditHashFlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.masterKey, "master-key", "", "Persistent server master encryption key (SNOWY_SERVER_MASTER_KEY / *_FILE)")
	fs.StringVar(&f.masterKeyFile, "master-key-file", "", "Path to file containing persistent server master encryption key (SNOWY_SERVER_MASTER_KEY_FILE)")
	fs.BoolVar(&f.fromStdin, "stdin", false, "Read newline-delimited values from standard input")
	fs.BoolVar(&f.asJSON, "json", false, "Format output as JSON (shorthand for --output=json)")
	fs.StringVarP(&f.output, "output", "o", "", "Output format: text, json, or yaml")
}

type auditHashResult struct {
	Value string `json:"value" yaml:"value"`
	Hash  string `json:"hash" yaml:"hash"`
}

func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Offline audit log utilities",
	}
	cmd.AddCommand(newAuditHashCmd())
	return cmd
}

func newAuditHashCmd() *cobra.Command {
	var flags auditHashFlagValues

	cmd := &cobra.Command{
		Use:   "hash [value]",
		Short: "Compute deterministic hmac-sha256:<hex> PII lookup hashes matching --audit-redact-pii=hmac",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAuditHash(cmd, &flags, args, lookupEnv(cmd))
		},
	}

	flags.bind(cmd.Flags())
	return cmd
}

func runAuditHash(cmd *cobra.Command, flags *auditHashFlagValues, args []string, lookup envLookup) error {
	fs := cmd.Flags()
	if flags.fromStdin && len(args) > 0 {
		return errors.New("cannot specify both a positional value and --stdin")
	}
	if !flags.fromStdin && len(args) == 0 {
		return errors.New("provide a value argument or pass --stdin")
	}

	outFormat, err := resolveAuditHashOutput(fs, flags)
	if err != nil {
		return err
	}

	rawKey, err := resolveAuditHashSecretKey(fs, flags, lookup)
	if err != nil {
		return err
	}
	masterKey, err := sse.ParseSecretKey(rawKey)
	if err != nil {
		return fmt.Errorf("invalid master key: %w", err)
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
			return errors.New("value must not be empty")
		}
		digest := audit.HashPII(hmacKey, val)
		if outFormat == "text" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), digest)
			return err
		}
		return WriteStructured(cmd.OutOrStdout(), OutputFormat(outFormat), auditHashResult{
			Value: val,
			Hash:  digest,
		})
	}

	results, err := hashStdinValues(cmd.InOrStdin(), hmacKey)
	if err != nil {
		return err
	}
	if outFormat == "text" {
		for _, res := range results {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), res.Hash); err != nil {
				return err
			}
		}
		return nil
	}
	return WriteStructured(cmd.OutOrStdout(), OutputFormat(outFormat), results)
}

func resolveAuditHashOutput(fs *pflag.FlagSet, flags *auditHashFlagValues) (string, error) {
	raw := strings.ToLower(strings.TrimSpace(flags.output))
	if flags.asJSON {
		if fs.Changed("output") && raw != "" && raw != string(OutputJSON) {
			return "", fmt.Errorf("--json conflicts with --output=%s", flags.output)
		}
		return string(OutputJSON), nil
	}
	switch raw {
	case "", "text":
		return "text", nil
	case string(OutputJSON):
		return string(OutputJSON), nil
	case string(OutputYAML):
		return string(OutputYAML), nil
	default:
		return "", fmt.Errorf("invalid output format %q: expected text, json, or yaml", flags.output)
	}
}

func resolveAuditHashSecretKey(fs *pflag.FlagSet, flags *auditHashFlagValues, lookup envLookup) (string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if err := rejectLegacyMasterKeyEnvVars(lookup, false); err != nil {
		return "", err
	}
	keyChanged := fs.Changed("master-key")
	fileChanged := fs.Changed("master-key-file")
	if keyChanged && fileChanged {
		return "", errors.New("--master-key and --master-key-file cannot be set together")
	}

	if keyChanged {
		if strings.TrimSpace(flags.masterKey) == "" {
			return "", errors.New("--master-key must not be empty")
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
	return "", errors.New("--master-key, --master-key-file, SNOWY_SERVER_MASTER_KEY, or SNOWY_SERVER_MASTER_KEY_FILE is required")
}

func readSecretKeyFile(source, path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", fmt.Errorf("%s path must not be empty", source)
	}
	cleanPath := filepath.Clean(trimmed)
	data, err := os.ReadFile(cleanPath) //nolint:gosec // G304: operator-configured secret key file path
	if err != nil {
		return "", fmt.Errorf("read %s (%s): %w", source, path, err)
	}
	defer clear(data)
	key := strings.TrimSpace(string(data))
	if key == "" {
		return "", fmt.Errorf("%s (%s) is empty", source, path)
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
