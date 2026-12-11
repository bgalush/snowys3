package cli

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/logging"
	"github.com/spf13/pflag"
)

const (
	defaultS3Region = "us-east-1"

	errMissingS3Credentials = "S3 credentials are required: pass --access-key/--secret-key, set SNOWY_ACCESS_KEY_ID and SNOWY_SECRET_ACCESS_KEY, or run 'snowy key create --save'" //nolint:gosec // G101: user help text naming env vars, not credentials
)

// S3ClientConfig holds resolved connection, TLS, and credential settings for `snowy s3`.
type S3ClientConfig struct {
	Addr            string
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	CACert          string
	Insecure        bool
}

// s3ProfileLoader resolves S3 connection and credential settings from a named (or active) profile.
var s3ProfileLoader = loadProfileForS3

type s3FlagValues struct {
	addr         string
	profile      string
	accessKey    string
	secretKey    string
	sessionToken string
	caCert       string
	insecure     bool
	output       string
	quiet        bool
}

func (f *s3FlagValues) bind(fs *pflag.FlagSet) {
	fs.StringVar(&f.addr, "addr", "", flagDescAddr)
	fs.StringVar(&f.profile, "profile", "", flagDescProfile)
	fs.StringVar(&f.accessKey, "access-key", "", "S3 access key ID (SNOWY_ACCESS_KEY_ID, fallback AWS_ACCESS_KEY_ID)")
	fs.StringVar(&f.secretKey, "secret-key", "", "S3 secret access key (SNOWY_SECRET_ACCESS_KEY, fallback AWS_SECRET_ACCESS_KEY)")
	fs.StringVar(&f.sessionToken, "session-token", "", "Optional S3 session token (SNOWY_SESSION_TOKEN, fallback AWS_SESSION_TOKEN)")
	fs.StringVar(&f.caCert, "ca-cert", "", flagDescCACert)
	fs.BoolVar(&f.insecure, "insecure", false, flagDescInsecure)
	fs.StringVarP(&f.output, "output", "o", "", flagDescOutput)
	fs.BoolVarP(&f.quiet, "quiet", "q", false, flagDescQuiet)
}

// ResolveS3ClientConfig resolves `snowy s3` connection and credential settings in strict precedence:
// CLI flags > SNOWY_* env vars > explicit/active profile > AWS_* env fallback.
// It never reads ~/.aws/* files or EC2 IMDS.
func ResolveS3ClientConfig(fs *pflag.FlagSet, flags *s3FlagValues, lookup func(string) (string, bool)) (S3ClientConfig, error) {
	profileLookup := lookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if flags == nil {
		flags = &s3FlagValues{}
	}

	profileBypass := fs != nil && fs.Changed("profile") && strings.TrimSpace(flags.profile) == ""
	profileName := resolveS3ProfileName(fs, flags, lookup)

	var cfg S3ClientConfig
	if s3ProfileLoader != nil && !profileBypass {
		loaded, err := s3ProfileLoader(profileName, profileLookup)
		if err != nil {
			return S3ClientConfig{}, err
		}
		cfg = loaded
	}

	if err := overlaySnowyS3Env(&cfg, lookup); err != nil {
		return S3ClientConfig{}, err
	}
	overlayS3Flags(&cfg, fs, flags)
	overlayAWSS3EnvFallback(&cfg, fs, lookup)

	cfg.Addr = strings.TrimRight(strings.TrimSpace(cfg.Addr), "/")
	if cfg.Addr == "" {
		return S3ClientConfig{}, usageError(errServerAddrRequired)
	}
	if err := validateS3Addr(cfg.Addr); err != nil {
		return S3ClientConfig{}, err
	}
	if strings.TrimSpace(cfg.AccessKeyID) == "" || strings.TrimSpace(cfg.SecretAccessKey) == "" {
		return S3ClientConfig{}, authError(errMissingS3Credentials)
	}
	return cfg, nil
}

func resolveS3ProfileName(fs *pflag.FlagSet, flags *s3FlagValues, lookup func(string) (string, bool)) string {
	if fs != nil && fs.Changed("profile") {
		return strings.TrimSpace(flags.profile)
	}
	if v, ok := lookup("SNOWY_PROFILE"); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

func overlaySnowyS3Env(cfg *S3ClientConfig, lookup func(string) (string, bool)) error {
	if v, ok := lookup("SNOWY_ADDR"); ok && strings.TrimSpace(v) != "" {
		cfg.Addr = strings.TrimSpace(v)
	}
	if v, ok := lookup("SNOWY_CA_CERT"); ok && strings.TrimSpace(v) != "" {
		cfg.CACert = strings.TrimSpace(v)
	}
	if v, ok := lookup("SNOWY_INSECURE"); ok && strings.TrimSpace(v) != "" {
		parsed, err := parseBoolValue("SNOWY_INSECURE", v)
		if err != nil {
			return usageError(err.Error())
		}
		cfg.Insecure = parsed
	}

	if v := lookupFirstNonEmpty(lookup, "SNOWY_ACCESS_KEY_ID"); v != "" {
		cfg.AccessKeyID = v
	}
	if v := lookupFirstNonEmpty(lookup, "SNOWY_SECRET_ACCESS_KEY"); v != "" {
		cfg.SecretAccessKey = v
	}
	if v := lookupFirstNonEmpty(lookup, "SNOWY_SESSION_TOKEN"); v != "" {
		cfg.SessionToken = v
	}
	return nil
}

// overlayAWSS3EnvFallback fills S3 credentials atomically from ambient AWS_* env vars strictly
// as a final fallback when neither flags, SNOWY_* env vars, nor profiles.yaml supplied any key pair.
func overlayAWSS3EnvFallback(cfg *S3ClientConfig, fs *pflag.FlagSet, lookup func(string) (string, bool)) {
	if strings.TrimSpace(cfg.AccessKeyID) != "" || strings.TrimSpace(cfg.SecretAccessKey) != "" {
		return
	}
	if fs != nil && (fs.Changed("access-key") || fs.Changed("secret-key")) {
		return
	}
	accessKey := lookupFirstNonEmpty(lookup, "AWS_ACCESS_KEY_ID")
	secretKey := lookupFirstNonEmpty(lookup, "AWS_SECRET_ACCESS_KEY")
	if accessKey == "" && secretKey == "" {
		return
	}
	cfg.AccessKeyID = accessKey
	cfg.SecretAccessKey = secretKey
	if strings.TrimSpace(cfg.SessionToken) == "" && (fs == nil || !fs.Changed("session-token")) {
		if v := lookupFirstNonEmpty(lookup, "AWS_SESSION_TOKEN"); v != "" {
			cfg.SessionToken = v
		}
	}
}

func overlayS3Flags(cfg *S3ClientConfig, fs *pflag.FlagSet, flags *s3FlagValues) {
	if fs == nil {
		return
	}
	if fs.Changed("addr") {
		cfg.Addr = strings.TrimSpace(flags.addr)
	}
	if fs.Changed("access-key") {
		cfg.AccessKeyID = strings.TrimSpace(flags.accessKey)
	}
	if fs.Changed("secret-key") {
		cfg.SecretAccessKey = strings.TrimSpace(flags.secretKey)
	}
	if fs.Changed("session-token") {
		cfg.SessionToken = strings.TrimSpace(flags.sessionToken)
	}
	if fs.Changed("ca-cert") {
		cfg.CACert = strings.TrimSpace(flags.caCert)
	}
	if fs.Changed("insecure") {
		cfg.Insecure = flags.insecure
	}
}

func lookupFirstNonEmpty(lookup func(string) (string, bool), keys ...string) string {
	for _, k := range keys {
		if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func validateS3Addr(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return usageErrorf("invalid server address %q: %v", raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return usageErrorf("invalid server address %q: expected http:// or https:// URL", raw)
	}
	return nil
}

func resolveS3OutputFormat(fs *pflag.FlagSet, flags *s3FlagValues, lookup func(string) (string, bool)) (OutputFormat, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if fs == nil || !fs.Changed("quiet") {
		if v, ok := lookup("SNOWY_QUIET"); ok && strings.TrimSpace(v) != "" {
			if _, err := parseBoolValue("SNOWY_QUIET", v); err != nil {
				return "", usageError(err.Error())
			}
		}
	}
	raw := string(OutputTable)
	if v, ok := lookup("SNOWY_OUTPUT"); ok && strings.TrimSpace(v) != "" {
		raw = strings.TrimSpace(v)
	}
	if fs != nil && fs.Changed("output") && flags != nil {
		raw = strings.TrimSpace(flags.output)
	}
	return ParseOutputFormat(raw)
}

func buildS3HTTPClient(cfg S3ClientConfig) (*http.Client, error) {
	tlsCfg, err := buildClientTLSConfig(cfg.CACert, cfg.Insecure)
	if err != nil {
		return nil, err
	}

	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	tr.TLSClientConfig = tlsCfg

	return &http.Client{Transport: tr}, nil
}

// newS3Client constructs an aws-sdk-go-v2 S3 client configured for path-style SnowyS3 endpoints
// with ~/.aws/config, ~/.aws/credentials, and EC2 IMDS explicitly disabled.
func newS3Client(ctx context.Context, cfg S3ClientConfig) (*s3.Client, *http.Client, error) {
	hc, err := buildS3HTTPClient(cfg)
	if err != nil {
		return nil, nil, err
	}

	awsCfg, err := config.LoadDefaultConfig(
		ctx,
		config.WithRegion(defaultS3Region),
		config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, cfg.SessionToken),
		),
		config.WithHTTPClient(hc),
		config.WithSharedConfigFiles([]string{}),
		config.WithSharedCredentialsFiles([]string{}),
		config.WithEC2IMDSClientEnableState(imds.ClientDisabled),
		config.WithLogger(logging.Nop{}),
	)
	if err != nil {
		hc.CloseIdleConnections()
		return nil, nil, fmt.Errorf("configure S3 client: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(cfg.Addr)
		o.UsePathStyle = true
		// Only calculate request checksums when explicitly requested (e.g. --checksum-algorithm)
		// or required by the S3 operation, so plain uploads do not persist unsolicited checksums.
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})
	return client, hc, nil
}

func signS3HTTPRequest(ctx context.Context, cfg S3ClientConfig, req *http.Request, payloadHash string) error {
	signer := v4.NewSigner()
	creds := aws.Credentials{
		AccessKeyID:     cfg.AccessKeyID,
		SecretAccessKey: cfg.SecretAccessKey,
		SessionToken:    cfg.SessionToken,
	}
	return signer.SignHTTP(
		ctx,
		creds,
		req,
		payloadHash,
		"s3",
		defaultS3Region,
		time.Now().UTC(),
		func(o *v4.SignerOptions) {
			o.DisableURIPathEscaping = true
		},
	)
}

// s3CLIError wraps a formatted single-sentence S3 error while preserving HTTP status
// and S3 error code metadata for structured CLI exit code classification.
type s3CLIError struct {
	StatusCode int
	Code       string
	Message    string
	Err        error
}

func (e *s3CLIError) Error() string {
	return e.Message
}

func (e *s3CLIError) Unwrap() error {
	return e.Err
}

// formatS3Error formats an AWS SDK v2 or HTTP transport error into a single clean sentence
// without multi-line Smithy operation dumps.
func formatS3Error(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "S3 request timed out."
	}
	if errors.Is(err, context.Canceled) {
		return "S3 request canceled."
	}

	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := collapseWhitespace(apiErr.ErrorCode())
		msg := collapseWhitespace(apiErr.ErrorMessage())
		if code != "" && msg != "" {
			return fmt.Sprintf("S3 error (%s): %s", code, ensureSentence(msg))
		}
		if code != "" {
			return fmt.Sprintf("S3 error (%s).", code)
		}
	}

	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) {
		status := respErr.HTTPStatusCode()
		text := http.StatusText(status)
		if text != "" {
			return fmt.Sprintf("S3 request failed with HTTP %d %s.", status, text)
		}
		return fmt.Sprintf("S3 request failed with HTTP %d.", status)
	}

	var opErr *smithy.OperationError
	if errors.As(err, &opErr) && opErr.Unwrap() != nil {
		err = opErr.Unwrap()
	}

	clean := collapseWhitespace(err.Error())
	if clean == "" {
		return "S3 request failed."
	}
	return fmt.Sprintf("S3 request failed: %s", ensureSentence(clean))
}

func formatS3ErrorValue(err error) error {
	if err == nil {
		return nil
	}
	var status int
	var code string
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code = collapseWhitespace(apiErr.ErrorCode())
	}
	var respErr *awshttp.ResponseError
	if errors.As(err, &respErr) {
		status = respErr.HTTPStatusCode()
	}
	return &s3CLIError{
		StatusCode: status,
		Code:       code,
		Message:    formatS3Error(err),
		Err:        err,
	}
}

type s3XMLErrorBody struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

// s3RawHTTPError carries structured status/code metadata for direct SigV4 HTTP calls
// (e.g. RenameObject) while formatting as a single sentence.
type s3RawHTTPError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *s3RawHTTPError) Error() string {
	return e.Message
}

func formatRawS3HTTPError(status int, body []byte) error {
	var code string
	var xmlErr s3XMLErrorBody
	if len(body) > 0 && xml.Unmarshal(body, &xmlErr) == nil {
		code = collapseWhitespace(xmlErr.Code)
	}
	return &s3RawHTTPError{
		StatusCode: status,
		Code:       code,
		Message:    formatRawS3HTTPErrorMessage(status, body),
	}
}

func isInvalidBucketStateError(err error) bool {
	var rawErr *s3RawHTTPError
	if errors.As(err, &rawErr) {
		return rawErr.StatusCode == http.StatusBadRequest && rawErr.Code == "InvalidBucketState"
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode() == "InvalidBucketState"
	}
	return false
}

func formatRawS3HTTPErrorMessage(status int, body []byte) string {
	var xmlErr s3XMLErrorBody
	if len(body) > 0 && xml.Unmarshal(body, &xmlErr) == nil {
		code := collapseWhitespace(xmlErr.Code)
		msg := collapseWhitespace(xmlErr.Message)
		if code != "" && msg != "" {
			return fmt.Sprintf("S3 error (%s): %s", code, ensureSentence(msg))
		}
		if code != "" {
			return fmt.Sprintf("S3 error (%s).", code)
		}
	}
	if text := http.StatusText(status); text != "" {
		return fmt.Sprintf("S3 request failed with HTTP %d %s.", status, text)
	}
	return fmt.Sprintf("S3 request failed with HTTP %d.", status)
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func ensureSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	last := s[len(s)-1]
	if last == '.' || last == '!' || last == '?' {
		return s
	}
	return s + "."
}
