package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/storage/layout"
)

// Structured process exit codes returned by Execute and ExecuteContext.
const (
	ExitOK       = 0
	ExitGeneral  = 1
	ExitUsage    = 2
	ExitAuth     = 3
	ExitNotFound = 4
	ExitConflict = 5
)

// CLIError carries a structured exit code, machine-readable error code, optional HTTP status,
// and optional validation field errors for consistent exit codes and `-o json` error envelopes.
type CLIError struct {
	ExitCode int
	Code     string
	Status   int
	Message  string
	Errors   map[string][]string
	Details  any
	Err      error
}

func (e *CLIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *CLIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type jsonErrorEnvelope struct {
	Error jsonErrorDetail `json:"error" yaml:"error"`
}

type jsonErrorDetail struct {
	Code    string              `json:"code" yaml:"code"`
	Status  int                 `json:"status,omitempty" yaml:"status,omitempty"`
	Message string              `json:"message" yaml:"message"`
	Errors  map[string][]string `json:"errors,omitempty" yaml:"errors,omitempty"`
	Details any                 `json:"details,omitempty" yaml:"details,omitempty"`
}

func withErrorDetails(err error, details any) error {
	if err == nil || details == nil {
		return err
	}
	ce := classifyError(err)
	ce.Details = details
	ce.Err = err
	return &ce
}

func usageError(msg string) error {
	return &CLIError{ExitCode: ExitUsage, Code: "invalid_argument", Message: msg}
}

func usageErrorf(format string, args ...any) error {
	return usageError(fmt.Sprintf(format, args...))
}

func authError(msg string) error {
	return &CLIError{ExitCode: ExitAuth, Code: "unauthorized", Message: msg}
}

func notFoundError(msg string) error {
	return &CLIError{ExitCode: ExitNotFound, Code: "not_found", Message: msg}
}

func notFoundErrorf(format string, args ...any) error {
	return notFoundError(fmt.Sprintf(format, args...))
}

func conflictError(msg string) error {
	return &CLIError{ExitCode: ExitConflict, Code: "conflict", Message: msg}
}

func conflictErrorf(format string, args ...any) error {
	return conflictError(fmt.Sprintf(format, args...))
}

// classifyError maps any command error into a deterministic CLIError exit code and metadata.
func classifyError(err error) CLIError {
	if err == nil {
		return CLIError{ExitCode: ExitOK}
	}

	var cliErr *CLIError
	if errors.As(err, &cliErr) {
		out := *cliErr
		if out.Message == "" {
			out.Message = err.Error()
		}
		if out.Code == "" {
			out.Code = defaultCodeForExit(out.ExitCode)
		}
		if out.ExitCode == 0 {
			out.ExitCode = ExitGeneral
		}
		return out
	}

	var apiErr *APIError
	if errors.As(err, &apiErr) {
		exitCode, code := classifyHTTPStatus(apiErr.StatusCode)
		msg := apiErr.Error()
		if len(apiErr.Errors) > 0 || apiErr.RunID != "" {
			msg = apiErr.baseMessage()
		}
		var details any
		if apiErr.RunID != "" {
			details = map[string]any{"run_id": apiErr.RunID}
		}
		return CLIError{
			ExitCode: exitCode,
			Code:     code,
			Status:   apiErr.StatusCode,
			Message:  msg,
			Errors:   apiErr.Errors,
			Details:  details,
			Err:      err,
		}
	}

	var s3Err *s3CLIError
	if errors.As(err, &s3Err) {
		exitCode, code := classifyS3Error(s3Err.StatusCode, s3Err.Code)
		var details any
		if s3Err.Code != "" {
			details = map[string]any{"s3_code": s3Err.Code}
		}
		return CLIError{
			ExitCode: exitCode,
			Code:     code,
			Status:   s3Err.StatusCode,
			Message:  s3Err.Error(),
			Details:  details,
			Err:      err,
		}
	}

	var rawS3Err *s3RawHTTPError
	if errors.As(err, &rawS3Err) {
		exitCode, code := classifyS3Error(rawS3Err.StatusCode, rawS3Err.Code)
		var details any
		if rawS3Err.Code != "" {
			details = map[string]any{"s3_code": rawS3Err.Code}
		}
		return CLIError{
			ExitCode: exitCode,
			Code:     code,
			Status:   rawS3Err.StatusCode,
			Message:  rawS3Err.Error(),
			Details:  details,
			Err:      err,
		}
	}

	if errors.Is(err, layout.ErrLocked) {
		return CLIError{
			ExitCode: ExitConflict,
			Code:     "lock_held",
			Message:  err.Error(),
			Err:      err,
		}
	}

	if errors.Is(err, os.ErrNotExist) {
		return CLIError{
			ExitCode: ExitNotFound,
			Code:     "not_found",
			Message:  err.Error(),
			Err:      err,
		}
	}

	if isCobraUsageError(err.Error()) {
		return CLIError{
			ExitCode: ExitUsage,
			Code:     "invalid_usage",
			Message:  err.Error(),
			Err:      err,
		}
	}

	return CLIError{
		ExitCode: ExitGeneral,
		Code:     "runtime_error",
		Message:  err.Error(),
		Err:      err,
	}
}

func classifyHTTPStatus(status int) (int, string) {
	switch status {
	case http.StatusBadRequest:
		return ExitUsage, "bad_request"
	case http.StatusRequestEntityTooLarge:
		return ExitUsage, "payload_too_large"
	case http.StatusUnprocessableEntity:
		return ExitUsage, "validation_error"
	case http.StatusUnauthorized:
		return ExitAuth, "unauthorized"
	case http.StatusForbidden:
		return ExitAuth, "forbidden"
	case http.StatusNotFound:
		return ExitNotFound, "not_found"
	case http.StatusConflict:
		return ExitConflict, "conflict"
	case http.StatusPreconditionFailed:
		return ExitConflict, "precondition_failed"
	case http.StatusTooManyRequests:
		return ExitGeneral, "rate_limited"
	default:
		if status >= 500 {
			return ExitGeneral, "server_error"
		}
		if status >= 400 {
			return ExitUsage, "client_error"
		}
		return ExitGeneral, "runtime_error"
	}
}

func classifyS3Error(status int, s3Code string) (int, string) {
	switch s3Code {
	case "AccessDenied":
		return ExitAuth, "forbidden"
	case "SignatureDoesNotMatch", "InvalidAccessKeyId", "ExpiredToken", "InvalidToken", "AuthorizationHeaderMalformed":
		return ExitAuth, "unauthorized"
	case "NoSuchBucket", "NoSuchKey", "NoSuchVersion", "NoSuchUpload", "NotFound",
		"NoSuchTagSet", "NoSuchLifecycleConfiguration",
		"ServerSideEncryptionConfigurationNotFoundError", "NoSuchObjectLockConfiguration",
		"NoSuchWebsiteConfiguration", "NoSuchPublicAccessBlockConfiguration":
		return ExitNotFound, "not_found"
	case "BucketAlreadyExists", "BucketAlreadyOwnedByYou", "BucketNotEmpty", "PreconditionFailed", "ConditionalRequestConflict":
		return ExitConflict, "conflict"
	case "InvalidArgument", "InvalidBucketName", "InvalidBucketState", "InvalidRequest", "MalformedXML", "InvalidDigest", "BadDigest":
		return ExitUsage, "invalid_argument"
	}
	if status > 0 {
		return classifyHTTPStatus(status)
	}
	return ExitGeneral, "s3_error"
}

func defaultCodeForExit(code int) string {
	switch code {
	case ExitUsage:
		return "invalid_argument"
	case ExitAuth:
		return "unauthorized"
	case ExitNotFound:
		return "not_found"
	case ExitConflict:
		return "conflict"
	default:
		return "runtime_error"
	}
}

func isCobraUsageError(msg string) bool {
	lower := strings.ToLower(msg)
	prefixes := []string{
		"unknown flag:",
		"unknown shorthand flag:",
		"unknown command ",
		"flag needs an argument:",
		"accepts ",
		"requires at least ",
		"requires at most ",
		"invalid argument ",
		"required flag(s)",
		"if any flags in the group",
		"at least one of the flags in the group",
		"bad flag syntax:",
		"flag accessed but not defined:",
		"invalid syntax ",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return strings.Contains(lower, "invalid argument") && strings.Contains(lower, "for \"--")
}

// writeErrorOutput renders err to errOut (as a JSON or YAML error envelope when structured
// output is requested, or plain "Error: ...\n" otherwise) and returns its structured exit code.
func writeErrorOutput(errOut io.Writer, format OutputFormat, err error) int {
	ce := classifyError(err)
	if format == OutputJSON || format == OutputYAML {
		env := jsonErrorEnvelope{
			Error: jsonErrorDetail{
				Code:    ce.Code,
				Status:  ce.Status,
				Message: ce.Message,
				Errors:  ce.Errors,
				Details: ce.Details,
			},
		}
		if format == OutputJSON {
			enc := json.NewEncoder(errOut)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			_ = enc.Encode(env)
			return ce.ExitCode
		}
		if raw, mErr := yaml.Marshal(env); mErr == nil {
			_, _ = errOut.Write(raw)
			return ce.ExitCode
		}
	}
	_, _ = fmt.Fprintf(errOut, "Error: %v\n", err)
	return ce.ExitCode
}

// requestedErrorOutputFormat determines whether structured JSON or YAML error output
// was requested via -o/--output on cmd, raw CLI args, or SNOWY_OUTPUT.
func requestedErrorOutputFormat(cmd *cobra.Command, args []string, lookup envLookup) OutputFormat {
	raw := ""
	switch {
	case cmd != nil && lookupCmdFlagAny(cmd, "output") != nil && lookupCmdFlagAny(cmd, "output").Changed:
		raw = lookupCmdFlagAny(cmd, "output").Value.String()
	default:
		if argVal, ok := scanOutputFlagArg(args); ok {
			raw = argVal
		} else {
			if lookup == nil {
				lookup = os.LookupEnv
			}
			if v, ok := lookup("SNOWY_OUTPUT"); ok {
				raw = v
			}
		}
	}
	switch OutputFormat(strings.ToLower(strings.TrimSpace(raw))) {
	case OutputJSON:
		return OutputJSON
	case OutputYAML:
		return OutputYAML
	case OutputTable, OutputXML:
		return OutputTable
	default:
		return OutputTable
	}
}

func scanOutputFlagArg(args []string) (string, bool) {
	var found string
	var ok bool
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if arg == "--output" {
			if i+1 < len(args) {
				i++
				found, ok = args[i], true
			}
			continue
		}
		if v, has := strings.CutPrefix(arg, "--output="); has {
			found, ok = v, true
			continue
		}
		if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") || len(arg) <= 1 {
			continue
		}
		if val, consumedNext, matched := scanShortOutputCluster(arg[1:], args, i); matched {
			found, ok = val, true
			if consumedNext {
				i++
			}
		} else if consumedNext {
			i++
		}
	}
	return found, ok
}

// scanShortOutputCluster inspects a single-dash shorthand flag token (without leading '-')
// such as "o", "o=json", "ojson", "qo", "qo=json", or "qojson".
func scanShortOutputCluster(cluster string, args []string, idx int) (val string, consumedNext, matched bool) {
	for j := 0; j < len(cluster); j++ {
		ch := cluster[j]
		if ch == 'o' {
			tail := cluster[j+1:]
			if tail == "" {
				if idx+1 < len(args) {
					return args[idx+1], true, true
				}
				return "", false, false
			}
			if eqVal, hasEq := strings.CutPrefix(tail, "="); hasEq {
				return eqVal, false, true
			}
			return tail, false, true
		}
		// -f is the only other value-taking shorthand flag; its remainder (or next arg) is a filename.
		if ch == 'f' {
			if j+1 == len(cluster) && idx+1 < len(args) {
				return "", true, false
			}
			return "", false, false
		}
	}
	return "", false, false
}
