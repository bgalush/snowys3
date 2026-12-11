package apireq

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"go.laravel.com/web"
)

// DefaultMaxJSONBytes is the default 64 KiB body cap for Control-Plane JSON configuration payloads.
const DefaultMaxJSONBytes int64 = 64 << 10

// DecodeStrictJSON reads and decodes a single JSON value from r.Body into T, enforcing:
//   - a strict byte limit of maxBytes (returning 413 Request Entity Too Large when exceeded),
//   - empty body handling (returning zero T when allowEmpty is true, else 400 Bad Request),
//   - DisallowUnknownFields() and single-value trailing-token rejection (returning 400 Bad Request).
func DecodeStrictJSON[T any](r *web.Request, maxBytes int64, allowEmpty bool) (T, error) {
	var zero T
	if maxBytes <= 0 {
		maxBytes = DefaultMaxJSONBytes
	}

	var raw []byte
	if r != nil && r.Body != nil {
		var err error
		raw, err = io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
		if err != nil {
			var webErr *web.Error
			if errors.As(err, &webErr) {
				if webErr.Status == http.StatusRequestEntityTooLarge {
					return zero, web.Errorf(http.StatusRequestEntityTooLarge, "Request body exceeds maximum size of %d bytes.", maxBytes)
				}
				return zero, webErr
			}
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				return zero, web.Errorf(http.StatusRequestEntityTooLarge, "Request body exceeds maximum size of %d bytes.", maxBytes)
			}
			return zero, web.Errorf(http.StatusBadRequest, "Failed to read request body.")
		}
	}
	if int64(len(raw)) > maxBytes {
		return zero, web.Errorf(http.StatusRequestEntityTooLarge, "Request body exceeds maximum size of %d bytes.", maxBytes)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if allowEmpty {
			return zero, nil
		}
		return zero, web.Errorf(http.StatusBadRequest, "Request body must be a valid JSON object.")
	}
	if trimmed[0] != '{' {
		return zero, web.Errorf(http.StatusBadRequest, "Request body must be a valid JSON object.")
	}

	var out T
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return zero, web.Errorf(http.StatusBadRequest, "Invalid JSON request body: %v", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return zero, web.Errorf(http.StatusBadRequest, "Unexpected trailing JSON content.")
	}
	return out, nil
}
