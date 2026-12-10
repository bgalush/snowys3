package actions

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
)

const (
	// DefaultPageLimit is the default item count per page for Control-Plane collection endpoints.
	DefaultPageLimit = 100

	// MaxPageLimit is the maximum allowed ?limit= value for Control-Plane collection endpoints.
	MaxPageLimit = 1000

	cursorVersion  = 1
	maxCursorBytes = 1024
)

// Page is the canonical paginated collection envelope returned by all Control-Plane list endpoints.
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// NewPage constructs a Page[T] guaranteeing Items is always a non-nil slice (serializing as [] when empty).
func NewPage[T any](items []T, nextCursor string) Page[T] {
	if items == nil {
		items = []T{}
	}
	return Page[T]{
		Items:      items,
		NextCursor: nextCursor,
	}
}

// PageQuery holds raw query string pagination parameters extracted from an HTTP request
// so actions can authorize callers before validating pagination inputs.
type PageQuery struct {
	LimitVals  []string
	CursorVals []string
}

// ExtractPageQuery captures raw limit and cursor query values from values.
func ExtractPageQuery(values url.Values) PageQuery {
	var q PageQuery
	if v, ok := values["limit"]; ok {
		q.LimitVals = append([]string(nil), v...)
	}
	if v, ok := values["cursor"]; ok {
		q.CursorVals = append([]string(nil), v...)
	}
	return q
}

type pageCursor struct {
	V int    `json:"v"`
	R string `json:"r"`
	S string `json:"s,omitempty"`
	K string `json:"k,omitempty"`
	I int64  `json:"i,omitempty"`
	T int64  `json:"t,omitempty"`
}

type parsedPage struct {
	Limit     int
	HasCursor bool
	Cursor    pageCursor
}

func parsePageQuery(q PageQuery, resource string) (parsedPage, error) {
	return parseScopedPageQuery(q, resource, "")
}

func parseScopedPageQuery(q PageQuery, resource, scope string) (parsedPage, error) {
	limit := DefaultPageLimit
	if len(q.LimitVals) > 1 {
		return parsedPage{}, invalidField("limit", "The limit query parameter must not be repeated.")
	}
	if len(q.LimitVals) == 1 {
		rawLimit := strings.TrimSpace(q.LimitVals[0])
		if rawLimit == "" {
			return parsedPage{}, invalidField("limit", fmt.Sprintf("The limit query parameter must be an integer between 1 and %d.", MaxPageLimit))
		}
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n <= 0 || n > MaxPageLimit {
			return parsedPage{}, invalidField("limit", fmt.Sprintf("The limit query parameter must be an integer between 1 and %d.", MaxPageLimit))
		}
		limit = n
	}

	if len(q.CursorVals) > 1 {
		return parsedPage{}, invalidField("cursor", "The cursor query parameter must not be repeated.")
	}
	if len(q.CursorVals) == 0 {
		return parsedPage{Limit: limit}, nil
	}
	rawCursor := strings.TrimSpace(q.CursorVals[0])
	if rawCursor == "" {
		return parsedPage{}, invalidField("cursor", "The cursor query parameter is invalid.")
	}

	cur, err := decodeCursor(rawCursor, resource, scope)
	if err != nil {
		return parsedPage{}, invalidField("cursor", "The cursor query parameter is invalid.")
	}
	return parsedPage{
		Limit:     limit,
		HasCursor: true,
		Cursor:    cur,
	}, nil
}

func encodeCursor(c pageCursor) string {
	c.V = cursorVersion
	data, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeCursor(raw, expectedResource, expectedScope string) (pageCursor, error) {
	if raw == "" || len(raw) > maxCursorBytes {
		return pageCursor{}, errors.New("invalid cursor length")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return pageCursor{}, err
	}
	var c pageCursor
	dec := json.NewDecoder(bytes.NewReader(decoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return pageCursor{}, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return pageCursor{}, errors.New("trailing cursor data")
	}
	if c.V != cursorVersion || c.R != expectedResource || c.S != expectedScope {
		return pageCursor{}, errors.New("mismatched cursor resource, scope, or version")
	}
	return c, nil
}

func validateStringKeyCursor(c pageCursor) error {
	if c.K == "" || c.I != 0 || c.T != 0 {
		return invalidField("cursor", "The cursor query parameter is invalid.")
	}
	return nil
}

func validateIntIDCursor(c pageCursor) error {
	if c.I <= 0 || c.K != "" || c.T != 0 {
		return invalidField("cursor", "The cursor query parameter is invalid.")
	}
	return nil
}

func validateCompositeStringIDCursor(c pageCursor) error {
	if c.I <= 0 || c.T != 0 {
		return invalidField("cursor", "The cursor query parameter is invalid.")
	}
	return nil
}

func validateBackupCursor(c pageCursor) error {
	if c.K == "" || c.I < 0 {
		return invalidField("cursor", "The cursor query parameter is invalid.")
	}
	return nil
}

func validateDeliveryCursor(c pageCursor) error {
	if c.K == "" || c.I <= 0 {
		return invalidField("cursor", "The cursor query parameter is invalid.")
	}
	return nil
}

// paginateOrderedSlice applies limit + opaque cursor pagination to an already-sorted slice.
// afterCursor returns true for items strictly after the cursor position.
func paginateOrderedSlice[T any](
	all []T,
	limit int,
	hasCursor bool,
	afterCursor func(T) bool,
	cursorFor func(T) pageCursor,
) Page[T] {
	filtered := all
	if hasCursor {
		start := len(all)
		for i, item := range all {
			if afterCursor(item) {
				start = i
				break
			}
		}
		filtered = all[start:]
	}

	if len(filtered) > limit {
		pageItems := make([]T, limit)
		copy(pageItems, filtered[:limit])
		next := encodeCursor(cursorFor(pageItems[limit-1]))
		return NewPage(pageItems, next)
	}

	pageItems := make([]T, len(filtered))
	copy(pageItems, filtered)
	return NewPage(pageItems, "")
}

// paginateByKeyOrFallback resumes right after the item matching isExactCursor,
// or (if that item was deleted/evicted between pages) at the first item matching fallbackAfter.
func paginateByKeyOrFallback[T any](
	all []T,
	limit int,
	hasCursor bool,
	isExactCursor func(T) bool,
	fallbackAfter func(T) bool,
	cursorFor func(T) pageCursor,
) Page[T] {
	filtered := all
	if hasCursor {
		start := -1
		for i, item := range all {
			if isExactCursor(item) {
				start = i + 1
				break
			}
		}
		if start < 0 {
			start = len(all)
			for i, item := range all {
				if fallbackAfter(item) {
					start = i
					break
				}
			}
		}
		if start > len(all) {
			start = len(all)
		}
		filtered = all[start:]
	}

	if len(filtered) > limit {
		pageItems := make([]T, limit)
		copy(pageItems, filtered[:limit])
		next := encodeCursor(cursorFor(pageItems[limit-1]))
		return NewPage(pageItems, next)
	}

	pageItems := make([]T, len(filtered))
	copy(pageItems, filtered)
	return NewPage(pageItems, "")
}
