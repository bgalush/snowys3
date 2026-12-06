package cli

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// ByteRate expresses a throughput cap such as "100MiB/min" or "10MiB/s".
type ByteRate struct {
	Bytes int64
	Per   time.Duration
}

// ParseByteSize parses non-negative byte sizes supporting plain integers,
// IEC binary units (KiB, MiB, GiB, TiB, PiB), and SI units (B, KB, MB, GB, TB, PB).
func ParseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("byte size must not be empty")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("byte size %q must not be negative", raw)
	}

	idx := 0
	for idx < len(s) && s[idx] >= '0' && s[idx] <= '9' {
		idx++
	}
	if idx == 0 {
		return 0, fmt.Errorf("invalid byte size %q", raw)
	}

	num, err := strconv.ParseInt(s[:idx], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
	}

	unit := strings.ToLower(strings.TrimSpace(s[idx:]))
	var mult int64
	switch unit {
	case "", "b":
		mult = 1
	case "kib":
		mult = 1 << 10
	case "mib":
		mult = 1 << 20
	case "gib":
		mult = 1 << 30
	case "tib":
		mult = 1 << 40
	case "pib":
		mult = 1 << 50
	case "k", "kb":
		mult = 1_000
	case "m", "mb":
		mult = 1_000_000
	case "g", "gb":
		mult = 1_000_000_000
	case "t", "tb":
		mult = 1_000_000_000_000
	case "p", "pb":
		mult = 1_000_000_000_000_000
	default:
		return 0, fmt.Errorf("unknown byte size unit %q in %q", s[idx:], raw)
	}

	if num > 0 && num > math.MaxInt64/mult {
		return 0, fmt.Errorf("byte size %q overflows int64", raw)
	}
	return num * mult, nil
}

// ParseDuration parses non-negative Go durations plus optional day prefixes (e.g. "7d", "1d12h").
func ParseDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("duration must not be empty")
	}
	if strings.HasPrefix(s, "-") {
		return 0, fmt.Errorf("duration %q must not be negative", raw)
	}
	if s == "0" {
		return 0, nil
	}

	var total time.Duration
	rest := s
	if dIdx := strings.IndexByte(rest, 'd'); dIdx >= 0 {
		dayPart := rest[:dIdx]
		if dayPart == "" {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		days, err := strconv.ParseInt(dayPart, 10, 64)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		const day = 24 * time.Hour
		if days > math.MaxInt64/int64(day) {
			return 0, fmt.Errorf("duration %q overflows", raw)
		}
		total = time.Duration(days) * day
		rest = rest[dIdx+1:]
		if strings.ContainsRune(rest, 'd') {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
	}

	if rest != "" {
		sub, err := time.ParseDuration(rest)
		if err != nil || sub < 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		if total > time.Duration(math.MaxInt64)-sub {
			return 0, fmt.Errorf("duration %q overflows", raw)
		}
		total += sub
	}

	return total, nil
}

// ParseByteRate parses throughput rates like "100MiB/min", "10MiB/s", or "0" (unlimited).
func ParseByteRate(raw string) (ByteRate, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ByteRate{}, errors.New("byte rate must not be empty")
	}
	if s == "0" {
		return ByteRate{}, nil
	}

	sizePart, unitPart, ok := strings.Cut(s, "/")
	if !ok {
		return ByteRate{}, fmt.Errorf("invalid byte rate %q: expected <size>/<s|min|h>", raw)
	}

	bytes, err := ParseByteSize(sizePart)
	if err != nil || bytes <= 0 {
		return ByteRate{}, fmt.Errorf("invalid byte rate %q: size must be positive", raw)
	}

	var per time.Duration
	switch strings.ToLower(strings.TrimSpace(unitPart)) {
	case "s", "sec", "second":
		per = time.Second
	case "m", "min", "minute":
		per = time.Minute
	case "h", "hr", "hour":
		per = time.Hour
	default:
		return ByteRate{}, fmt.Errorf("invalid byte rate unit %q in %q: expected s, min, or h", unitPart, raw)
	}

	return ByteRate{Bytes: bytes, Per: per}, nil
}

func parseBoolValue(name, raw string) (bool, error) {
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("invalid boolean for %s: %q", name, raw)
	}
	return v, nil
}

func parseCSV(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var out []string
	for part := range strings.SplitSeq(trimmed, ",") {
		if item := strings.TrimSpace(part); item != "" {
			out = append(out, item)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}
