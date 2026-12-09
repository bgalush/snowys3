package webhook

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

var (
	// ErrInvalidURL indicates a webhook URL failed syntax, scheme, userinfo, or host validation.
	ErrInvalidURL = errors.New("webhook: invalid URL")
	// ErrHTTPNotAllowed indicates an http:// URL was supplied without AllowHTTP enabled.
	ErrHTTPNotAllowed = errors.New("webhook: http:// URLs require --webhook-allow-http (or --dev)")
	// ErrBlockedIP indicates a literal or resolved IP address is blocked by SSRF policy.
	ErrBlockedIP = errors.New("webhook: destination IP is blocked by SSRF policy")
	// ErrInvalidCIDR indicates a configured allowed-CIDR entry could not be parsed.
	ErrInvalidCIDR = errors.New("webhook: invalid CIDR")
)

// PolicyOptions governs outbound webhook URL and destination IP validation.
type PolicyOptions struct {
	// AllowHTTP permits plain http:// destinations in addition to https://.
	AllowHTTP bool
	// AllowedCIDRs explicitly permits destination IPs inside these prefixes even when
	// they fall within otherwise blocked loopback, private, link-local, or reserved ranges.
	AllowedCIDRs []netip.Prefix
}

// DevLoopbackCIDRs returns the loopback CIDRs automatically allowed in --dev mode.
func DevLoopbackCIDRs() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
}

// specialBlockedPrefixes lists IANA special-purpose and reserved ranges beyond
// netip.Addr's built-in IsLoopback/IsPrivate/IsLinkLocal*/IsMulticast/IsUnspecified checks.
var specialBlockedPrefixes = []netip.Prefix{
	// IPv4 special-purpose ranges
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network" (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared Address Space / CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // Documentation TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // Documentation TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // Documentation TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved for future use + 255.255.255.255/32 broadcast (RFC 1112)

	// IPv6 special-purpose ranges
	netip.MustParsePrefix("::ffff:0:0/96"),  // IPv4-mapped IPv6 (defense in depth alongside Unmap)
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),       // Discard-Only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),      // Teredo tunneling (RFC 4380)
	netip.MustParsePrefix("2001:2::/48"),    // Benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:10::/28"),   // Deprecated ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),   // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:db8::/32"),  // Documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),      // 6to4 (can embed private IPv4, RFC 3056)
	netip.MustParsePrefix("fec0::/10"),      // Deprecated site-local (RFC 3879)
}

// ParseAllowedCIDRs parses a slice of CIDR strings (and/or bare IPs normalized to /32 or /128)
// into canonical unmapped netip.Prefix values.
func ParseAllowedCIDRs(raw []string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		p, err := parseSingleCIDR(trimmed)
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

// ParseAllowedCIDRsCSV splits a comma-separated CIDR list and parses every entry.
func ParseAllowedCIDRsCSV(csv string) ([]netip.Prefix, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	return ParseAllowedCIDRs(strings.Split(csv, ","))
}

func parseSingleCIDR(raw string) (netip.Prefix, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w %q: %w", ErrInvalidCIDR, raw, err)
		}
		if p.Addr().Is4In6() && p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%w %q: IPv4-mapped IPv6 prefix must have prefix length >= 96", ErrInvalidCIDR, raw)
		}
		return normalizePrefix(p), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w %q: expected CIDR notation (e.g. 10.0.0.0/8)", ErrInvalidCIDR, raw)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// MergeAllowedCIDRs combines multiple prefix slices into a deduplicated slice.
func MergeAllowedCIDRs(groups ...[]netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	for _, g := range groups {
		for _, p := range g {
			norm := normalizePrefix(p)
			if _, ok := seen[norm]; ok {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

// ValidateURL validates an outbound webhook URL against scheme, syntax, userinfo,
// control-character, and literal-IP SSRF rules. Hostnames are validated again at
// dial time after DNS resolution.
func ValidateURL(rawURL string, opts PolicyOptions) (*url.URL, error) {
	if rawURL == "" {
		return nil, fmt.Errorf("%w: URL must not be empty", ErrInvalidURL)
	}
	for _, r := range rawURL {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return nil, fmt.Errorf("%w: URL contains control characters", ErrInvalidURL)
		}
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed != rawURL {
		return nil, fmt.Errorf("%w: URL must not have leading or trailing whitespace", ErrInvalidURL)
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque URLs are not supported", ErrInvalidURL)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !opts.AllowHTTP {
			return nil, ErrHTTPNotAllowed
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q (must be https)", ErrInvalidURL, u.Scheme)
	}

	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is not allowed", ErrInvalidURL)
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: host must not be empty", ErrInvalidURL)
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return nil, fmt.Errorf("%w: host contains whitespace", ErrInvalidURL)
	}

	if portStr := u.Port(); portStr != "" {
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrInvalidURL, portStr)
		}
	}

	// If the URL directly targets a literal IP, enforce the SSRF IP policy immediately.
	if addr, ipErr := netip.ParseAddr(host); ipErr == nil {
		if err := CheckIP(addr, opts.AllowedCIDRs); err != nil {
			return nil, err
		}
	}

	u.Scheme = scheme
	return u, nil
}

// CheckIP verifies whether addr is permitted for outbound webhook delivery.
// It unmaps IPv4-mapped IPv6 addresses first, allows any IP explicitly matched
// by allowedCIDRs, and otherwise blocks loopback, private, link-local, CGNAT,
// multicast, unspecified, broadcast, documentation, and reserved ranges.
func CheckIP(addr netip.Addr, allowedCIDRs []netip.Prefix) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address", ErrBlockedIP)
	}
	// Zoned IPv6 addresses (e.g. fe80::1%eth0) are link-local scoped and never public.
	hasZone := addr.Zone() != ""
	unmapped := addr.Unmap()
	matchAddr := unmapped.WithZone("")

	for _, p := range allowedCIDRs {
		if normalizePrefix(p).Contains(matchAddr) {
			return nil
		}
	}

	if hasZone {
		return fmt.Errorf("%w: scoped IP %s is not allowed", ErrBlockedIP, addr)
	}
	if isBlockedIP(unmapped) {
		return fmt.Errorf("%w: %s is in a blocked range", ErrBlockedIP, unmapped)
	}
	return nil
}

func isBlockedIP(addr netip.Addr) bool {
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, prefix := range specialBlockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
