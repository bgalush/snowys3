package server

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// ProxyResolver evaluates trusted reverse-proxy headers and effective external base URLs
// consistently across both the /snowy* Control Plane and the / S3 data plane.
type ProxyResolver struct {
	trustAll  bool
	networks  []netip.Prefix
	publicURL string
}

// NewProxyResolver parses trusted proxy IPs/CIDRs (or "*") and an optional explicit public URL.
func NewProxyResolver(trustedProxies []string, publicURL string) (*ProxyResolver, error) {
	r := &ProxyResolver{}

	for _, entry := range trustedProxies {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if entry == "*" {
			r.trustAll = true
			r.networks = nil
			break
		}

		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			addr, addrErr := netip.ParseAddr(entry)
			if addrErr != nil {
				return nil, fmt.Errorf("invalid trusted proxy %q: must be an IP address, CIDR prefix, or '*'", entry)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		} else {
			addr := prefix.Addr().Unmap()
			bits := prefix.Bits()
			if prefix.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			prefix = netip.PrefixFrom(addr, bits).Masked()
		}
		r.networks = append(r.networks, prefix)
	}

	if trimmed := strings.TrimSpace(publicURL); trimmed != "" {
		parsed, err := url.Parse(trimmed)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return nil, fmt.Errorf("invalid public URL %q: must be an http:// or https:// URL with a hostname", publicURL)
		}
		r.publicURL = strings.TrimRight(parsed.String(), "/")
	}

	return r, nil
}

// TrustsPeer reports whether remoteAddr belongs to a configured trusted proxy.
func (r *ProxyResolver) TrustsPeer(remoteAddr string) bool {
	if r == nil {
		return false
	}
	peer, ok := parsePeerAddr(remoteAddr)
	if !ok {
		return false
	}
	return r.trustsAddr(peer)
}

func (r *ProxyResolver) trustsAddr(addr netip.Addr) bool {
	if r.trustAll {
		return true
	}
	for _, netPrefix := range r.networks {
		if netPrefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP returns the visitor's IP address, honoring X-Forwarded-For only from trusted proxies.
func (r *ProxyResolver) ClientIP(req *http.Request) string {
	peer, ok := parsePeerAddr(req.RemoteAddr)
	if !ok {
		return req.RemoteAddr
	}
	if r == nil || !r.trustsAddr(peer) {
		return peer.String()
	}

	var chain []netip.Addr
	for _, hdr := range req.Header.Values("X-Forwarded-For") {
		for part := range strings.SplitSeq(hdr, ",") {
			if addr, valid := parsePeerAddr(strings.TrimSpace(part)); valid {
				chain = append(chain, addr)
			}
		}
	}
	if len(chain) == 0 {
		return peer.String()
	}

	for i := len(chain) - 1; i >= 0; i-- {
		isProxy := r.trustsAddr(chain[i])
		if r.trustAll {
			isProxy = chain[i] == peer
		}
		if !isProxy {
			return chain[i].String()
		}
	}
	return chain[0].String()
}

// EffectiveScheme returns the external request scheme ("http" or "https"),
// honoring unambiguous X-Forwarded-Proto only from trusted reverse proxies.
func (r *ProxyResolver) EffectiveScheme(req *http.Request) string {
	scheme := "http"
	if req != nil && req.TLS != nil {
		scheme = "https"
	}
	if r != nil && req != nil && r.TrustsPeer(req.RemoteAddr) {
		if proto, ok := unambiguousForwardedValue(req.Header.Values("X-Forwarded-Proto")); ok &&
			(strings.EqualFold(proto, "http") || strings.EqualFold(proto, "https")) {
			return strings.ToLower(proto)
		}
	}
	return scheme
}

// EffectiveBaseURL resolves the external base URL in strict priority:
// (1) explicit --public-url, (2) unambiguous trusted X-Forwarded-Proto/Host, (3) request Host + TLS state.
func (r *ProxyResolver) EffectiveBaseURL(req *http.Request) string {
	if r != nil && r.publicURL != "" {
		return r.publicURL
	}

	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}

	host := req.Host
	if r != nil && r.TrustsPeer(req.RemoteAddr) {
		if proto, ok := unambiguousForwardedValue(req.Header.Values("X-Forwarded-Proto")); ok &&
			(strings.EqualFold(proto, "http") || strings.EqualFold(proto, "https")) {
			scheme = strings.ToLower(proto)
		}
		if xfh, ok := unambiguousForwardedValue(req.Header.Values("X-Forwarded-Host")); ok && isValidHost(xfh) {
			host = xfh
		}
	}

	if !isValidHost(host) {
		host = "localhost"
	}

	return scheme + "://" + host
}

// SanitizeForwardedRequest removes ambiguous multi-value X-Forwarded-Host/Proto headers
// on requests from trusted proxies so downstream framework proxy logic cannot select a
// client-injected first entry when a proxy appends rather than overwrites headers.
func (r *ProxyResolver) SanitizeForwardedRequest(req *http.Request) *http.Request {
	if r == nil || !r.TrustsPeer(req.RemoteAddr) {
		return req
	}

	hostVals := req.Header.Values("X-Forwarded-Host")
	protoVals := req.Header.Values("X-Forwarded-Proto")

	dropHost := len(hostVals) > 0 && !isUnambiguousForwarded(hostVals)
	dropProto := len(protoVals) > 0 && !isUnambiguousForwarded(protoVals)
	if !dropHost && !dropProto {
		return req
	}

	cloned := req.Clone(req.Context())
	if dropHost {
		cloned.Header.Del("X-Forwarded-Host")
	}
	if dropProto {
		cloned.Header.Del("X-Forwarded-Proto")
	}
	return cloned
}

func isUnambiguousForwarded(values []string) bool {
	_, ok := unambiguousForwardedValue(values)
	return ok
}

// unambiguousForwardedValue returns the forwarded value only when every header instance
// and comma-separated token agrees on a single non-empty value.
func unambiguousForwardedValue(values []string) (string, bool) {
	var single string
	for _, hdr := range values {
		for part := range strings.SplitSeq(hdr, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			if single == "" {
				single = token
				continue
			}
			if !strings.EqualFold(single, token) {
				return "", false
			}
		}
	}
	if single == "" {
		return "", false
	}
	return single, true
}

func parsePeerAddr(raw string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap(), true
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isValidHost(value string) bool {
	if value == "" {
		return false
	}

	host, port := value, ""
	if rest, bracketed := strings.CutPrefix(value, "["); bracketed {
		address, after, closed := strings.Cut(rest, "]")
		if _, err := netip.ParseAddr(address); err != nil || !closed {
			return false
		}
		host, port = "", after
	} else if colon := strings.LastIndexByte(value, ':'); colon >= 0 {
		host, port = value[:colon], value[colon:]
		if host == "" {
			return false
		}
	}

	for _, b := range []byte(host) {
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '-' && b != '.' && b != '_' {
			return false
		}
	}

	if port == "" {
		return true
	}
	digits := strings.TrimPrefix(port, ":")
	if !strings.HasPrefix(port, ":") || len(digits) < 1 || len(digits) > 5 {
		return false
	}
	for _, b := range []byte(digits) {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
