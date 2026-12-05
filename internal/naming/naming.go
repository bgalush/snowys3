package naming

import (
	"net/netip"
	"strings"
)

var (
	reservedBucketPrefixes = []string{
		"xn--",
		"sthree-",
		"amzn-s3-demo-",
	}
	reservedBucketSuffixes = []string{
		"-s3alias",
		"--ol-s3",
		".mrap",
		"--x-s3",
		"--table-s3",
	}
)

// ValidBucketName reports whether name satisfies AWS general-purpose S3 bucket
// naming rules and is not the sole reserved control-plane name ("snowy").
func ValidBucketName(name string) bool {
	if len(name) < 3 || len(name) > 63 || name == "snowy" {
		return false
	}
	if !isLowerAlnum(name[0]) || !isLowerAlnum(name[len(name)-1]) {
		return false
	}

	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isLowerAlnum(c) && c != '-' && c != '.' {
			return false
		}
		if i > 0 {
			prev := name[i-1]
			if c == '.' && (prev == '.' || prev == '-') {
				return false
			}
			if c == '-' && prev == '.' {
				return false
			}
		}
	}

	for _, p := range reservedBucketPrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	for _, s := range reservedBucketSuffixes {
		if strings.HasSuffix(name, s) {
			return false
		}
	}

	if addr, err := netip.ParseAddr(name); err == nil && addr.Is4() {
		return false
	}

	return true
}

// ValidResourceSlug reports whether slug matches the 2-63 char lowercase
// alphanumeric/hyphen format required for usernames, keys, tokens, and profiles.
func ValidResourceSlug(slug string) bool {
	if len(slug) < 2 || len(slug) > 63 {
		return false
	}
	if !isLowerAlnum(slug[0]) || !isLowerAlnum(slug[len(slug)-1]) {
		return false
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}
