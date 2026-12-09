package webhook

import "strings"

const (
	// TargetARNPrefix is the deterministic ARN prefix for admin-managed webhook targets.
	TargetARNPrefix = "arn:snowy:webhook::"
)

// TargetARN returns the deterministic ARN ("arn:snowy:webhook::<name>") for a webhook target.
func TargetARN(name string) string {
	return TargetARNPrefix + name
}

// ParseTargetARN extracts and validates the webhook target name from an arn:snowy:webhook::<name> ARN.
func ParseTargetARN(arn string) (string, bool) {
	name, ok := strings.CutPrefix(arn, TargetARNPrefix)
	if !ok || !ValidTargetName(name) {
		return "", false
	}
	return name, true
}

// ValidTargetName reports whether name is a valid lowercase DNS-label/slug webhook target name
// (1-63 chars, lowercase ASCII letters/digits/hyphens, starting and ending with a letter or digit).
func ValidTargetName(name string) bool {
	if len(name) < 1 || len(name) > 63 {
		return false
	}
	if !isLowerAlnum(name[0]) || !isLowerAlnum(name[len(name)-1]) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}
