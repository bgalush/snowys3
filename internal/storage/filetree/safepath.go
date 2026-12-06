package filetree

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/bgalush/snowys3/internal/storage"
)

const stagingDirName = ".snowy-staging"

// SafePath validates an S3 object key for POSIX filetree containment and returns
// the canonical relative slash-separated path, or ErrInvalidKey.
func SafePath(key string) (string, error) {
	if key == "" {
		return "", fmt.Errorf("%w: empty key", storage.ErrInvalidKey)
	}
	if !utf8.ValidString(key) {
		return "", fmt.Errorf("%w: key is not valid UTF-8", storage.ErrInvalidKey)
	}
	if strings.IndexByte(key, 0) >= 0 {
		return "", fmt.Errorf("%w: key contains null byte", storage.ErrInvalidKey)
	}
	if strings.IndexByte(key, '\\') >= 0 {
		return "", fmt.Errorf("%w: key contains backslash", storage.ErrInvalidKey)
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return "", fmt.Errorf("%w: key has leading or trailing slash", storage.ErrInvalidKey)
	}

	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" {
			return "", fmt.Errorf("%w: key contains empty segment", storage.ErrInvalidKey)
		}
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: key contains dot segment %q", storage.ErrInvalidKey, seg)
		}
		if strings.HasPrefix(seg, ".snowy") {
			return "", fmt.Errorf("%w: key contains reserved .snowy segment %q", storage.ErrInvalidKey, seg)
		}
	}

	return key, nil
}
