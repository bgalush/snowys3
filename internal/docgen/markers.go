package docgen

import (
	"fmt"
	"strings"
)

// BeginMarker returns the HTML comment marker opening a generated block.
func BeginMarker(name string) string {
	return fmt.Sprintf("<!-- BEGIN GENERATED: %s -->", name)
}

// EndMarker returns the HTML comment marker closing a generated block.
func EndMarker(name string) string {
	return fmt.Sprintf("<!-- END GENERATED: %s -->", name)
}

// ReplaceBlock replaces the content between BEGIN/END markers for name while
// preserving all hand-written prose outside the markers verbatim.
func ReplaceBlock(content, name, body string) (string, error) {
	if err := ValidateHeadings(body); err != nil {
		return "", fmt.Errorf("generated block %q: %w", name, err)
	}

	begin := BeginMarker(name)
	end := EndMarker(name)

	beginIdx := strings.Index(content, begin)
	if beginIdx < 0 {
		return "", fmt.Errorf("missing begin marker %q", begin)
	}
	if strings.Contains(content[beginIdx+len(begin):], begin) {
		return "", fmt.Errorf("duplicate begin marker %q", begin)
	}

	endIdx := strings.Index(content, end)
	if endIdx < 0 {
		return "", fmt.Errorf("missing end marker %q", end)
	}
	if strings.Contains(content[endIdx+len(end):], end) {
		return "", fmt.Errorf("duplicate end marker %q", end)
	}
	if endIdx < beginIdx {
		return "", fmt.Errorf("end marker %q appears before begin marker %q", end, begin)
	}

	afterBegin := beginIdx + len(begin)
	prefix := content[:afterBegin]
	suffix := content[endIdx:]

	trimmed := strings.TrimRight(body, "\n")
	if trimmed == "" {
		return prefix + "\n" + suffix, nil
	}
	return prefix + "\n" + trimmed + "\n" + suffix, nil
}

// ValidateHeadings ensures no Markdown heading line outside fenced code blocks
// contains parentheses or inline monospace backticks.
func ValidateHeadings(markdown string) error {
	inFence := false
	fenceChar := byte(0)

	for lineNum, line := range strings.Split(markdown, "\n") {
		trimmed := strings.TrimSpace(line)
		if isFenceToggle(trimmed, inFence, fenceChar) {
			if !inFence {
				inFence = true
				fenceChar = trimmed[0]
			} else {
				inFence = false
				fenceChar = 0
			}
			continue
		}
		if inFence || !isMarkdownHeading(trimmed) {
			continue
		}
		if strings.ContainsAny(trimmed, "()`") {
			return fmt.Errorf("heading on line %d contains disallowed parentheses or backticks: %q", lineNum+1, trimmed)
		}
	}
	return nil
}

func isFenceToggle(trimmed string, inFence bool, fenceChar byte) bool {
	if len(trimmed) < 3 {
		return false
	}
	if !inFence {
		return strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~")
	}
	return trimmed[0] == fenceChar && strings.Trim(trimmed, string(fenceChar)) == ""
}

func isMarkdownHeading(trimmed string) bool {
	hashes := 0
	for hashes < len(trimmed) && trimmed[hashes] == '#' {
		hashes++
	}
	return hashes >= 1 && hashes <= 6 && hashes < len(trimmed) && trimmed[hashes] == ' '
}

func escapeTableCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return escapeAngleBracketsOutsideCode(strings.TrimSpace(s))
}

func escapeAngleBracketsOutsideCode(s string) string {
	if !strings.ContainsAny(s, "<>") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	inCode := false
	for i := range len(s) {
		ch := s[i]
		if ch == '`' {
			inCode = !inCode
			b.WriteByte(ch)
			continue
		}
		if !inCode && ch == '<' {
			b.WriteString("&lt;")
			continue
		}
		if !inCode && ch == '>' {
			b.WriteString("&gt;")
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}
