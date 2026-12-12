package docgen

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bgalush/snowys3/internal/s3"
)

// RenderS3Subresources renders the closed S3 subresource allowlist directly from internal/s3.
func RenderS3Subresources() string {
	allowed := s3.AllowedSubresources()

	var b strings.Builder
	b.WriteString("```text\n")
	writeWrappedList(&b, allowed, 72)
	b.WriteString("```\n")
	return b.String()
}

func writeWrappedList(b *strings.Builder, items []string, maxWidth int) {
	lineLen := 0
	for i, item := range items {
		token := item
		if i < len(items)-1 {
			token += ","
		}
		if lineLen == 0 {
			b.WriteString(token)
			lineLen = len(token)
			continue
		}
		if lineLen+1+len(token) > maxWidth {
			b.WriteString("\n")
			b.WriteString(token)
			lineLen = len(token)
			continue
		}
		b.WriteString(" ")
		b.WriteString(token)
		lineLen += 1 + len(token)
	}
	if len(items) > 0 {
		b.WriteString("\n")
	}
}

var tigrisCategoryOrder = []string{
	"Buckets",
	"Listing",
	"Objects",
	"Multipart uploads",
	"Presigned URLs",
	"Versioning and Object Lock",
	"Encryption",
	"Tagging",
	"Lifecycle",
	"Access control, CORS, and ownership",
	"Event notifications",
	"Other operations",
}

// RenderS3TigrisMatrix parses tests/conformance/tigris_passlist.txt offline
// and renders a categorized table of verified S3 operations with exact counts.
func RenderS3TigrisMatrix(passlistPath string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(passlistPath))
	if err != nil {
		return "", fmt.Errorf("read tigris passlist %s: %w", passlistPath, err)
	}

	var ops []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		ops = append(ops, trimmed)
	}
	slices.Sort(ops)

	grouped := make(map[string][]string, len(tigrisCategoryOrder))
	for _, op := range ops {
		cat := classifyTigrisOperation(op)
		grouped[cat] = append(grouped[cat], op)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "SnowyS3 ratchets **%d** verified S3 API operations in `tests/conformance/tigris_passlist.txt`:\n\n", len(ops))
	b.WriteString("| Category | Verified operations | Count |\n")
	b.WriteString("| :--- | :--- | ---: |\n")
	for _, cat := range tigrisCategoryOrder {
		items := grouped[cat]
		if len(items) == 0 {
			continue
		}
		formatted := make([]string, len(items))
		for i, op := range items {
			formatted[i] = "`" + op + "`"
		}
		fmt.Fprintf(&b, "| **%s** | %s | %d |\n", cat, strings.Join(formatted, ", "), len(items))
	}
	return b.String(), nil
}

func classifyTigrisOperation(op string) string {
	switch {
	case strings.HasPrefix(op, "Presign"):
		return "Presigned URLs"
	case strings.Contains(op, "Tagging"):
		return "Tagging"
	case strings.Contains(op, "Lifecycle"):
		return "Lifecycle"
	case strings.Contains(op, "Notification"):
		return "Event notifications"
	case strings.Contains(op, "Encryption") || strings.Contains(op, "SSE"):
		return "Encryption"
	case strings.Contains(op, "Acl") || strings.Contains(op, "Cors") || strings.Contains(op, "OwnershipControls"):
		return "Access control, CORS, and ownership"
	case strings.Contains(op, "Versioning") ||
		strings.Contains(op, "Lock") ||
		strings.Contains(op, "Retention") ||
		strings.Contains(op, "LegalHold") ||
		strings.Contains(op, "BypassGovernance") ||
		strings.Contains(op, "VersionId") ||
		strings.Contains(op, "Versioned") ||
		op == "ListObjectVersions":
		return "Versioning and Object Lock"
	case strings.Contains(op, "Multipart") || strings.Contains(op, "UploadPart") || op == "ListParts":
		return "Multipart uploads"
	case strings.HasPrefix(op, "ListObjects"):
		return "Listing"
	case strings.Contains(op, "Bucket"):
		return "Buckets"
	case strings.Contains(op, "Object"):
		return "Objects"
	default:
		return "Other operations"
	}
}

type cephExclusionSection struct {
	title    string
	summary  string
	patterns int
}

// RenderS3NonGoals parses the numbered section headers and active pattern counts
// from tests/conformance/ceph_s3_tests_exclusions.txt.
func RenderS3NonGoals(exclusionsPath string) (string, error) {
	raw, err := os.ReadFile(filepath.Clean(exclusionsPath))
	if err != nil {
		return "", fmt.Errorf("read ceph exclusions %s: %w", exclusionsPath, err)
	}

	pinnedCommit, sections := parseCephExclusions(string(raw))

	totalPatterns := 0
	var active []cephExclusionSection
	for _, sec := range sections {
		if sec.patterns == 0 {
			continue
		}
		active = append(active, sec)
		totalPatterns += sec.patterns
	}

	var b strings.Builder
	if pinnedCommit != "" {
		fmt.Fprintf(&b, "Synced from `tests/conformance/ceph_s3_tests_exclusions.txt` (pinned `ceph/s3-tests` commit `%s`, **%d** active exclusion patterns across **%d** categories):\n\n",
			pinnedCommit, totalPatterns, len(active))
	} else {
		fmt.Fprintf(&b, "Synced from `tests/conformance/ceph_s3_tests_exclusions.txt` (**%d** active exclusion patterns across **%d** categories):\n\n",
			totalPatterns, len(active))
	}

	b.WriteString("| Exclusion category | Scope and rationale | Patterns |\n")
	b.WriteString("| :--- | :--- | ---: |\n")
	for _, sec := range active {
		fmt.Fprintf(&b, "| **%s** | %s | %d |\n",
			escapeTableCell(sec.title),
			escapeTableCell(sec.summary),
			sec.patterns,
		)
	}
	return b.String(), nil
}

func parseCephExclusions(content string) (string, []cephExclusionSection) {
	var pinnedCommit string
	var sections []cephExclusionSection
	var current *cephExclusionSection
	var commentLines []string
	inHeaderBlock := false

	flushSummary := func() {
		if current != nil && current.summary == "" && len(commentLines) > 0 {
			current.summary = summarizeExclusionComments(commentLines)
		}
		commentLines = nil
	}

	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "# Pinned commit:") {
			pinnedCommit = strings.TrimSpace(strings.TrimPrefix(trimmed, "# Pinned commit:"))
			if len(pinnedCommit) > 12 {
				pinnedCommit = pinnedCommit[:12]
			}
			continue
		}
		if isSectionDivider(trimmed) {
			if inHeaderBlock {
				flushSummary()
				inHeaderBlock = false
			} else {
				inHeaderBlock = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			body := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if title, ok := parseNumberedSectionTitle(body); ok {
				flushSummary()
				sections = append(sections, cephExclusionSection{title: title})
				current = &sections[len(sections)-1]
				commentLines = nil
				continue
			}
			if current != nil && inHeaderBlock && body != "" {
				commentLines = append(commentLines, body)
			}
			continue
		}
		if current != nil {
			current.patterns++
		}
	}
	flushSummary()
	return pinnedCommit, sections
}

func isSectionDivider(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "# ") {
		return false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
	return len(rest) >= 10 && strings.Trim(rest, "-") == ""
}

func parseNumberedSectionTitle(body string) (string, bool) {
	dot := strings.IndexByte(body, '.')
	if dot <= 0 || dot > 3 {
		return "", false
	}
	for i := range dot {
		if body[i] < '0' || body[i] > '9' {
			return "", false
		}
	}
	rest := strings.TrimSpace(body[dot+1:])
	if rest == "" {
		return "", false
	}
	return rest, true
}

func summarizeExclusionComments(lines []string) string {
	var intro []string
	var bullets []string
	inBullets := false
	hasExcludedHere := false

	for _, line := range lines {
		if strings.HasPrefix(line, "Excluded here:") {
			hasExcludedHere = true
			inBullets = true
			continue
		}
		if bullet, ok := strings.CutPrefix(line, "- "); ok {
			inBullets = true
			bullets = append(bullets, strings.TrimSpace(bullet))
			continue
		}
		if inBullets {
			if len(bullets) > 0 {
				bullets[len(bullets)-1] = joinWrappedText(bullets[len(bullets)-1], line)
			}
			continue
		}
		intro = append(intro, line)
	}

	introText := joinWrappedLines(intro)
	if hasExcludedHere && len(bullets) > 0 {
		excluded := "Excluded: " + strings.Join(bullets, " ")
		if introText == "" {
			return excluded
		}
		return introText + " " + excluded
	}
	if introText != "" {
		if strings.HasSuffix(introText, ":") {
			return strings.TrimSuffix(introText, ":") + "."
		}
		return introText
	}
	if len(bullets) > 0 {
		return fmt.Sprintf("Covers %d itemized per-test behavioral differences documented in the exclusion manifest.", len(bullets))
	}
	return "Excluded in the Ceph s3-tests manifest."
}

func joinWrappedLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	out := lines[0]
	for _, line := range lines[1:] {
		out = joinWrappedText(out, line)
	}
	return out
}

func joinWrappedText(prev, next string) string {
	if strings.HasSuffix(prev, "/") {
		return prev + next
	}
	return prev + " " + next
}
