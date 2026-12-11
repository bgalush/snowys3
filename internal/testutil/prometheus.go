package testutil

import (
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// AssertValidPrometheus parses a Prometheus text exposition payload using the
// official prometheus/common/expfmt parser, rejects any metric carrying a label
// listed in forbiddenLabels, and verifies histogram bucket counts are
// monotonically non-decreasing.
func AssertValidPrometheus(t testing.TB, text string, forbiddenLabels ...string) {
	t.Helper()

	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(text))
	if err != nil {
		t.Fatalf("invalid Prometheus exposition format: %v\n%s", err, text)
	}
	if len(families) == 0 {
		t.Fatal("expected at least one metric family in Prometheus exposition")
	}

	for name, mf := range families {
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if slices.Contains(forbiddenLabels, lp.GetName()) {
					t.Errorf("metric %q exposes forbidden high-cardinality label %q=%q", name, lp.GetName(), lp.GetValue())
				}
			}
			h := m.GetHistogram()
			if h == nil {
				continue
			}
			var prev uint64
			for _, b := range h.GetBucket() {
				cur := b.GetCumulativeCount()
				if cur < prev {
					t.Errorf("histogram %q bucket le=%v count=%d < prev=%d", name, b.GetUpperBound(), cur, prev)
				}
				prev = cur
			}
		}
	}
}
