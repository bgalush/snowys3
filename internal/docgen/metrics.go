package docgen

import (
	"fmt"
	"strings"

	"github.com/bgalush/snowys3/internal/metrics"
)

// RenderPrometheusMetrics renders the Prometheus metric catalog table from internal/metrics.
func RenderPrometheusMetrics() string {
	catalog := metrics.Catalog()

	var b strings.Builder
	b.WriteString("| Metric | Type | Labels | Description |\n")
	b.WriteString("| :--- | :--- | :--- | :--- |\n")
	for _, m := range catalog {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n",
			m.Name,
			m.Type,
			formatMetricLabels(m.Labels),
			escapeTableCell(m.Description),
		)
	}
	return b.String()
}

func formatMetricLabels(labels []string) string {
	if len(labels) == 0 {
		return "—"
	}
	parts := make([]string, len(labels))
	for i, l := range labels {
		parts[i] = "`" + l + "`"
	}
	return strings.Join(parts, ", ")
}
