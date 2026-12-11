package restore_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/restore"
)

func TestSummaryJSONAndYAMLKeyParity(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		summary restore.Summary
	}{
		{
			name: "minimal omits zero omitempty fields",
			summary: restore.Summary{
				BackupPath:        "/var/lib/snowy/db/snowy.sqlite.pre-restore.bak",
				ReconciledBuckets: 2,
			},
		},
		{
			name: "fully populated",
			summary: restore.Summary{
				RunID:                  "restore-0123456789abcdef",
				BackupPath:             "/var/lib/snowy/db/snowy.sqlite.pre-restore.bak",
				PrunedBlobs:            3,
				PrunedObjects:          4,
				PrunedUploads:          1,
				IndexedFiletreeObjects: 5,
				UpdatedFiletreeObjects: 6,
				ResetMemoryBuckets:     1,
				ReconciledBuckets:      2,
				ClearedJobs:            7,
				ClearedWorkflowRuns:    8,
				PrunedVectorIndexes:    9,
				PreservedVectorIndexes: 10,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			jsonBytes, err := json.Marshal(tc.summary)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			yamlBytes, err := yaml.Marshal(tc.summary)
			if err != nil {
				t.Fatalf("yaml.Marshal: %v", err)
			}

			var jsonMap, yamlMap map[string]any
			if err := json.Unmarshal(jsonBytes, &jsonMap); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			if err := yaml.Unmarshal(yamlBytes, &yamlMap); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}

			jsonKeys := sortedKeys(jsonMap)
			yamlKeys := sortedKeys(yamlMap)
			if !reflect.DeepEqual(jsonKeys, yamlKeys) {
				t.Fatalf("JSON keys %v != YAML keys %v\njson:\n%s\nyaml:\n%s", jsonKeys, yamlKeys, jsonBytes, yamlBytes)
			}
		})
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
