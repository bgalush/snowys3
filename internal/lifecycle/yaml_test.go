package lifecycle_test

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/lifecycle"
)

func TestConfigurationJSONAndYAMLKeyParity(t *testing.T) {
	t.Parallel()

	days := 30
	newer := 3
	minSize := int64(1024)
	maxSize := int64(1024 * 1024)
	eodm := true
	expDate := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)

	cfg := lifecycle.Configuration{
		Rules: []lifecycle.Rule{
			{
				ID:     "minimal-abort",
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{Prefix: "tmp/"},
				AbortIncompleteMultipartUpload: &lifecycle.AbortIncompleteMultipartUpload{
					DaysAfterInitiation: 7,
				},
			},
			{
				ID:     "full-days-and-noncurrent",
				Status: lifecycle.StatusEnabled,
				Filter: lifecycle.Filter{
					Prefix:                "logs/",
					Tags:                  []lifecycle.Tag{{Key: "env", Value: "prod"}},
					ObjectSizeGreaterThan: &minSize,
					ObjectSizeLessThan:    &maxSize,
				},
				Expiration: &lifecycle.Expiration{Days: &days},
				NoncurrentVersionExpiration: &lifecycle.NoncurrentVersionExpiration{
					NoncurrentDays:          14,
					NewerNoncurrentVersions: &newer,
				},
			},
			{
				ID:         "date-expiration",
				Status:     lifecycle.StatusDisabled,
				Filter:     lifecycle.Filter{},
				Expiration: &lifecycle.Expiration{Date: &expDate},
			},
			{
				ID:         "eodm-cleanup",
				Status:     lifecycle.StatusEnabled,
				Filter:     lifecycle.Filter{Prefix: "archive/"},
				Expiration: &lifecycle.Expiration{ExpiredObjectDeleteMarker: &eodm},
			},
		},
	}

	jsonBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	yamlBytes, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal: %v", err)
	}

	var jsonVal, yamlVal any
	if err := json.Unmarshal(jsonBytes, &jsonVal); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if err := yaml.Unmarshal(yamlBytes, &yamlVal); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}

	assertRecursiveKeyParity(t, "$", jsonVal, yamlVal)
}

func assertRecursiveKeyParity(t *testing.T, path string, jsonVal, yamlVal any) {
	t.Helper()

	switch jv := jsonVal.(type) {
	case map[string]any:
		yv, ok := yamlVal.(map[string]any)
		if !ok {
			t.Fatalf("%s: JSON is object, YAML is %T", path, yamlVal)
		}
		jKeys := sortedMapKeys(jv)
		yKeys := sortedMapKeys(yv)
		if !reflect.DeepEqual(jKeys, yKeys) {
			t.Fatalf("%s: JSON keys %v != YAML keys %v", path, jKeys, yKeys)
		}
		for _, k := range jKeys {
			assertRecursiveKeyParity(t, path+"."+k, jv[k], yv[k])
		}
	case []any:
		yv, ok := yamlVal.([]any)
		if !ok {
			t.Fatalf("%s: JSON is array, YAML is %T", path, yamlVal)
		}
		if len(jv) != len(yv) {
			t.Fatalf("%s: JSON len %d != YAML len %d", path, len(jv), len(yv))
		}
		for i := range jv {
			assertRecursiveKeyParity(t, path+"[]", jv[i], yv[i])
		}
	}
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
