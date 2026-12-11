package storage_test

import (
	"encoding/json"
	"encoding/xml"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestCORSRuleJSONYAMLKeyParityAndXMLPreserved(t *testing.T) {
	t.Parallel()

	maxAge := 3600
	cases := []struct {
		name string
		rule storage.CORSRule
	}{
		{
			name: "minimal",
			rule: storage.CORSRule{
				AllowedOrigins: []string{"https://app.example"},
				AllowedMethods: []string{"GET", "HEAD"},
			},
		},
		{
			name: "full",
			rule: storage.CORSRule{
				ID:             "web-rule",
				AllowedOrigins: []string{"https://*.example.com"},
				AllowedMethods: []string{"GET", "PUT"},
				AllowedHeaders: []string{"Authorization", "x-amz-*"},
				ExposeHeaders:  []string{"ETag"},
				MaxAgeSeconds:  &maxAge,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			jsonBytes, err := json.Marshal(tc.rule)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			yamlBytes, err := yaml.Marshal(tc.rule)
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

			jsonKeys := sortedCORSRuleKeys(jsonMap)
			yamlKeys := sortedCORSRuleKeys(yamlMap)
			if !reflect.DeepEqual(jsonKeys, yamlKeys) {
				t.Fatalf("JSON keys %v != YAML keys %v\njson:\n%s\nyaml:\n%s", jsonKeys, yamlKeys, jsonBytes, yamlBytes)
			}

			xmlBytes, err := xml.Marshal(tc.rule)
			if err != nil {
				t.Fatalf("xml.Marshal: %v", err)
			}
			xmlStr := string(xmlBytes)
			if !strings.Contains(xmlStr, "<CORSRule>") || !strings.Contains(xmlStr, "<AllowedOrigin>") || !strings.Contains(xmlStr, "<AllowedMethod>") {
				t.Fatalf("unexpected S3 XML encoding: %s", xmlStr)
			}
		})
	}
}

func sortedCORSRuleKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
