package cli

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestServeFlagGroupsCoversAllServeFlags(t *testing.T) {
	t.Parallel()

	serveCmd := newServeCmd()
	groups := ServeFlagGroups()
	if len(groups) == 0 {
		t.Fatal("ServeFlagGroups() returned empty slice")
	}

	covered := make(map[string]bool)
	for _, group := range groups {
		if strings.TrimSpace(group.Title) == "" {
			t.Fatal("ServeFlagGroups() contains an empty group title")
		}
		if strings.ContainsAny(group.Title, "()`") {
			t.Errorf("group title %q must not contain parentheses or backticks", group.Title)
		}
		if len(group.Flags) == 0 {
			t.Errorf("group %q has no flags", group.Title)
		}
		for _, doc := range group.Flags {
			if covered[doc.Flag] {
				t.Errorf("duplicate serve flag %q in ServeFlagGroups()", doc.Flag)
			}
			covered[doc.Flag] = true

			wantEnv := "SNOWY_SERVER_" + strings.ToUpper(strings.ReplaceAll(doc.Flag, "-", "_"))
			if doc.EnvVar != wantEnv {
				t.Errorf("flag --%s EnvVar = %q, want %q", doc.Flag, doc.EnvVar, wantEnv)
			}
			if strings.TrimSpace(doc.Default) == "" {
				t.Errorf("flag --%s has empty Default", doc.Flag)
			}
			if strings.TrimSpace(doc.Description) == "" {
				t.Errorf("flag --%s has empty Description", doc.Flag)
			}
			if doc.FileFlag != "" {
				if covered[doc.FileFlag] {
					t.Errorf("duplicate file flag %q in ServeFlagGroups()", doc.FileFlag)
				}
				covered[doc.FileFlag] = true
				if doc.FileEnvVar != wantEnv+"_FILE" {
					t.Errorf("flag --%s FileEnvVar = %q, want %q", doc.FileFlag, doc.FileEnvVar, wantEnv+"_FILE")
				}
			}
		}
	}

	serveCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !covered[f.Name] {
			t.Errorf("serve flag --%s is not covered by ServeFlagGroups() in internal/cli/doc_metadata.go", f.Name)
		}
	})
}
