package cli

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestServeFlagGroupsCoversAllServeFlags(t *testing.T) {
	t.Parallel()

	serveCmd := newServeCmd()
	groups, err := ServeFlagGroups()
	if err != nil {
		t.Fatalf("ServeFlagGroups() returned error: %v", err)
	}
	if len(groups) == 0 {
		t.Fatal("ServeFlagGroups() returned empty slice")
	}

	for name := range serveFlagDefaultOverrides {
		if serveCmd.Flags().Lookup(name) == nil {
			t.Errorf("serveFlagDefaultOverrides contains unknown serve flag %q", name)
		}
	}

	covered := make(map[string]bool)
	for _, group := range groups {
		assertServeFlagGroupValid(t, group, covered)
	}

	serveCmd.Flags().VisitAll(func(f *pflag.Flag) {
		if !covered[f.Name] {
			t.Errorf("serve flag --%s is not covered by ServeFlagGroups() in internal/cli/doc_metadata.go", f.Name)
		}
	})
}

func assertServeFlagGroupValid(t *testing.T, group ServeFlagGroup, covered map[string]bool) {
	t.Helper()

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
		assertServeFlagDocValid(t, doc, covered)
	}
}

func assertServeFlagDocValid(t *testing.T, doc ServeFlagDoc, covered map[string]bool) {
	t.Helper()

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
	if doc.FileFlag == "" {
		return
	}
	if covered[doc.FileFlag] {
		t.Errorf("duplicate file flag %q in ServeFlagGroups()", doc.FileFlag)
	}
	covered[doc.FileFlag] = true
	if doc.FileEnvVar != wantEnv+"_FILE" {
		t.Errorf("flag --%s FileEnvVar = %q, want %q", doc.FileFlag, doc.FileEnvVar, wantEnv+"_FILE")
	}
}
