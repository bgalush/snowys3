package cli

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// controlPlaneCompletionTimeout bounds dynamic Control-Plane tab completion calls
// so shell prompts never hang when the server is unreachable or unauthenticated.
var controlPlaneCompletionTimeout = time.Second

func completeEnum(values ...string) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	items := append([]string(nil), values...)
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		matches := make([]string, 0, len(items))
		lower := strings.ToLower(toComplete)
		for _, v := range items {
			if toComplete == "" || strings.HasPrefix(strings.ToLower(v), lower) {
				matches = append(matches, v)
			}
		}
		return matches, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeCSVEnum(values ...string) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	items := append([]string(nil), values...)
	return func(_ *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		prefix := ""
		current := toComplete
		used := make(map[string]struct{})
		if idx := strings.LastIndex(toComplete, ","); idx >= 0 {
			prefix = toComplete[:idx+1]
			current = toComplete[idx+1:]
			for part := range strings.SplitSeq(toComplete[:idx], ",") {
				if p := strings.TrimSpace(strings.ToLower(part)); p != "" {
					used[p] = struct{}{}
				}
			}
		}
		lowerCur := strings.ToLower(current)
		matches := make([]string, 0, len(items))
		for _, v := range items {
			if _, ok := used[strings.ToLower(v)]; ok {
				continue
			}
			if current == "" || strings.HasPrefix(strings.ToLower(v), lowerCur) {
				matches = append(matches, prefix+v)
			}
		}
		return matches, cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
	}
}

var (
	completeOutputFormats = func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if cmd != nil && strings.HasSuffix(cmd.CommandPath(), "bucket lifecycle get") {
			return completeLifecycleOutputFormats(cmd, args, toComplete)
		}
		return completeEnum("table", "json", "yaml")(cmd, args, toComplete)
	}
	completeLifecycleOutputFormats = completeEnum("table", "json", "yaml", "xml")
	completeBucketTypes            = completeEnum("cas", "filetree", "memory")
	completeBucketAccess           = completeEnum("private", "download", "public")
	completeUserKinds              = completeEnum("human", "service")
	completeUserRoles              = completeEnum("admin", "member", "auditor")
	completePresignMethods         = completeEnum("GET", "PUT")
	completeLogLevels              = completeEnum("debug", "info", "warn", "error")
	completeLogFormats             = completeEnum("json", "text")
	completeAuditLevels            = completeEnum("off", "control", "mutations", "all")
	completeAuditModes             = completeEnum("best-effort", "strict")
	completeAuditRedactPII         = completeEnum("none", "mask", "hmac")
	completeGrantPermissions       = completeCSVEnum("read", "write", "delete", "list", "manage")
	completeHealthcheckProbes      = completeEnum("readyz", "healthz")
	completeRedirectProtocols      = completeEnum("http", "https")
	completeVectorMetrics          = completeEnum("cosine", "euclidean")
)

func completeProfileNames(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	pf, err := LoadProfiles(lookupEnv(cmd))
	if err != nil || len(pf.Profiles) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	matches := make([]string, 0, len(pf.Profiles))
	for name := range pf.Profiles {
		if strings.HasPrefix(name, toComplete) {
			matches = append(matches, name)
		}
	}
	sort.Strings(matches)
	return matches, cobra.ShellCompDirectiveNoFileComp
}

func completeSingleArg(fn func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective)) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return fn(cmd, args, toComplete)
	}
}

func completeProfileArg(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) > 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeProfileNames(cmd, args, toComplete)
}

func completionClient(cmd *cobra.Command) (context.Context, context.CancelFunc, *ControlPlaneClient, bool) {
	baseCtx := cmd.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(baseCtx, controlPlaneCompletionTimeout)
	cfg, err := resolveClientConfigFromCmd(cmd, false)
	if err != nil || strings.TrimSpace(cfg.Addr) == "" || strings.TrimSpace(cfg.Token) == "" {
		cancel()
		return nil, nil, nil, false
	}
	client, err := NewControlPlaneClient(cfg)
	if err != nil {
		cancel()
		return nil, nil, nil, false
	}
	return ctx, cancel, client, true
}

func filterSortedPrefix(items []string, prefix string) ([]string, cobra.ShellCompDirective) {
	matches := make([]string, 0, len(items))
	for _, item := range items {
		if item != "" && strings.HasPrefix(item, prefix) {
			matches = append(matches, item)
		}
	}
	sort.Strings(matches)
	return matches, cobra.ShellCompDirectiveNoFileComp
}

func completeBuckets(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	buckets, err := listAllPages[apiBucket](ctx, client, "/snowy/api/v1/buckets")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names := make([]string, 0, len(buckets))
	for _, b := range buckets {
		names = append(names, b.Name)
	}
	return filterSortedPrefix(names, toComplete)
}

func completeUsers(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	users, err := listAllPages[apiUser](ctx, client, "/snowy/api/v1/users")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.Username)
	}
	return filterSortedPrefix(names, toComplete)
}

func completeKeys(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	keys, err := listAllPages[apiS3Credential](ctx, client, "/snowy/api/v1/keys")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.AccessKeyID)
	}
	return filterSortedPrefix(ids, toComplete)
}

func completeTokens(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	tokens, err := listAllPages[apiToken](ctx, client, "/snowy/api/v1/auth/tokens")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ids := make([]string, 0, len(tokens)*2)
	for _, t := range tokens {
		if t.Name != "" {
			ids = append(ids, t.Name)
		}
		if t.TokenID != "" && t.TokenID != t.Name {
			ids = append(ids, t.TokenID)
		}
	}
	return filterSortedPrefix(ids, toComplete)
}

func completeWebhooks(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	targets, err := listAllPages[apiWebhook](ctx, client, "/snowy/api/v1/webhooks")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names := make([]string, 0, len(targets))
	for _, w := range targets {
		names = append(names, w.Name)
	}
	return filterSortedPrefix(names, toComplete)
}

func completeBackups(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	backups, err := listAllPages[apiBackupInfo](ctx, client, "/snowy/api/v1/backups")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	names := make([]string, 0, len(backups))
	for _, b := range backups {
		names = append(names, b.Name)
	}
	return filterSortedPrefix(names, toComplete)
}

func completeBucketThenUser(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeBuckets(cmd, args, toComplete)
	case 1:
		return completeUsers(cmd, args, toComplete)
	default:
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeBackupThenLocalFile(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeBackups(cmd, args, toComplete)
	case 1:
		return nil, cobra.ShellCompDirectiveDefault
	default:
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeBucketVectorIndexes(cmd *cobra.Command, bucket, toComplete string) ([]string, cobra.ShellCompDirective) {
	if strings.TrimSpace(bucket) == "" {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	names, err := listBucketVectorIndexNames(ctx, client, bucket)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return filterSortedPrefix(names, toComplete)
}

func completeBucketThenVectorIndex(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeBuckets(cmd, args, toComplete)
	case 1:
		return completeBucketVectorIndexes(cmd, args[0], toComplete)
	default:
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeBucketVectorIndexFlag(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeBucketVectorIndexes(cmd, args[0], toComplete)
}
