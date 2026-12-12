package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
)

// controlPlaneCompletionTimeout bounds dynamic Control-Plane tab completion calls
// so shell prompts never hang when the server is unreachable or unauthenticated.
var controlPlaneCompletionTimeout = time.Second

const controlPlaneCompletionPageLimit = "100"

// hasControlChars reports whether s contains any C0, DEL, or C1 control character
// (including ESC, tab, CR, and LF) that could inject terminal escapes or corrupt
// Cobra's tab-delimited __complete protocol.
func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

// formatCompletion formats a shell completion candidate with an optional Cobra tab description,
// rejecting values with control/escape characters and sanitizing descriptions so untrusted
// remote strings cannot inject terminal escapes or corrupt Cobra's __complete protocol.
func formatCompletion(value, desc string) string {
	if value == "" || hasControlChars(value) {
		return ""
	}
	cleanDesc := strings.TrimSpace(sanitizeTableCell(desc))
	if cleanDesc == "" {
		return value
	}
	return value + "\t" + cleanDesc
}

type completionEntry struct {
	value string
	desc  string
}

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

func registerNoFileFlagCompletions(cmd *cobra.Command, flagNames ...string) {
	for _, name := range flagNames {
		_ = cmd.RegisterFlagCompletionFunc(name, cobra.NoFileCompletions)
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
	completePresignMethods         = completeEnum("GET", "PUT", "HEAD", "DELETE")
	completeLogLevels              = completeEnum("debug", "info", "warn", "error")
	completeLogFormats             = completeEnum("json", "text")
	completeAuditLevels            = completeEnum("off", "control", "mutations", "all")
	completeAuditModes             = completeEnum("best-effort", "strict")
	completeAuditRedactPII         = completeEnum("none", "hmac", "omit")
	allGrantPermissions            = []string{"read", "write", "delete", "list", "manage"}
	completeGrantPermissions       = completeCSVEnum(allGrantPermissions...)
	completeHealthcheckProbes      = completeEnum("readyz", "healthz")
	completeRedirectProtocols      = completeEnum("http", "https")
	completeVectorMetrics          = completeEnum("cosine", "euclidean")
	completeChecksumAlgorithms     = completeEnum("CRC32", "CRC32C", "SHA1", "SHA256", "CRC64NVME")
	completeNotificationEvents     = completeCSVEnum(
		storage.EventObjectCreatedAll,
		storage.EventObjectCreatedPut,
		storage.EventObjectCreatedPost,
		storage.EventObjectCreatedCopy,
		storage.EventObjectCreatedCompleteMultipartUpload,
		storage.EventObjectRemovedAll,
		storage.EventObjectRemovedDelete,
		storage.EventObjectRemovedDeleteMarkerCreated,
		storage.EventObjectTaggingAll,
		storage.EventObjectTaggingPut,
		storage.EventObjectTaggingDelete,
		storage.EventLifecycleExpirationAll,
		storage.EventLifecycleExpirationDelete,
		storage.EventLifecycleExpirationDeleteMarkerCreated,
	)
)

func completeProfileNames(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	pf, err := LoadProfiles(lookupEnv(cmd))
	if err != nil || len(pf.Profiles) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(pf.Profiles))
	for name, prof := range pf.Profiles {
		desc := strings.TrimSpace(prof.Addr)
		if name == pf.ActiveProfile {
			if desc != "" {
				desc += " (active)"
			} else {
				desc = "(active)"
			}
		}
		entries = append(entries, completionEntry{value: name, desc: desc})
	}
	return filterSortedCompletions(entries, toComplete)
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

// listCompletionPage fetches a single bounded page (limit=100) for shell completion
// instead of walking all pages with listAllPages.
func listCompletionPage[T any](ctx context.Context, client *ControlPlaneClient, rawPath string) ([]T, error) {
	u, err := url.Parse(rawPath)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if q.Get("limit") == "" {
		q.Set("limit", controlPlaneCompletionPageLimit)
	}
	u.RawQuery = q.Encode()

	var page apiPage[T]
	if _, err := client.DoJSON(ctx, http.MethodGet, u.RequestURI(), nil, &page); err != nil {
		return nil, err
	}
	return page.Items, nil
}

func filterSortedCompletions(items []completionEntry, prefix string) ([]string, cobra.ShellCompDirective) {
	matched := make([]completionEntry, 0, len(items))
	for _, item := range items {
		if item.value == "" || hasControlChars(item.value) {
			continue
		}
		if strings.HasPrefix(item.value, prefix) {
			matched = append(matched, item)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].value != matched[j].value {
			return matched[i].value < matched[j].value
		}
		return matched[i].desc < matched[j].desc
	})
	out := make([]string, 0, len(matched))
	for _, m := range matched {
		if formatted := formatCompletion(m.value, m.desc); formatted != "" {
			out = append(out, formatted)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

func bucketCompletionDesc(b apiBucket) string {
	return fmt.Sprintf("%s, %d objects", b.StorageType, b.ObjectCount)
}

func completeBucketsFiltered(cmd *cobra.Command, toComplete string, match func(apiBucket) bool) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	buckets, err := listCompletionPage[apiBucket](ctx, client, "/snowy/api/v1/buckets")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(buckets))
	for _, b := range buckets {
		if match != nil && !match(b) {
			continue
		}
		entries = append(entries, completionEntry{
			value: b.Name,
			desc:  bucketCompletionDesc(b),
		})
	}
	return filterSortedCompletions(entries, toComplete)
}

func completeBuckets(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return completeBucketsFiltered(cmd, toComplete, nil)
}

func completeFiletreeBuckets(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	return completeBucketsFiltered(cmd, toComplete, func(b apiBucket) bool {
		return strings.EqualFold(b.StorageType, "filetree")
	})
}

func completeUsers(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	users, err := listCompletionPage[apiUser](ctx, client, "/snowy/api/v1/users")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(users))
	for _, u := range users {
		desc := strings.Trim(strings.Join([]string{u.Role, u.Kind}, ", "), ", ")
		entries = append(entries, completionEntry{value: u.Username, desc: desc})
	}
	return filterSortedCompletions(entries, toComplete)
}

func lookupCompletionFlagString(cmd *cobra.Command, name string) string {
	if f := lookupCmdFlagAny(cmd, name); f != nil {
		return strings.TrimSpace(f.Value.String())
	}
	return ""
}

func completeKeys(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	path := appendUserQuery("/snowy/api/v1/keys", lookupCompletionFlagString(cmd, "user"))
	keys, err := listCompletionPage[apiS3Credential](ctx, client, path)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, completionEntry{value: k.AccessKeyID, desc: k.Name})
	}
	return filterSortedCompletions(entries, toComplete)
}

func completeTokens(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	path := appendUserQuery("/snowy/api/v1/auth/tokens", lookupCompletionFlagString(cmd, "user"))
	tokens, err := listCompletionPage[apiToken](ctx, client, path)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(tokens)*2)
	for _, t := range tokens {
		if t.Name != "" {
			entries = append(entries, completionEntry{value: t.Name, desc: t.TokenID})
		}
		if t.TokenID != "" && t.TokenID != t.Name {
			entries = append(entries, completionEntry{value: t.TokenID, desc: t.Name})
		}
	}
	return filterSortedCompletions(entries, toComplete)
}

func webhookCompletionDesc(w apiWebhook) string {
	if w.URL != nil && strings.TrimSpace(*w.URL) != "" {
		rawURL := strings.TrimSpace(*w.URL)
		if !w.Enabled {
			return rawURL + " (disabled)"
		}
		return rawURL
	}
	if w.Enabled {
		return "enabled"
	}
	return "disabled"
}

func completeWebhooks(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	targets, err := listCompletionPage[apiWebhook](ctx, client, "/snowy/api/v1/webhooks")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(targets))
	for _, w := range targets {
		entries = append(entries, completionEntry{value: w.Name, desc: webhookCompletionDesc(w)})
	}
	return filterSortedCompletions(entries, toComplete)
}

func backupCompletionDesc(b apiBackupInfo) string {
	size := FormatIECBytes(b.Size)
	if ts := FormatTimestamp(b.CreatedAt); ts != "-" {
		return size + ", " + ts
	}
	return size
}

func completeBackups(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()
	backups, err := listCompletionPage[apiBackupInfo](ctx, client, "/snowy/api/v1/backups")
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(backups))
	for _, b := range backups {
		entries = append(entries, completionEntry{value: b.Name, desc: backupCompletionDesc(b)})
	}
	return filterSortedCompletions(entries, toComplete)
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

func completeBucketGrantUsers(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeBuckets(cmd, args, toComplete)
	case 1:
		ctx, cancel, client, ok := completionClient(cmd)
		if !ok {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		defer cancel()
		path := "/snowy/api/v1/buckets/" + url.PathEscape(args[0]) + "/grants"
		grants, err := listCompletionPage[apiBucketGrant](ctx, client, path)
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		entries := make([]completionEntry, 0, len(grants))
		for _, g := range grants {
			entries = append(entries, completionEntry{
				value: g.Username,
				desc:  strings.Join(g.Permissions, ","),
			})
		}
		return filterSortedCompletions(entries, toComplete)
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
	indexes, err := listCompletionPage[apiVectorIndex](ctx, client, bucketVectorIndexesBasePath(bucket))
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	entries := make([]completionEntry, 0, len(indexes))
	for _, idx := range indexes {
		entries = append(entries, completionEntry{
			value: idx.Name,
			desc:  fmt.Sprintf("%dd %s", idx.Dimension, idx.DistanceMetric),
		})
	}
	return filterSortedCompletions(entries, toComplete)
}

func completeBucketThenVectorIndex(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	switch len(args) {
	case 0:
		return completeBuckets(cmd, args, toComplete)
	case 1:
		if cmd != nil && cmd.Flags().Changed("index") {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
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

func completeVectorKeys(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return completeBuckets(cmd, args, toComplete)
	}
	return completeBucketVectorIndexKeys(cmd, args[0], args[1:], toComplete)
}

func completeVectorKeyFlag(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if len(args) == 0 {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	return completeBucketVectorIndexKeys(cmd, args[0], args[1:], toComplete)
}

func completeBucketVectorIndexKeys(cmd *cobra.Command, bucket string, passedArgs []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	if strings.TrimSpace(bucket) == "" {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	indexName := lookupCompletionFlagString(cmd, "index")
	if indexName == "" {
		indexName = vectors.DefaultIndexName
	}

	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	defer cancel()

	used := collectUsedVectorKeys(cmd, passedArgs)
	q := url.Values{}
	q.Set("limit", controlPlaneCompletionPageLimit)
	q.Set("return_metadata", "false")
	if toComplete != "" {
		q.Set("prefix", toComplete)
	}
	reqPath := bucketVectorIndexPath(bucket, indexName) + "/items?" + q.Encode()
	items, err := listCompletionPage[apiVectorItem](ctx, client, reqPath)
	if err != nil {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}

	entries := make([]completionEntry, 0, len(items))
	for _, item := range items {
		if _, dup := used[item.Key]; dup {
			continue
		}
		desc := item.ObjectKey
		if desc == "" && item.UpdatedAt != "" {
			desc = FormatTimestamp(item.UpdatedAt)
		}
		entries = append(entries, completionEntry{value: item.Key, desc: desc})
	}
	return filterSortedCompletions(entries, toComplete)
}

func collectUsedVectorKeys(cmd *cobra.Command, passedArgs []string) map[string]struct{} {
	used := make(map[string]struct{}, len(passedArgs))
	for _, k := range passedArgs {
		if k != "" {
			used[k] = struct{}{}
		}
	}
	if cmd != nil {
		if flagKeys, err := cmd.Flags().GetStringArray("key"); err == nil {
			for _, k := range flagKeys {
				if k != "" {
					used[k] = struct{}{}
				}
			}
		}
	}
	return used
}

func canonicalGrantPermissions(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(raw))
	for _, p := range raw {
		if norm := strings.ToLower(strings.TrimSpace(p)); norm != "" {
			seen[norm] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for _, p := range allGrantPermissions {
		if _, ok := seen[p]; ok {
			out = append(out, p)
		}
	}
	return out
}

func allowedGrantPermissionsForTarget(ctx context.Context, client *ControlPlaneClient, buckets []apiBucket, target string) []string {
	bucketName, _, _ := strings.Cut(strings.TrimSpace(target), "/")
	if bucketName == "" {
		return nil
	}
	if bucketName == "*" {
		if len(buckets) == 0 && client != nil {
			var whoami apiWhoamiResponse
			if _, err := client.DoJSON(ctx, http.MethodGet, "/snowy/api/v1/whoami", nil, &whoami); err == nil &&
				strings.EqualFold(strings.TrimSpace(whoami.User.Role), "admin") {
				return allGrantPermissions
			}
			return nil
		}
		var union []string
		for _, b := range buckets {
			union = append(union, b.CallerAccess.Permissions...)
		}
		return canonicalGrantPermissions(union)
	}
	for _, b := range buckets {
		if b.Name == bucketName {
			return canonicalGrantPermissions(b.CallerAccess.Permissions)
		}
	}
	return nil
}

type grantCompletionMode int

const (
	grantCompletionRestricted grantCompletionMode = iota
	grantCompletionUnrestricted
	grantCompletionDenied
)

func resolveKeyGrantCompletionMode(ctx context.Context, client *ControlPlaneClient, targetUser string) grantCompletionMode {
	targetUser = strings.TrimSpace(targetUser)
	if targetUser == "" {
		return grantCompletionRestricted
	}
	if client == nil {
		return grantCompletionDenied
	}
	var whoami apiWhoamiResponse
	if _, err := client.DoJSON(ctx, http.MethodGet, "/snowy/api/v1/whoami", nil, &whoami); err != nil {
		return grantCompletionDenied
	}
	if strings.EqualFold(strings.TrimSpace(whoami.User.Username), targetUser) {
		return grantCompletionRestricted
	}
	if strings.EqualFold(strings.TrimSpace(whoami.User.Role), "admin") {
		return grantCompletionUnrestricted
	}
	return grantCompletionDenied
}

func completeKeyGrantActions(cmd *cobra.Command, entryPrefix, target, actionsRaw, targetUser string) ([]string, cobra.ShellCompDirective) {
	dir := cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
	ctx, cancel, client, ok := completionClient(cmd)
	if !ok {
		return nil, dir
	}
	defer cancel()

	var perms []string
	switch resolveKeyGrantCompletionMode(ctx, client, targetUser) {
	case grantCompletionDenied:
		return nil, dir
	case grantCompletionUnrestricted:
		perms = allGrantPermissions
	case grantCompletionRestricted:
		buckets, err := listCompletionPage[apiBucket](ctx, client, "/snowy/api/v1/buckets")
		if err != nil {
			return nil, dir
		}
		perms = allowedGrantPermissionsForTarget(ctx, client, buckets, target)
	}
	actions, _ := completeCSVEnum(perms...)(cmd, nil, actionsRaw)
	matches := make([]string, 0, len(actions))
	for _, a := range actions {
		matches = append(matches, entryPrefix+target+":"+a)
	}
	return matches, dir
}

func completeKeyGrantTargets(cmd *cobra.Command, entryPrefix, cur, targetUser string) ([]string, cobra.ShellCompDirective) {
	dir := cobra.ShellCompDirectiveNoSpace | cobra.ShellCompDirectiveNoFileComp
	entries := make([]completionEntry, 0)
	if ctx, cancel, client, ok := completionClient(cmd); ok {
		defer cancel()
		mode := resolveKeyGrantCompletionMode(ctx, client, targetUser)
		if mode == grantCompletionDenied {
			return nil, dir
		}
		if entryPrefix == "" && (cur == "" || strings.HasPrefix("inherit", strings.ToLower(cur))) {
			entries = append(entries, completionEntry{
				value: "inherit",
				desc:  "Inherit principal permissions",
			})
		}
		if buckets, err := listCompletionPage[apiBucket](ctx, client, "/snowy/api/v1/buckets"); err == nil {
			unrestricted := mode == grantCompletionUnrestricted
			for _, b := range buckets {
				if b.Name == "" || strings.ContainsAny(b.Name, "\t\r\n") {
					continue
				}
				if !unrestricted && len(canonicalGrantPermissions(b.CallerAccess.Permissions)) == 0 {
					continue
				}
				if cur == "" || strings.HasPrefix(b.Name, cur) {
					entries = append(entries, completionEntry{
						value: entryPrefix + b.Name + ":",
						desc:  bucketCompletionDesc(b),
					})
				}
			}
		}
	} else if targetUser == "" && entryPrefix == "" && (cur == "" || strings.HasPrefix("inherit", strings.ToLower(cur))) {
		entries = append(entries, completionEntry{
			value: "inherit",
			desc:  "Inherit principal permissions",
		})
	}
	matches, _ := filterSortedCompletions(entries, entryPrefix+cur)
	return matches, dir
}

func completeKeyGrants(cmd *cobra.Command, _ []string, toComplete string) ([]string, cobra.ShellCompDirective) {
	entryPrefix := ""
	cur := toComplete
	if idx := strings.LastIndex(toComplete, ";"); idx >= 0 {
		entryPrefix = toComplete[:idx+1]
		cur = toComplete[idx+1:]
	}
	targetUser := lookupCompletionFlagString(cmd, "user")

	if target, actionsRaw, hasColon := strings.Cut(cur, ":"); hasColon {
		return completeKeyGrantActions(cmd, entryPrefix, target, actionsRaw, targetUser)
	}
	return completeKeyGrantTargets(cmd, entryPrefix, cur, targetUser)
}
