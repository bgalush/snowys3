package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/spf13/cobra"
)

type s3SyncFlags struct {
	transfer s3TransferFlags
	delete   bool
	yes      bool
	sizeOnly bool
}

type s3SyncItem struct {
	Action      string `json:"action" yaml:"action"`
	Source      string `json:"source,omitempty" yaml:"source,omitempty"`
	Destination string `json:"destination,omitempty" yaml:"destination,omitempty"`
	Bytes       int64  `json:"bytes,omitempty" yaml:"bytes,omitempty"`
	ETag        string `json:"etag,omitempty" yaml:"etag,omitempty"`
	VersionID   string `json:"version_id,omitempty" yaml:"version_id,omitempty"`
}

type s3SyncResult struct {
	DryRun      bool         `json:"dry_run" yaml:"dry_run"`
	Source      string       `json:"source" yaml:"source"`
	Destination string       `json:"destination" yaml:"destination"`
	Uploaded    int          `json:"uploaded" yaml:"uploaded"`
	Downloaded  int          `json:"downloaded" yaml:"downloaded"`
	Copied      int          `json:"copied" yaml:"copied"`
	Deleted     int          `json:"deleted" yaml:"deleted"`
	Skipped     int          `json:"skipped" yaml:"skipped"`
	Bytes       int64        `json:"bytes" yaml:"bytes"`
	Items       []s3SyncItem `json:"items" yaml:"items"`
}

type syncEntry struct {
	rel     string
	osRel   string
	size    int64
	modTime time.Time
	s3Key   string
	display string
}

type syncTransferOp struct {
	action string // "upload", "download", "copy"
	src    syncEntry
	dst    S3URI  // populated when destination is S3
	dstRel string // populated when destination is local (safe OS-native rel path)
	dstStr string
}

type syncDeleteOp struct {
	dst    S3URI
	dstRel string
	dstStr string
}

type syncPlan struct {
	transfers []syncTransferOp
	deletes   []syncDeleteOp
	skipped   int
}

func (rt *s3Runtime) newS3SyncCmd() *cobra.Command {
	var flags s3SyncFlags

	cmd := &cobra.Command{
		Use:   "sync <src> <dst>",
		Short: "Synchronize directories and S3 prefixes",
		Long: "Incrementally synchronize a local directory with an S3 prefix, an S3 prefix with a\n" +
			"local directory, or two S3 prefixes. Files and objects are compared by relative path,\n" +
			"byte size, and modification time (or byte size only with --size-only). Pass --delete\n" +
			"to remove destination entries absent from the source (requires confirmation or -y\n" +
			"unless --dry-run is set).",
		Example: "  snowy s3 sync ./site/ s3://docs/site/\n" +
			"  snowy s3 sync s3://docs/site/ ./backup/ --delete --dry-run\n" +
			"  snowy s3 sync s3://src/assets/ s3://dst/assets/ --include \"*.png\" -o json",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: rt.completeS3OrLocal(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runS3Sync(cmd, rt, args[0], args[1], flags)
		},
	}

	fs := cmd.Flags()
	fs.BoolVar(&flags.delete, "delete", false, "Delete destination files or objects not present in the source")
	fs.BoolVarP(&flags.yes, "yes", "y", false, "Confirm --delete removals without interactive prompt")
	fs.BoolVar(&flags.transfer.dryRun, "dry-run", false, "Preview sync operations without modifying the destination")
	fs.BoolVar(&flags.sizeOnly, "size-only", false, "Compare entries by byte size only, ignoring modification times")
	fs.IntVar(&flags.transfer.concurrency, "concurrency", s3DefaultConcurrency, "Maximum concurrent transfers (1-64)")
	fs.StringArrayVar(&flags.transfer.includes, "include", nil, "Only include relative paths matching glob pattern (repeatable)")
	fs.StringArrayVar(&flags.transfer.excludes, "exclude", nil, "Exclude relative paths matching glob pattern (repeatable)")
	registerNoFileFlagCompletions(cmd, "concurrency", "include", "exclude")

	flags.transfer.bindUploadAndCopyFlags(cmd)
	return cmd
}

type syncEndpoints struct {
	srcIsS3    bool
	dstIsS3    bool
	srcURI     S3URI
	dstURI     S3URI
	srcPrefix  string
	dstPrefix  string
	cleanSrc   string
	cleanDst   string
	srcDisplay string
	dstDisplay string
}

func resolveSyncEndpoints(src, dst string, srcIsS3, dstIsS3 bool) (syncEndpoints, error) {
	ep := syncEndpoints{
		srcIsS3:    srcIsS3,
		dstIsS3:    dstIsS3,
		srcDisplay: src,
		dstDisplay: dst,
	}
	if srcIsS3 {
		u, err := ParseS3URI(src)
		if err != nil {
			return syncEndpoints{}, err
		}
		ep.srcURI = u
		ep.srcPrefix = normalizeDirPrefix(u.Key)
	} else {
		ep.cleanSrc = filepath.Clean(src)
		info, err := os.Stat(ep.cleanSrc)
		if err != nil {
			return syncEndpoints{}, fmt.Errorf("stat %s: %w", src, err)
		}
		if !info.IsDir() {
			return syncEndpoints{}, usageErrorf("%s is not a directory", src)
		}
	}
	if dstIsS3 {
		u, err := ParseS3URI(dst)
		if err != nil {
			return syncEndpoints{}, err
		}
		ep.dstURI = u
		ep.dstPrefix = normalizeDirPrefix(u.Key)
	} else {
		ep.cleanDst = filepath.Clean(dst)
		if info, err := os.Stat(ep.cleanDst); err == nil && !info.IsDir() {
			return syncEndpoints{}, usageErrorf("%s is not a directory", dst)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return syncEndpoints{}, fmt.Errorf("stat %s: %w", dst, err)
		}
	}
	if srcIsS3 && dstIsS3 && ep.srcURI.Bucket == ep.dstURI.Bucket {
		if ep.srcPrefix == "" || ep.dstPrefix == "" ||
			ep.srcPrefix == ep.dstPrefix ||
			strings.HasPrefix(ep.dstPrefix, ep.srcPrefix) ||
			strings.HasPrefix(ep.srcPrefix, ep.dstPrefix) {
			return syncEndpoints{}, usageErrorf("cannot sync %s into overlapping destination %s", src, dst)
		}
	}
	return ep, nil
}

func runS3Sync(cmd *cobra.Command, rt *s3Runtime, src, dst string, flags s3SyncFlags) error {
	format, err := resolveS3OutputFormat(cmd.Flags(), rt.flags, lookupEnv(cmd))
	if err != nil {
		return err
	}

	opts := flags.transfer.toOptions(cmd, false, true)
	opts.recursive = true
	params, err := validateS3TransferParams(src, dst, opts, format)
	if err != nil {
		return err
	}
	defer params.sseOpts.Clear()

	ep, err := resolveSyncEndpoints(src, dst, params.srcIsS3, params.dstIsS3)
	if err != nil {
		return err
	}

	if flags.delete && !opts.dryRun {
		prompt := fmt.Sprintf("Delete extraneous files or objects in %s not present in %s?", dst, src)
		if err := ConfirmDestructive(cmd, flags.yes, prompt); err != nil {
			return err
		}
	}

	cfg, client, hc, err := rt.connectWithHTTP(cmd)
	if err != nil {
		return err
	}
	defer hc.Close()

	prog := newTTYProgress(cmd, format, isQuiet(cmd))
	defer prog.Done()

	tc := newS3TransferContext(cmd, cfg, client, hc.client, opts, params, prog)

	srcEntries, dstEntries, err := collectSyncPair(tc, ep)
	if err != nil {
		return err
	}
	plan, err := buildSyncPlan(ep, srcEntries, dstEntries, flags.sizeOnly, flags.delete)
	if err != nil {
		return err
	}

	result, err := executeSyncPlan(tc, ep, plan)
	prog.Done()
	if err != nil {
		return err
	}
	return renderS3SyncOutput(cmd, format, result)
}

func collectSyncPair(tc *s3TransferContext, ep syncEndpoints) (map[string]syncEntry, map[string]syncEntry, error) {
	var (
		srcEntries map[string]syncEntry
		dstEntries map[string]syncEntry
		err        error
	)
	if ep.srcIsS3 {
		srcEntries, err = collectS3SyncEntries(tc.ctx, tc.client, ep.srcURI.Bucket, ep.srcPrefix, tc.filter)
	} else {
		srcEntries, err = collectLocalSyncEntries(ep.cleanSrc, tc.filter, true)
	}
	if err != nil {
		return nil, nil, err
	}

	if ep.dstIsS3 {
		dstEntries, err = collectS3SyncEntries(tc.ctx, tc.client, ep.dstURI.Bucket, ep.dstPrefix, tc.filter)
	} else {
		dstEntries, err = collectLocalSyncEntries(ep.cleanDst, tc.filter, false)
	}
	if err != nil {
		return nil, nil, err
	}
	return srcEntries, dstEntries, nil
}

func collectLocalSyncEntries(cleanRoot string, filter *s3PathFilter, mustExist bool) (map[string]syncEntry, error) {
	entries := make(map[string]syncEntry)
	if _, err := os.Stat(cleanRoot); err != nil {
		if !mustExist && errors.Is(err, os.ErrNotExist) {
			return entries, nil
		}
		return nil, fmt.Errorf("stat %s: %w", cleanRoot, err)
	}

	root, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("open directory %s: %w", cleanRoot, err)
	}
	defer func() { _ = root.Close() }()

	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if !filter.Match(rel) {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat %s: %w", filepath.Join(cleanRoot, filepath.FromSlash(rel)), err)
		}
		osRel := filepath.FromSlash(rel)
		entries[rel] = syncEntry{
			rel:     rel,
			osRel:   osRel,
			size:    fi.Size(),
			modTime: fi.ModTime().UTC(),
			display: filepath.Join(cleanRoot, osRel),
		}
		return nil
	})
	return entries, err
}

func collectS3SyncEntries(ctx context.Context, client *s3.Client, bucket, prefix string, filter *s3PathFilter) (map[string]syncEntry, error) {
	input := &s3.ListObjectsV2Input{Bucket: aws.String(bucket)}
	if prefix != "" {
		input.Prefix = aws.String(prefix)
	}

	entries := make(map[string]syncEntry)
	paginator := s3.NewListObjectsV2Paginator(client, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, formatS3ErrorValue(err)
		}
		for _, obj := range page.Contents {
			key := aws.ToString(obj.Key)
			if key == "" || strings.HasSuffix(key, "/") {
				continue
			}
			rel := strings.TrimPrefix(key, prefix)
			if rel == "" || !filter.Match(rel) {
				continue
			}
			entries[rel] = syncEntry{
				rel:     rel,
				size:    aws.ToInt64(obj.Size),
				modTime: aws.ToTime(obj.LastModified).UTC(),
				s3Key:   key,
				display: (S3URI{Bucket: bucket, Key: key}).String(),
			}
		}
	}
	return entries, nil
}

func syncEntryNeedsTransfer(src, dst syncEntry, exists, sizeOnly bool) bool {
	if !exists || src.size != dst.size {
		return true
	}
	if sizeOnly {
		return false
	}
	return src.modTime.UTC().Truncate(time.Second).After(dst.modTime.UTC().Truncate(time.Second))
}

func syncActionName(srcIsS3, dstIsS3 bool) string {
	switch {
	case !srcIsS3 && dstIsS3:
		return "upload"
	case srcIsS3 && !dstIsS3:
		return "download"
	default:
		return "copy"
	}
}

func buildSyncPlan(ep syncEndpoints, srcEntries, dstEntries map[string]syncEntry, sizeOnly, deleteExtraneous bool) (syncPlan, error) {
	srcKeys := sortedSyncKeys(srcEntries)
	action := syncActionName(ep.srcIsS3, ep.dstIsS3)

	var plan syncPlan
	for _, rel := range srcKeys {
		srcEnt := srcEntries[rel]
		dstEnt, exists := dstEntries[rel]
		if !syncEntryNeedsTransfer(srcEnt, dstEnt, exists, sizeOnly) {
			plan.skipped++
			continue
		}
		op, err := makeSyncTransferOp(ep, action, rel, srcEnt)
		if err != nil {
			return syncPlan{}, err
		}
		plan.transfers = append(plan.transfers, op)
	}

	if deleteExtraneous {
		dstKeys := sortedSyncKeys(dstEntries)
		for _, rel := range dstKeys {
			if _, exists := srcEntries[rel]; exists {
				continue
			}
			dstEnt := dstEntries[rel]
			delOp := syncDeleteOp{dstStr: dstEnt.display}
			if ep.dstIsS3 {
				delOp.dst = S3URI{Bucket: ep.dstURI.Bucket, Key: dstEnt.s3Key}
			} else {
				delOp.dstRel = dstEnt.osRel
			}
			plan.deletes = append(plan.deletes, delOp)
		}
	}
	return plan, nil
}

func makeSyncTransferOp(ep syncEndpoints, action, rel string, srcEnt syncEntry) (syncTransferOp, error) {
	op := syncTransferOp{
		action: action,
		src:    srcEnt,
	}
	if ep.dstIsS3 {
		op.dst = S3URI{Bucket: ep.dstURI.Bucket, Key: ep.dstPrefix + rel}
		op.dstStr = op.dst.String()
		return op, nil
	}
	safeRel, err := safeLocalRelPath(rel)
	if err != nil {
		return syncTransferOp{}, err
	}
	op.dstRel = safeRel
	op.dstStr = filepath.Join(ep.cleanDst, safeRel)
	return op, nil
}

func sortedSyncKeys(m map[string]syncEntry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func executeSyncPlan(tc *s3TransferContext, ep syncEndpoints, plan syncPlan) (s3SyncResult, error) {
	res := s3SyncResult{
		DryRun:      tc.dryRun,
		Source:      ep.srcDisplay,
		Destination: ep.dstDisplay,
		Skipped:     plan.skipped,
		Items:       make([]s3SyncItem, 0, len(plan.transfers)+len(plan.deletes)),
	}
	if tc.dryRun {
		populateDryRunSyncResult(&res, plan)
		return res, nil
	}

	if err := executeSyncTransfers(tc, ep, plan.transfers); err != nil {
		return s3SyncResult{}, err
	}
	if err := executeSyncDeletes(tc, ep, plan.deletes); err != nil {
		return s3SyncResult{}, err
	}

	recordByDst := make(map[string]s3TransferRecord, len(tc.records))
	for _, rec := range tc.records {
		recordByDst[rec.Destination] = rec
	}
	for _, op := range plan.transfers {
		rec := recordByDst[op.dstStr]
		size := op.src.size
		if rec.hasSize {
			size = rec.Bytes
		}
		res.Bytes += size
		incrementSyncActionCount(&res, op.action)
		res.Items = append(res.Items, s3SyncItem{
			Action:      op.action,
			Source:      op.src.display,
			Destination: op.dstStr,
			Bytes:       size,
			ETag:        rec.ETag,
			VersionID:   rec.VersionID,
		})
	}
	for _, del := range plan.deletes {
		res.Deleted++
		res.Items = append(res.Items, s3SyncItem{
			Action:      "delete",
			Destination: del.dstStr,
		})
	}
	return res, nil
}

func populateDryRunSyncResult(res *s3SyncResult, plan syncPlan) {
	for _, op := range plan.transfers {
		res.Bytes += op.src.size
		incrementSyncActionCount(res, op.action)
		res.Items = append(res.Items, s3SyncItem{
			Action:      op.action,
			Source:      op.src.display,
			Destination: op.dstStr,
			Bytes:       op.src.size,
		})
	}
	for _, del := range plan.deletes {
		res.Deleted++
		res.Items = append(res.Items, s3SyncItem{
			Action:      "delete",
			Destination: del.dstStr,
		})
	}
}

func incrementSyncActionCount(res *s3SyncResult, action string) {
	switch action {
	case "upload":
		res.Uploaded++
	case "download":
		res.Downloaded++
	case "copy":
		res.Copied++
	}
}

func executeSyncTransfers(tc *s3TransferContext, ep syncEndpoints, ops []syncTransferOp) error {
	if len(ops) == 0 {
		return nil
	}
	switch {
	case !ep.srcIsS3 && ep.dstIsS3:
		srcRoot, err := os.OpenRoot(ep.cleanSrc)
		if err != nil {
			return fmt.Errorf("open source directory %s: %w", ep.cleanSrc, err)
		}
		defer func() { _ = srcRoot.Close() }()
		return runConcurrentTasks(tc.ctx, tc.concurrency, len(ops), func(ctx context.Context, idx int) error {
			op := ops[idx]
			return tc.uploadLocalRootFileCtx(ctx, srcRoot, op.src.osRel, op.src.display, op.dst)
		})

	case ep.srcIsS3 && !ep.dstIsS3:
		if err := os.MkdirAll(ep.cleanDst, 0o750); err != nil {
			return fmt.Errorf("create destination directory %s: %w", ep.cleanDst, err)
		}
		dstRoot, err := os.OpenRoot(ep.cleanDst)
		if err != nil {
			return fmt.Errorf("open destination directory %s: %w", ep.cleanDst, err)
		}
		defer func() { _ = dstRoot.Close() }()
		return runConcurrentTasks(tc.ctx, tc.concurrency, len(ops), func(ctx context.Context, idx int) error {
			op := ops[idx]
			srcURI := S3URI{Bucket: ep.srcURI.Bucket, Key: op.src.s3Key}
			lastMod, err := tc.downloadToRootFileCtx(ctx, dstRoot, srcURI, op.dstRel, op.dstStr)
			if err != nil {
				return err
			}
			targetTime := lastMod
			if targetTime.IsZero() {
				targetTime = op.src.modTime
			}
			if !targetTime.IsZero() {
				_ = os.Chtimes(op.dstStr, targetTime, targetTime)
			}
			return nil
		})

	default:
		return runConcurrentTasks(tc.ctx, tc.concurrency, len(ops), func(ctx context.Context, idx int) error {
			op := ops[idx]
			srcURI := S3URI{Bucket: ep.srcURI.Bucket, Key: op.src.s3Key}
			return tc.transferSingleS3ObjectCtx(ctx, srcURI, op.dst, op.src.size, true)
		})
	}
}

func executeSyncDeletes(tc *s3TransferContext, ep syncEndpoints, dels []syncDeleteOp) error {
	if len(dels) == 0 {
		return nil
	}
	if !ep.dstIsS3 {
		dstRoot, err := os.OpenRoot(ep.cleanDst)
		if err != nil {
			return fmt.Errorf("open destination directory %s: %w", ep.cleanDst, err)
		}
		defer func() { _ = dstRoot.Close() }()
		for i, del := range dels {
			if tc.prog.Enabled() {
				tc.prog.Updatef("Deleting %d/%d: %s", i+1, len(dels), del.dstStr)
			}
			if err := dstRoot.Remove(del.dstRel); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove %s: %w", del.dstStr, err)
			}
		}
		return nil
	}

	return deleteSyncS3Objects(tc, ep.dstURI.Bucket, dels)
}

func deleteSyncS3Objects(tc *s3TransferContext, bucket string, dels []syncDeleteOp) error {
	for start := 0; start < len(dels); start += s3DeleteBatchSize {
		end := min(start+s3DeleteBatchSize, len(dels))
		objs := make([]types.ObjectIdentifier, end-start)
		for i, d := range dels[start:end] {
			objs[i] = types.ObjectIdentifier{Key: aws.String(d.dst.Key)}
		}
		if tc.prog.Enabled() {
			tc.prog.Updatef("Deleting %d/%d objects from s3://%s...", end, len(dels), bucket)
		}
		resp, err := tc.client.DeleteObjects(tc.ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(bucket),
			Delete: &types.Delete{
				Objects: objs,
				Quiet:   aws.Bool(false),
			},
		})
		if err != nil {
			return formatS3ErrorValue(err)
		}
		if len(resp.Errors) > 0 {
			first := resp.Errors[0]
			return &s3CLIError{
				Code: aws.ToString(first.Code),
				Message: fmt.Sprintf("S3 error (%s) deleting %s: %s",
					aws.ToString(first.Code),
					aws.ToString(first.Key),
					ensureSentence(collapseWhitespace(aws.ToString(first.Message))),
				),
			}
		}
	}
	return nil
}

func renderS3SyncOutput(cmd *cobra.Command, format OutputFormat, res s3SyncResult) error {
	if format != OutputTable {
		return WriteStructured(cmd.OutOrStdout(), format, res)
	}
	if isQuiet(cmd) {
		return nil
	}
	out := cmd.OutOrStdout()
	if len(res.Items) == 0 {
		if res.Skipped > 0 {
			_, err := fmt.Fprintf(out, "Already in sync (%d skipped).\n", res.Skipped)
			return err
		}
		_, err := fmt.Fprintln(out, "Nothing to sync.")
		return err
	}
	for _, item := range res.Items {
		line := formatSyncItemLine(item, res.DryRun)
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}
	return nil
}

func formatSyncItemLine(item s3SyncItem, dryRun bool) string {
	prefix := ""
	verb := ""
	switch item.Action {
	case "upload":
		verb = "Uploaded"
		if dryRun {
			prefix, verb = "(dry-run) ", "Would upload"
		}
	case "download":
		verb = "Downloaded"
		if dryRun {
			prefix, verb = "(dry-run) ", "Would download"
		}
	case "copy":
		verb = "Copied"
		if dryRun {
			prefix, verb = "(dry-run) ", "Would copy"
		}
	case "delete":
		verb = "Deleted"
		if dryRun {
			prefix, verb = "(dry-run) ", "Would delete"
		}
		return fmt.Sprintf("%s%s %s", prefix, verb, sanitizeDisplayText(item.Destination))
	}
	return fmt.Sprintf("%s%s %s -> %s (%s)",
		prefix, verb,
		sanitizeDisplayText(item.Source),
		sanitizeDisplayText(item.Destination),
		FormatIECBytes(item.Bytes),
	)
}
