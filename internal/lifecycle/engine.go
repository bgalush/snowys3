package lifecycle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"go.laravel.com/date"

	"github.com/bgalush/snowys3/internal/audit"
	"github.com/bgalush/snowys3/internal/notifications"
	"github.com/bgalush/snowys3/internal/storage"
	"github.com/bgalush/snowys3/internal/vectors"
)

// DefaultBatchSize is the default number of distinct object keys (or multipart
// uploads) fetched per bounded page during a lifecycle evaluation pass.
const DefaultBatchSize = 256

// Store is the subset of storage.Store operations required by the lifecycle Engine.
type Store interface {
	ListBuckets(ctx context.Context) ([]storage.Bucket, error)
	GetBucket(ctx context.Context, name string) (storage.Bucket, error)
	ListLifecycleObjectPage(ctx context.Context, in storage.ListLifecycleObjectPageInput) (storage.ListLifecycleObjectPageOutput, error)
	DeleteObject(ctx context.Context, in storage.DeleteObjectInput) (storage.DeleteObjectOutput, error)
	ListMultipartUploads(ctx context.Context, in storage.ListMultipartUploadsInput) (storage.ListMultipartUploadsOutput, error)
	AbortMultipartUpload(ctx context.Context, in storage.AbortMultipartUploadInput) error
}

// Engine evaluates S3 bucket lifecycle configurations in bounded batches against
// a Store without holding database write locks across pagination.
type Engine struct {
	Store               Store
	Now                 func() time.Time
	BatchSize           int
	MaxActionsPerBucket int
	Audit               *audit.Dispatcher
	Notifications       *notifications.Dispatcher
	VectorCleaner       *vectors.Cleaner
	Logger              *slog.Logger
}

// RunOptions configures a single lifecycle evaluation pass.
type RunOptions struct {
	DryRun bool
	RunID  string
}

// BucketRunResult summarizes the outcome of evaluating lifecycle rules on one bucket.
type BucketRunResult struct {
	Bucket                    string `json:"bucket"`
	DryRun                    bool   `json:"dry_run"`
	RulesEvaluated            int    `json:"rules_evaluated"`
	ExpiredObjects            int64  `json:"expired_objects"`
	ExpiredDeleteMarkers      int64  `json:"expired_delete_markers"`
	ExpiredNoncurrentVersions int64  `json:"expired_noncurrent_versions"`
	SkippedLockedVersions     int64  `json:"skipped_locked_versions"`
	AbortedMultiparts         int64  `json:"aborted_multiparts"`
	BytesReclaimed            int64  `json:"bytes_reclaimed"`
}

// TotalActions returns the total number of lifecycle mutation actions taken (or
// projected in DryRun mode) for this bucket.
func (r BucketRunResult) TotalActions() int64 {
	return r.ExpiredObjects + r.ExpiredDeleteMarkers + r.ExpiredNoncurrentVersions + r.AbortedMultiparts
}

type rulePlan struct {
	noncurrent   []Rule
	deleteMarker []Rule
	current      []Rule
	multipart    []Rule
}

func buildRulePlan(enabled []Rule) rulePlan {
	var plan rulePlan
	for _, r := range enabled {
		if r.NoncurrentVersionExpiration != nil {
			plan.noncurrent = append(plan.noncurrent, r)
		}
		if r.Expiration != nil {
			if r.Expiration.ExpiredObjectDeleteMarker != nil && *r.Expiration.ExpiredObjectDeleteMarker {
				plan.deleteMarker = append(plan.deleteMarker, r)
			}
			if r.Expiration.Days != nil || r.Expiration.Date != nil {
				plan.current = append(plan.current, r)
			}
		}
		if r.AbortIncompleteMultipartUpload != nil {
			plan.multipart = append(plan.multipart, r)
		}
	}
	return plan
}

func (p rulePlan) needsObjectScan() bool {
	return len(p.noncurrent) > 0 || len(p.deleteMarker) > 0 || len(p.current) > 0
}

// RunBucket evaluates all enabled lifecycle rules on bucketName using bounded
// pagination. It returns storage.ErrNoSuchBucket if the bucket does not exist,
// and returns a zero-count BucketRunResult with nil error if the bucket has no
// lifecycle configuration or zero enabled rules.
func (e *Engine) RunBucket(ctx context.Context, bucketName string, opts RunOptions) (BucketRunResult, error) {
	if e == nil || e.Store == nil {
		return BucketRunResult{}, errors.New("lifecycle engine requires non-nil Store")
	}
	if err := ctx.Err(); err != nil {
		return BucketRunResult{}, err
	}

	start := time.Now()
	if opts.RunID == "" {
		opts.RunID = newLifecycleRunID()
	}

	bkt, err := e.Store.GetBucket(ctx, bucketName)
	if err != nil {
		return BucketRunResult{}, err
	}

	res := BucketRunResult{
		Bucket: bkt.Name,
		DryRun: opts.DryRun,
	}
	if strings.TrimSpace(bkt.LifecycleJSON) == "" {
		return res, nil
	}

	cfg, err := DecodeConfigurationJSON(bkt.LifecycleJSON)
	if err != nil {
		e.log().ErrorContext(ctx, "lifecycle configuration decode failed",
			"run_id", opts.RunID,
			"bucket", bkt.Name,
			"error", err,
		)
		return res, fmt.Errorf("decode bucket %q lifecycle configuration: %w", bkt.Name, err)
	}

	enabled := cfg.EnabledRules()
	res.RulesEvaluated = len(enabled)
	if len(enabled) == 0 {
		return res, nil
	}

	plan := buildRulePlan(enabled)
	now := e.nowUTC(ctx)

	if plan.needsObjectScan() && !e.reachedActionCap(res) {
		if err := e.evaluateObjects(ctx, bkt, plan, now, opts, &res); err != nil {
			e.log().ErrorContext(ctx, "lifecycle object evaluation failed",
				"run_id", opts.RunID,
				"bucket", bkt.Name,
				"dry_run", opts.DryRun,
				"expired_objects", res.ExpiredObjects,
				"expired_delete_markers", res.ExpiredDeleteMarkers,
				"expired_noncurrent_versions", res.ExpiredNoncurrentVersions,
				"skipped_locked_versions", res.SkippedLockedVersions,
				"duration_ms", time.Since(start).Milliseconds(),
				"error", err,
			)
			return res, err
		}
	}

	if len(plan.multipart) > 0 && !e.reachedActionCap(res) {
		if err := e.evaluateMultiparts(ctx, bkt.Name, plan.multipart, now, opts, &res); err != nil {
			e.log().ErrorContext(ctx, "lifecycle multipart evaluation failed",
				"run_id", opts.RunID,
				"bucket", bkt.Name,
				"dry_run", opts.DryRun,
				"aborted_multiparts", res.AbortedMultiparts,
				"duration_ms", time.Since(start).Milliseconds(),
				"error", err,
			)
			return res, err
		}
	}

	durationMS := time.Since(start).Milliseconds()
	if res.TotalActions() > 0 || res.SkippedLockedVersions > 0 {
		e.log().InfoContext(ctx, "lifecycle bucket evaluation completed",
			"run_id", opts.RunID,
			"bucket", bkt.Name,
			"dry_run", opts.DryRun,
			"rules_evaluated", res.RulesEvaluated,
			"expired_objects", res.ExpiredObjects,
			"expired_delete_markers", res.ExpiredDeleteMarkers,
			"expired_noncurrent_versions", res.ExpiredNoncurrentVersions,
			"skipped_locked_versions", res.SkippedLockedVersions,
			"aborted_multiparts", res.AbortedMultiparts,
			"bytes_reclaimed", res.BytesReclaimed,
			"duration_ms", durationMS,
		)
	} else {
		e.log().DebugContext(ctx, "lifecycle bucket evaluation completed with no expirations",
			"run_id", opts.RunID,
			"bucket", bkt.Name,
			"dry_run", opts.DryRun,
			"rules_evaluated", res.RulesEvaluated,
			"duration_ms", durationMS,
		)
	}

	return res, nil
}

// RunAll evaluates every bucket that has a non-empty lifecycle configuration.
// Errors on individual buckets are aggregated and returned without aborting
// evaluation of remaining buckets.
func (e *Engine) RunAll(ctx context.Context, opts RunOptions) ([]BucketRunResult, error) {
	if e == nil || e.Store == nil {
		return nil, errors.New("lifecycle engine requires non-nil Store")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if opts.RunID == "" {
		opts.RunID = newLifecycleRunID()
	}
	buckets, err := e.Store.ListBuckets(ctx)
	if err != nil {
		return nil, err
	}

	var (
		results []BucketRunResult
		errs    []error
	)
	for _, bkt := range buckets {
		if strings.TrimSpace(bkt.LifecycleJSON) == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		res, runErr := e.RunBucket(ctx, bkt.Name, opts)
		if runErr != nil {
			if errors.Is(runErr, storage.ErrNoSuchBucket) {
				continue
			}
			errs = append(errs, fmt.Errorf("bucket %q: %w", bkt.Name, runErr))
			continue
		}
		results = append(results, res)
	}
	return results, errors.Join(errs...)
}

func (e *Engine) evaluateObjects(
	ctx context.Context,
	bkt storage.Bucket,
	plan rulePlan,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) error {
	batchSize := e.effectiveBatchSize()
	afterKey := ""

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.reachedActionCap(*res) {
			return nil
		}

		page, err := e.Store.ListLifecycleObjectPage(ctx, storage.ListLifecycleObjectPageInput{
			Bucket:   bkt.Name,
			AfterKey: afterKey,
			Limit:    batchSize,
		})
		if err != nil {
			return err
		}

		for _, group := range page.Keys {
			if err := ctx.Err(); err != nil {
				return err
			}
			if e.reachedActionCap(*res) {
				return nil
			}
			if err := e.evaluateKeyGroup(ctx, bkt, group, plan, now, opts, res); err != nil {
				return err
			}
		}

		if !page.HasMore || page.NextAfterKey == "" || page.NextAfterKey <= afterKey {
			return nil
		}
		afterKey = page.NextAfterKey
	}
}

func (e *Engine) evaluateKeyGroup(
	ctx context.Context,
	bkt storage.Bucket,
	group storage.LifecycleKeyGroup,
	plan rulePlan,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) error {
	if len(group.Versions) == 0 {
		return nil
	}

	var (
		latest     *storage.LifecycleObjectVersion
		noncurrent []storage.LifecycleObjectVersion
	)
	for i := range group.Versions {
		if group.Versions[i].IsLatest && latest == nil {
			latest = &group.Versions[i]
		} else {
			noncurrent = append(noncurrent, group.Versions[i])
		}
	}

	// Phase 1: NoncurrentVersionExpiration (runs before ExpiredObjectDeleteMarker
	// so newly orphaned delete markers can be cleaned up in the same pass).
	var deletedNoncurrent map[string]struct{}
	if len(plan.noncurrent) > 0 && len(noncurrent) > 0 {
		var err error
		deletedNoncurrent, err = e.evaluateNoncurrent(ctx, bkt, group.Key, noncurrent, plan.noncurrent, now, opts, res)
		if err != nil {
			return err
		}
	}

	if e.reachedActionCap(*res) || latest == nil {
		return nil
	}

	// Phase 2: ExpiredObjectDeleteMarker (applies only when latest is a delete marker
	// and zero noncurrent versions remain beneath it).
	if len(plan.deleteMarker) > 0 && latest.IsDeleteMarker {
		remainingNoncurrent := len(noncurrent) - len(deletedNoncurrent)
		if err := e.evaluateDeleteMarker(ctx, bkt, group.Key, *latest, remainingNoncurrent > 0, plan.deleteMarker, now, opts, res); err != nil {
			return err
		}
	}

	if e.reachedActionCap(*res) {
		return nil
	}

	// Phase 3: Current object Expiration (Days / Date).
	if len(plan.current) > 0 && !latest.IsDeleteMarker {
		if err := e.evaluateCurrent(ctx, bkt, *latest, noncurrent, deletedNoncurrent, plan.current, now, opts, res); err != nil {
			return err
		}
	}

	return nil
}

func (e *Engine) evaluateNoncurrent(
	ctx context.Context,
	bkt storage.Bucket,
	key string,
	noncurrent []storage.LifecycleObjectVersion,
	rules []Rule,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) (map[string]struct{}, error) {
	toDelete := collectExpiredNoncurrent(noncurrent, rules, now)
	if len(toDelete) == 0 {
		return nil, nil
	}

	deleted := make(map[string]struct{}, len(toDelete))
	for _, v := range noncurrent {
		if _, ok := toDelete[v.VersionID]; !ok {
			continue
		}
		if e.reachedActionCap(*res) {
			break
		}
		expired, err := e.expireNoncurrentVersion(ctx, bkt, key, v, now, opts, res)
		if err != nil {
			return deleted, err
		}
		if expired {
			deleted[v.VersionID] = struct{}{}
		}
	}
	return deleted, nil
}

func collectExpiredNoncurrent(
	noncurrent []storage.LifecycleObjectVersion,
	rules []Rule,
	now time.Time,
) map[string]struct{} {
	// Deduplicate across all matching rules so each version ID is deleted at most once.
	toDelete := make(map[string]struct{})
	for _, rule := range rules {
		matching := make([]VersionRef, 0, len(noncurrent))
		for _, v := range noncurrent {
			if !rule.MatchesObject(v.Key, v.Size, v.Tags) {
				continue
			}
			matching = append(matching, VersionRef{
				Key:             v.Key,
				VersionID:       v.VersionID,
				NoncurrentSince: derefTime(v.NoncurrentSince),
			})
		}
		for _, exp := range rule.NoncurrentVersionsToExpire(matching, now) {
			toDelete[exp.VersionID] = struct{}{}
		}
	}
	return toDelete
}

func (e *Engine) expireNoncurrentVersion(
	ctx context.Context,
	bkt storage.Bucket,
	key string,
	v storage.LifecycleObjectVersion,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) (bool, error) {
	bucketName := bkt.Name
	if storage.IsObjectLockedAt(v.IsDeleteMarker, v.RetainUntilDate, v.LegalHoldStatus, now) {
		res.SkippedLockedVersions++
		if !opts.DryRun {
			e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.SkipLockedVersion", bucketName, key, v.VersionID, "ObjectLocked")
		}
		return false, nil
	}
	if !opts.DryRun {
		deleted, err := e.deleteNoncurrentVersion(ctx, bkt, key, v, now, opts, res)
		if err != nil || !deleted {
			return false, err
		}
	}
	res.ExpiredNoncurrentVersions++
	if !v.IsDeleteMarker {
		res.BytesReclaimed += v.Size
	}
	return true, nil
}

func (e *Engine) deleteNoncurrentVersion(
	ctx context.Context,
	bkt storage.Bucket,
	key string,
	v storage.LifecycleObjectVersion,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) (bool, error) {
	bucketName := bkt.Name
	if err := e.emitLifecycleIntent(ctx, opts.RunID, "Lifecycle.ExpireNoncurrentVersion", bucketName, key, v.VersionID); err != nil {
		return false, err
	}
	delOut, err := e.Store.DeleteObject(ctx, storage.DeleteObjectInput{
		Bucket:    bucketName,
		Key:       key,
		VersionID: v.VersionID,
	})
	if err != nil {
		return false, e.handleNoncurrentDeleteError(ctx, bucketName, key, v.VersionID, opts.RunID, err, res)
	}
	if !delOut.Deleted {
		if e.Audit != nil && e.Audit.IsStrict() {
			e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireNoncurrentVersion", bucketName, key, v.VersionID, "NotDeleted")
		}
		return false, nil
	}
	e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireNoncurrentVersion", bucketName, key, v.VersionID, "")
	var sizePtr *int64
	if !v.IsDeleteMarker {
		sz := v.Size
		sizePtr = &sz
	}
	e.emitLifecycleNotification(bkt, storage.EmittedLifecycleExpirationDelete, key, v.VersionID, v.ETag, sizePtr, now, opts.RunID)
	e.enqueueVectorObjectDeleted(bkt, key, v.VersionID, delOut)
	return true, nil
}

func (e *Engine) handleNoncurrentDeleteError(
	ctx context.Context,
	bucketName, key, versionID, runID string,
	err error,
	res *BucketRunResult,
) error {
	if errors.Is(err, storage.ErrNoSuchKey) || errors.Is(err, storage.ErrNoSuchVersion) {
		if e.Audit != nil && e.Audit.IsStrict() {
			e.emitLifecycleOutcome(ctx, runID, "Lifecycle.ExpireNoncurrentVersion", bucketName, key, versionID, "NoSuchVersion")
		}
		return nil
	}
	if errors.Is(err, storage.ErrObjectLocked) {
		res.SkippedLockedVersions++
		e.emitLifecycleOutcome(ctx, runID, "Lifecycle.ExpireNoncurrentVersion", bucketName, key, versionID, "ObjectLocked")
		return nil
	}
	e.emitLifecycleOutcome(ctx, runID, "Lifecycle.ExpireNoncurrentVersion", bucketName, key, versionID, "DeleteError")
	return err
}

func (e *Engine) evaluateDeleteMarker(
	ctx context.Context,
	bkt storage.Bucket,
	key string,
	latest storage.LifecycleObjectVersion,
	hasNoncurrent bool,
	rules []Rule,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) error {
	bucketName := bkt.Name
	matched := false
	for _, rule := range rules {
		if rule.ShouldExpireDeleteMarker(latest.IsLatest, hasNoncurrent) && rule.Filter.MatchesObject(key, 0, nil) {
			matched = true
			break
		}
	}
	if !matched || e.reachedActionCap(*res) {
		return nil
	}

	if !opts.DryRun {
		if err := e.emitLifecycleIntent(ctx, opts.RunID, "Lifecycle.ExpireDeleteMarker", bucketName, key, latest.VersionID); err != nil {
			return err
		}
		delOut, err := e.Store.DeleteObject(ctx, storage.DeleteObjectInput{
			Bucket:    bucketName,
			Key:       key,
			VersionID: latest.VersionID,
		})
		if err != nil {
			if errors.Is(err, storage.ErrNoSuchKey) || errors.Is(err, storage.ErrNoSuchVersion) {
				if e.Audit != nil && e.Audit.IsStrict() {
					e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireDeleteMarker", bucketName, key, latest.VersionID, "NoSuchVersion")
				}
				return nil
			}
			e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireDeleteMarker", bucketName, key, latest.VersionID, "DeleteError")
			return err
		}
		if !delOut.Deleted {
			if e.Audit != nil && e.Audit.IsStrict() {
				e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireDeleteMarker", bucketName, key, latest.VersionID, "NotDeleted")
			}
			return nil
		}
		e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireDeleteMarker", bucketName, key, latest.VersionID, "")
		e.emitLifecycleNotification(bkt, storage.EmittedLifecycleExpirationDelete, key, latest.VersionID, "", nil, now, opts.RunID)
	}
	res.ExpiredDeleteMarkers++
	return nil
}

func (e *Engine) evaluateCurrent(
	ctx context.Context,
	bkt storage.Bucket,
	latest storage.LifecycleObjectVersion,
	noncurrent []storage.LifecycleObjectVersion,
	deletedNoncurrent map[string]struct{},
	rules []Rule,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) error {
	matched := false
	for _, rule := range rules {
		if rule.ShouldExpireCurrent(latest.CreatedAt, now) && rule.MatchesObject(latest.Key, latest.Size, latest.Tags) {
			matched = true
			break
		}
	}
	if !matched || e.reachedActionCap(*res) {
		return nil
	}

	reclaimed := currentExpirationReclaimedBytes(bkt.VersioningStatus, latest, noncurrent, deletedNoncurrent)

	if !opts.DryRun {
		if err := e.emitLifecycleIntent(ctx, opts.RunID, "Lifecycle.ExpireObject", bkt.Name, latest.Key, latest.VersionID); err != nil {
			return err
		}
		delOut, err := e.Store.DeleteObject(ctx, storage.DeleteObjectInput{
			Bucket: bkt.Name,
			Key:    latest.Key,
			IfCurrentMatch: &storage.CurrentObjectMatch{
				VersionID: latest.VersionID,
				CreatedAt: latest.CreatedAt,
				UpdatedAt: latest.UpdatedAt,
				ETag:      latest.ETag,
			},
		})
		if err != nil {
			if errors.Is(err, storage.ErrNoSuchKey) {
				if e.Audit != nil && e.Audit.IsStrict() {
					e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireObject", bkt.Name, latest.Key, latest.VersionID, "NoSuchKey")
				}
				return nil
			}
			e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireObject", bkt.Name, latest.Key, latest.VersionID, "DeleteError")
			return err
		}
		if !delOut.Deleted && !delOut.DeleteMarker {
			if e.Audit != nil && e.Audit.IsStrict() {
				e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireObject", bkt.Name, latest.Key, latest.VersionID, "NotDeleted")
			}
			return nil
		}
		verID := latest.VersionID
		if delOut.VersionID != "" {
			verID = delOut.VersionID
		}
		e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.ExpireObject", bkt.Name, latest.Key, verID, "")
		if delOut.DeleteMarker {
			e.emitLifecycleNotification(bkt, storage.EmittedLifecycleExpirationDeleteMarkerCreated, latest.Key, verID, "", nil, now, opts.RunID)
		} else {
			sz := latest.Size
			e.emitLifecycleNotification(bkt, storage.EmittedLifecycleExpirationDelete, latest.Key, verID, latest.ETag, &sz, now, opts.RunID)
			e.enqueueVectorObjectDeleted(bkt, latest.Key, "", delOut)
		}
	}
	res.ExpiredObjects++
	res.BytesReclaimed += reclaimed
	return nil
}

func currentExpirationReclaimedBytes(
	versioningStatus storage.VersioningStatus,
	latest storage.LifecycleObjectVersion,
	noncurrent []storage.LifecycleObjectVersion,
	deletedNoncurrent map[string]struct{},
) int64 {
	switch versioningStatus {
	case storage.VersioningEnabled:
		// Unversioned DeleteObject on an Enabled bucket inserts a delete marker
		// and demotes the current version to noncurrent (0 bytes reclaimed now).
		return 0
	case storage.VersioningSuspended:
		// Inserting a "null" delete marker on a Suspended bucket replaces any
		// existing "null" object version for this key.
		if latest.VersionID == storage.NullVersionID {
			return latest.Size
		}
		for _, v := range noncurrent {
			if _, removed := deletedNoncurrent[v.VersionID]; removed {
				continue
			}
			if v.VersionID == storage.NullVersionID && !v.IsDeleteMarker {
				return v.Size
			}
		}
		return 0
	case storage.VersioningUnversioned:
		// Unversioned (including filetree): DeleteObject permanently deletes the object.
		return latest.Size
	default:
		// Unversioned (including filetree): DeleteObject permanently deletes the object.
		return latest.Size
	}
}

func (e *Engine) evaluateMultiparts(
	ctx context.Context,
	bucketName string,
	rules []Rule,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) error {
	batchSize := e.effectiveBatchSize()
	keyMarker := ""
	uploadIDMarker := ""

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.reachedActionCap(*res) {
			return nil
		}

		maxUploads := batchSize
		page, err := e.Store.ListMultipartUploads(ctx, storage.ListMultipartUploadsInput{
			Bucket:         bucketName,
			KeyMarker:      keyMarker,
			UploadIDMarker: uploadIDMarker,
			MaxUploads:     &maxUploads,
			IncludeExpired: true,
		})
		if err != nil {
			return err
		}

		for _, up := range page.Uploads {
			if err := ctx.Err(); err != nil {
				return err
			}
			if e.reachedActionCap(*res) {
				return nil
			}
			if err := e.evaluateMultipartUpload(ctx, bucketName, up, rules, now, opts, res); err != nil {
				return err
			}
		}

		if !page.IsTruncated || page.NextKeyMarker == "" {
			return nil
		}
		if page.NextKeyMarker < keyMarker || (page.NextKeyMarker == keyMarker && page.NextUploadIDMarker <= uploadIDMarker) {
			return nil
		}
		keyMarker = page.NextKeyMarker
		uploadIDMarker = page.NextUploadIDMarker
	}
}

func (e *Engine) evaluateMultipartUpload(
	ctx context.Context,
	bucketName string,
	up storage.MultipartUpload,
	rules []Rule,
	now time.Time,
	opts RunOptions,
	res *BucketRunResult,
) error {
	if !matchesAnyMultipartRule(rules, up, now) {
		return nil
	}
	if !opts.DryRun {
		if err := e.emitLifecycleIntent(ctx, opts.RunID, "Lifecycle.AbortMultipartUpload", bucketName, up.Key, ""); err != nil {
			return err
		}
		if err := e.Store.AbortMultipartUpload(ctx, storage.AbortMultipartUploadInput{
			Bucket:   bucketName,
			Key:      up.Key,
			UploadID: up.UploadID,
		}); err != nil {
			if errors.Is(err, storage.ErrNoSuchUpload) {
				if e.Audit != nil && e.Audit.IsStrict() {
					e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.AbortMultipartUpload", bucketName, up.Key, "", "NoSuchUpload")
				}
				return nil
			}
			e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.AbortMultipartUpload", bucketName, up.Key, "", "AbortError")
			return err
		}
		e.emitLifecycleOutcome(ctx, opts.RunID, "Lifecycle.AbortMultipartUpload", bucketName, up.Key, "", "")
	}
	res.AbortedMultiparts++
	res.BytesReclaimed += up.StagedBytes
	return nil
}

func matchesAnyMultipartRule(rules []Rule, up storage.MultipartUpload, now time.Time) bool {
	for _, rule := range rules {
		if rule.MatchesMultipart(up.Key) && rule.ShouldAbortMultipart(up.CreatedAt, now) {
			return true
		}
	}
	return false
}

func (e *Engine) effectiveBatchSize() int {
	if e.BatchSize <= 0 {
		return DefaultBatchSize
	}
	return storage.NormalizeLifecyclePageLimit(e.BatchSize)
}

func (e *Engine) reachedActionCap(res BucketRunResult) bool {
	return e.MaxActionsPerBucket > 0 && res.TotalActions() >= int64(e.MaxActionsPerBucket)
}

func (e *Engine) nowUTC(ctx context.Context) time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return contextNowUTC(ctx)
}

func contextNowUTC(ctx context.Context) (t time.Time) {
	defer func() {
		if recover() != nil {
			t = time.Now().UTC()
		}
	}()
	return date.Now(ctx).UTC()
}

func derefTime(p *time.Time) time.Time {
	if p == nil {
		return time.Time{}
	}
	return *p
}

func (e *Engine) log() *slog.Logger {
	if e != nil && e.Logger != nil {
		return e.Logger
	}
	return slog.Default()
}

func newLifecycleRunID() string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return "lifecycle-" + hex.EncodeToString(raw[:])
}

func (e *Engine) emitLifecycleIntent(ctx context.Context, runID, action, bucket, key, versionID string) error {
	if e.Audit == nil || !e.Audit.IsStrict() || !e.Audit.ShouldAudit(audit.CategorySystemMutation) {
		return nil
	}
	err := e.Audit.EmitIntent(ctx, audit.Event{
		RunID:     runID,
		Category:  audit.CategorySystemMutation,
		Action:    action,
		Actor:     audit.Actor{AuthType: audit.AuthTypeSystem},
		Bucket:    bucket,
		Key:       key,
		VersionID: versionID,
	})
	if err != nil {
		e.log().ErrorContext(ctx, "pausing lifecycle expiration because audit sinks are unavailable in strict mode",
			"run_id", runID,
			"action", action,
			"bucket", bucket,
			"error", err,
		)
		return err
	}
	return nil
}

func (e *Engine) emitLifecycleOutcome(ctx context.Context, runID, action, bucket, key, versionID, errCode string) {
	if e.Audit == nil || !e.Audit.ShouldAudit(audit.CategorySystemMutation) {
		return
	}
	_ = e.Audit.EmitOutcome(ctx, audit.Event{
		RunID:     runID,
		Category:  audit.CategorySystemMutation,
		Action:    action,
		Actor:     audit.Actor{AuthType: audit.AuthTypeSystem},
		Bucket:    bucket,
		Key:       key,
		VersionID: versionID,
		ErrorCode: errCode,
	})
}

func (e *Engine) emitLifecycleNotification(bkt storage.Bucket, eventName, key, versionID, etag string, size *int64, eventTime time.Time, runID string) {
	if e == nil || e.Notifications == nil || bkt.NotificationConfig == "" {
		return
	}
	e.Notifications.Emit(bkt, notifications.Event{
		EventName:       eventName,
		EventTime:       eventTime.UTC(),
		Bucket:          bkt.Name,
		ObjectKey:       key,
		ObjectSize:      size,
		ObjectETag:      etag,
		ObjectVersionID: versionID,
		PrincipalID:     "snowy:lifecycle",
		RequestID:       runID,
	})
}

func (e *Engine) enqueueVectorObjectDeleted(bkt storage.Bucket, key, fallbackVersionID string, out storage.DeleteObjectOutput) {
	if e == nil || e.VectorCleaner == nil || !out.Deleted || out.DeleteMarker {
		return
	}
	versionID := out.VersionID
	if versionID == "" {
		versionID = fallbackVersionID
	}
	e.VectorCleaner.EnqueueObjectDeleted(vectors.BucketRef{
		ID:          bkt.ID,
		Name:        bkt.Name,
		StorageType: bkt.StorageType,
	}, key, versionID)
}
