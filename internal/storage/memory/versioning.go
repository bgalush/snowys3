package memory

import (
	"slices"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

type memWritePlan struct {
	versionID         string
	replacedIdx       int // -1 if none
	replacedObj       *memObject
	preserveCreatedAt bool
	oldSize           int64
	deltaObjects      int64
}

func liveLatestMemMetaLocked(mb *memBucket, key string) *storage.Object {
	versions := mb.objects[key]
	if len(versions) == 0 || versions[0].obj.IsDeleteMarker {
		return nil
	}
	cp := versions[0].obj
	return &cp
}

func findMemVersionIdxLocked(versions []*memObject, versionID string) int {
	for idx, v := range versions {
		if v.obj.VersionID == versionID {
			return idx
		}
	}
	return -1
}

func preflightMemWriteQuotaLocked(mb *memBucket, key string) (existingBytes int64, isNewObject bool) {
	versions := mb.objects[key]
	switch mb.bucket.VersioningStatus {
	case storage.VersioningEnabled:
		return 0, true
	case storage.VersioningSuspended:
		if idx := findMemVersionIdxLocked(versions, storage.NullVersionID); idx >= 0 {
			return versions[idx].obj.Size, false
		}
		return 0, true
	case storage.VersioningUnversioned:
		if len(versions) > 0 {
			return versions[0].obj.Size, false
		}
		return 0, true
	}
	if len(versions) > 0 {
		return versions[0].obj.Size, false
	}
	return 0, true
}

func planMemWriteLocked(mb *memBucket, key string) (memWritePlan, error) {
	writePlan, err := storage.PlanObjectWrite(mb.bucket.VersioningStatus)
	if err != nil {
		return memWritePlan{}, err
	}
	versions := mb.objects[key]
	switch writePlan.Mode {
	case storage.WriteVersionEnabled:
		return memWritePlan{
			versionID:    writePlan.VersionID,
			replacedIdx:  -1,
			deltaObjects: 1,
		}, nil
	case storage.WriteVersionSuspended:
		if idx := findMemVersionIdxLocked(versions, storage.NullVersionID); idx >= 0 {
			return memWritePlan{
				versionID:    writePlan.VersionID,
				replacedIdx:  idx,
				replacedObj:  versions[idx],
				oldSize:      versions[idx].obj.Size,
				deltaObjects: 0,
			}, nil
		}
		return memWritePlan{
			versionID:    writePlan.VersionID,
			replacedIdx:  -1,
			deltaObjects: 1,
		}, nil
	case storage.WriteVersionUnversioned:
		if len(versions) > 0 {
			return memWritePlan{
				versionID:         writePlan.VersionID,
				replacedIdx:       0,
				replacedObj:       versions[0],
				preserveCreatedAt: true,
				oldSize:           versions[0].obj.Size,
				deltaObjects:      0,
			}, nil
		}
		return memWritePlan{
			versionID:    writePlan.VersionID,
			replacedIdx:  -1,
			deltaObjects: 1,
		}, nil
	}
	return memWritePlan{
		versionID:    writePlan.VersionID,
		replacedIdx:  -1,
		deltaObjects: 1,
	}, nil
}

func (b *Backend) applyMemWriteLocked(mb *memBucket, key string, plan memWritePlan, newEntry *memObject, now time.Time) {
	versions := mb.objects[key]
	if plan.replacedIdx >= 0 && plan.replacedIdx < len(versions) {
		b.releaseSegmentsLocked(versions[plan.replacedIdx].segments)
		versions = slices.Delete(versions, plan.replacedIdx, plan.replacedIdx+1)
	}
	if len(versions) > 0 && versions[0].obj.IsLatest {
		versions[0].obj.IsLatest = false
		ts := now
		versions[0].obj.NoncurrentSince = &ts
	}
	updated := make([]*memObject, 0, len(versions)+1)
	updated = append(updated, newEntry)
	updated = append(updated, versions...)
	mb.objects[key] = updated
}

func lookupMemObjectForReadLocked(mb *memBucket, key, versionID string) (*memObject, error) {
	versions := mb.objects[key]
	if versionID == "" {
		if len(versions) == 0 {
			return nil, storage.ErrNoSuchKey
		}
		latest := versions[0]
		if latest.obj.IsDeleteMarker {
			return nil, &storage.DeleteMarkerError{
				VersionID:        latest.obj.VersionID,
				LastModified:     latest.obj.UpdatedAt,
				IsLatest:         true,
				MethodNotAllowed: false,
			}
		}
		return latest, nil
	}
	idx := findMemVersionIdxLocked(versions, versionID)
	if idx < 0 {
		return nil, storage.ErrNoSuchVersion
	}
	target := versions[idx]
	if target.obj.IsDeleteMarker {
		return nil, &storage.DeleteMarkerError{
			VersionID:        target.obj.VersionID,
			LastModified:     target.obj.UpdatedAt,
			IsLatest:         target.obj.IsLatest,
			MethodNotAllowed: true,
		}
	}
	return target, nil
}

func (b *Backend) deleteMemUnversionedObjectLocked(mb *memBucket, key string) storage.DeleteObjectOutput {
	versions := mb.objects[key]
	if len(versions) == 0 {
		return storage.DeleteObjectOutput{}
	}
	target := versions[0]
	b.releaseSegmentsLocked(target.segments)
	delete(mb.objects, key)
	mb.bucket.LogicalBytes = max(mb.bucket.LogicalBytes-target.obj.Size, 0)
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount-1, 0)
	return storage.DeleteObjectOutput{Deleted: true}
}

func (b *Backend) insertMemEnabledDeleteMarkerLocked(mb *memBucket, key string, now time.Time) (storage.DeleteObjectOutput, error) {
	markerID, err := storage.GenerateVersionID()
	if err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	versions := mb.objects[key]
	if len(versions) > 0 && versions[0].obj.IsLatest {
		versions[0].obj.IsLatest = false
		ts := now
		versions[0].obj.NoncurrentSince = &ts
	}
	b.nextObjID++
	marker := &memObject{
		obj: storage.Object{
			ID:             b.nextObjID,
			BucketID:       mb.bucket.ID,
			Key:            key,
			VersionID:      markerID,
			IsLatest:       true,
			IsDeleteMarker: true,
			Size:           0,
			ContentType:    storage.DefaultContentType,
			UserMetadata:   map[string]string{},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		tags: map[string]string{},
	}
	updated := make([]*memObject, 0, len(versions)+1)
	updated = append(updated, marker)
	updated = append(updated, versions...)
	mb.objects[key] = updated
	mb.bucket.ObjectCount++
	return storage.DeleteObjectOutput{
		VersionID:    markerID,
		DeleteMarker: true,
		Deleted:      true,
	}, nil
}

func (b *Backend) insertMemSuspendedDeleteMarkerLocked(mb *memBucket, key string, now time.Time) storage.DeleteObjectOutput {
	versions := mb.objects[key]
	var (
		replacedBytes int64
		deltaObjects  int64 = 1
	)
	if idx := findMemVersionIdxLocked(versions, storage.NullVersionID); idx >= 0 {
		old := versions[idx]
		b.releaseSegmentsLocked(old.segments)
		replacedBytes = old.obj.Size
		deltaObjects = 0
		versions = slices.Delete(versions, idx, idx+1)
	}
	if len(versions) > 0 && versions[0].obj.IsLatest {
		versions[0].obj.IsLatest = false
		ts := now
		versions[0].obj.NoncurrentSince = &ts
	}
	b.nextObjID++
	marker := &memObject{
		obj: storage.Object{
			ID:             b.nextObjID,
			BucketID:       mb.bucket.ID,
			Key:            key,
			VersionID:      storage.NullVersionID,
			IsLatest:       true,
			IsDeleteMarker: true,
			Size:           0,
			ContentType:    storage.DefaultContentType,
			UserMetadata:   map[string]string{},
			CreatedAt:      now,
			UpdatedAt:      now,
		},
		tags: map[string]string{},
	}
	updated := make([]*memObject, 0, len(versions)+1)
	updated = append(updated, marker)
	updated = append(updated, versions...)
	mb.objects[key] = updated
	mb.bucket.LogicalBytes = max(mb.bucket.LogicalBytes-replacedBytes, 0)
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount+deltaObjects, 0)
	return storage.DeleteObjectOutput{
		VersionID:    storage.NullVersionID,
		DeleteMarker: true,
		Deleted:      true,
	}
}

func (b *Backend) deleteMemObjectByVersionLocked(mb *memBucket, key, versionID string, bypassGovernance bool, now time.Time) (storage.DeleteObjectOutput, error) {
	versions := mb.objects[key]
	idx := findMemVersionIdxLocked(versions, versionID)
	if idx < 0 {
		return storage.DeleteObjectOutput{}, nil
	}
	target := versions[idx]
	if err := storage.CheckObjectDeletable(target.obj, bypassGovernance, now); err != nil {
		return storage.DeleteObjectOutput{}, err
	}
	b.releaseSegmentsLocked(target.segments)
	mb.bucket.LogicalBytes = max(mb.bucket.LogicalBytes-target.obj.Size, 0)
	mb.bucket.ObjectCount = max(mb.bucket.ObjectCount-1, 0)
	versions = slices.Delete(versions, idx, idx+1)
	if len(versions) == 0 {
		delete(mb.objects, key)
	} else {
		if storage.PlanVersionDeletePromotion(idx == 0).PromoteNext {
			versions[0].obj.IsLatest = true
			versions[0].obj.NoncurrentSince = nil
		}
		mb.objects[key] = versions
	}
	return storage.DeleteObjectOutput{
		VersionID:    target.obj.VersionID,
		DeleteMarker: target.obj.IsDeleteMarker,
		Deleted:      true,
	}, nil
}
