package sqlitecommon

import (
	"strings"
	"time"

	"github.com/bgalush/snowys3/internal/storage"
)

// VersionListItem represents a single object version or delete marker fed into VersionListAcc
// in canonical (key ASC, newest-first) order.
type VersionListItem struct {
	Key            string
	VersionID      string
	IsLatest       bool
	IsDeleteMarker bool
	Size           int64
	ETag           string
	LastModified   time.Time
	Retention      *storage.ObjectRetention
	LegalHold      storage.LegalHoldStatus
}

// VersionListAcc accumulates ListObjectVersions output with delimiter common-prefix collapsing
// and exact S3 NextKeyMarker / NextVersionIDMarker pagination across cas, filetree, and memory.
type VersionListAcc struct {
	in            storage.ListObjectVersionsInput
	maxKeys       int
	out           *storage.ListObjectVersionsOutput
	slotCount     int
	activeCP      string
	lastKey       string
	lastVersionID string
	lastWasPrefix bool
}

// NewVersionListAcc creates a VersionListAcc for the given input, maxKeys ceiling, and output target.
func NewVersionListAcc(in storage.ListObjectVersionsInput, maxKeys int, out *storage.ListObjectVersionsOutput) *VersionListAcc {
	return &VersionListAcc{
		in:      in,
		maxKeys: maxKeys,
		out:     out,
	}
}

func (a *VersionListAcc) truncate() bool {
	a.out.IsTruncated = true
	a.out.NextKeyMarker = a.lastKey
	if !a.lastWasPrefix {
		a.out.NextVersionIDMarker = a.lastVersionID
	}
	return true
}

// Add consumes item in canonical order and returns true once the page is full and truncated.
func (a *VersionListAcc) Add(item VersionListItem) bool {
	if a.in.Delimiter != "" {
		rest := strings.TrimPrefix(item.Key, a.in.Prefix)
		if idx := strings.Index(rest, a.in.Delimiter); idx >= 0 {
			cp := a.in.Prefix + rest[:idx+len(a.in.Delimiter)]
			if (a.in.KeyMarker != "" && cp <= a.in.KeyMarker) || cp == a.activeCP {
				a.lastKey = item.Key
				a.lastVersionID = item.VersionID
				if cp == a.activeCP {
					a.lastWasPrefix = true
				}
				return false
			}
			if a.slotCount >= a.maxKeys {
				return a.truncate()
			}
			a.activeCP = cp
			a.out.CommonPrefixes = append(a.out.CommonPrefixes, storage.CommonPrefix{Prefix: cp})
			a.slotCount++
			a.lastKey = item.Key
			a.lastVersionID = item.VersionID
			a.lastWasPrefix = true
			return false
		}
	}

	a.activeCP = ""
	if a.slotCount >= a.maxKeys {
		return a.truncate()
	}
	if item.IsDeleteMarker {
		dm := storage.DeleteMarkerEntry{
			Key:          item.Key,
			VersionID:    item.VersionID,
			IsLatest:     item.IsLatest,
			LastModified: item.LastModified,
		}
		a.out.DeleteMarkers = append(a.out.DeleteMarkers, dm)
		a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
			IsDeleteMarker: true,
			DeleteMarker:   dm,
		})
	} else {
		ver := storage.ObjectVersion{
			Key:          item.Key,
			VersionID:    item.VersionID,
			IsLatest:     item.IsLatest,
			Size:         item.Size,
			ETag:         item.ETag,
			LastModified: item.LastModified,
			Retention:    item.Retention,
			LegalHold:    item.LegalHold,
		}
		a.out.Versions = append(a.out.Versions, ver)
		a.out.Entries = append(a.out.Entries, storage.ListVersionEntry{
			Version: ver,
		})
	}
	a.slotCount++
	a.lastKey = item.Key
	a.lastVersionID = item.VersionID
	a.lastWasPrefix = false
	return false
}
