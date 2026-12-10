package restore

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/bgalush/snowys3/internal/testutil"
)

const maxFuzzSnapshotBytes = 256 * 1024

func FuzzValidateStagedSnapshot(f *testing.F) {
	templateBytes := testutil.MustTemplateDBBytes(f)

	f.Add([]byte{})
	f.Add([]byte("not a sqlite database at all"))
	f.Add([]byte("SQLite format 3\x00"))
	if len(templateBytes) >= 100 {
		f.Add(templateBytes[:100])
	}
	if len(templateBytes) >= 4096 {
		f.Add(templateBytes[:4096])
	}
	f.Add(templateBytes)

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxFuzzSnapshotBytes {
			data = data[:maxFuzzSnapshotBytes]
		}

		snapPath := filepath.Join(t.TempDir(), "fuzz-snap.sqlite")
		if err := os.WriteFile(snapPath, data, 0o600); err != nil {
			t.Fatalf("write fuzz snapshot: %v", err)
		}

		ver, err := validateStagedSnapshot(context.Background(), snapPath)
		if err != nil {
			return
		}
		if ver > currentSchemaVersion() {
			t.Fatalf("validateStagedSnapshot accepted downgrade version %d > %d", ver, currentSchemaVersion())
		}
		if !bytes.HasPrefix(data, []byte("SQLite format 3\x00")) {
			t.Fatalf("validateStagedSnapshot accepted non-SQLite payload of %d bytes", len(data))
		}
	})
}
