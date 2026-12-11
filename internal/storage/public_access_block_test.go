package storage_test

import (
	"testing"

	"github.com/bgalush/snowys3/internal/storage"
)

func TestPublicAccessBlockJSONAndHelpers(t *testing.T) {
	t.Parallel()
	var nilPAB *storage.PublicAccessBlock
	if nilPAB.Clone() != nil || nilPAB.BlocksPublicPolicy() || nilPAB.RestrictsPublicBuckets() {
		t.Fatal("nil PublicAccessBlock must clone to nil and neither block nor restrict")
	}

	if encoded, err := storage.EncodePublicAccessBlockJSON(nil); err != nil || encoded != "" {
		t.Fatalf("EncodePublicAccessBlockJSON(nil) = (%q, %v), want ('', nil)", encoded, err)
	}
	if decoded, err := storage.DecodePublicAccessBlockJSON("   "); err != nil || decoded != nil {
		t.Fatalf("DecodePublicAccessBlockJSON(whitespace) = (%+v, %v), want (nil, nil)", decoded, err)
	}

	all := storage.BlockAllPublicAccess()
	if !all.BlockPublicAcls || !all.IgnorePublicAcls || !all.BlockPublicPolicy || !all.RestrictPublicBuckets {
		t.Fatalf("BlockAllPublicAccess() = %+v, want all true", all)
	}
	if !all.BlocksPublicPolicy() || !all.RestrictsPublicBuckets() {
		t.Fatal("BlockAllPublicAccess must both block public policy and restrict public buckets")
	}

	cp := all.Clone()
	cp.BlockPublicPolicy = false
	if !all.BlockPublicPolicy {
		t.Fatal("Clone() mutated original struct")
	}

	raw, err := storage.EncodePublicAccessBlockJSON(cp)
	if err != nil {
		t.Fatalf("EncodePublicAccessBlockJSON: %v", err)
	}
	roundTripped, err := storage.DecodePublicAccessBlockJSON(raw)
	if err != nil || roundTripped == nil || *roundTripped != *cp {
		t.Fatalf("DecodePublicAccessBlockJSON(%q) = (%+v, %v), want %+v", raw, roundTripped, err, cp)
	}
	if _, err := storage.DecodePublicAccessBlockJSON("{invalid"); err == nil {
		t.Fatal("expected error decoding invalid JSON")
	}
}
