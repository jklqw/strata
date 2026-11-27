package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckpointRoundTripAndTamperDetection(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	dst := filepath.Join(tmp, "dst")
	blobsDir := filepath.Join(tmp, "blobs")

	if err := buildTestFixtures(src, false); err != nil {
		t.Fatalf("buildTestFixtures: %v", err)
	}

	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatalf("rand: %v", err)
	}
	keys, err := deriveKeys(master, "u_test", "k1")
	if err != nil {
		t.Fatalf("deriveKeys: %v", err)
	}
	bs, err := NewDiskBlobStore(blobsDir)
	if err != nil {
		t.Fatalf("NewDiskBlobStore: %v", err)
	}

	// Simulate idmapped container uid offset matching current euid so CreateCheckpoint stores unmapped ID 0.
	uidOffset := uint32(os.Geteuid())
	man, idx, sum, err := CreateCheckpoint(src, "u_test", 1, uidOffset, keys, bs, nil)
	if err != nil {
		t.Fatalf("CreateCheckpoint: %v", err)
	}
	if sum.ScannedFiles == 0 || sum.UploadedBytes == 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Verify UID/GID were stored unmapped (0) when uidOffset == caller euid.
	for _, e := range man.Entries {
		if e.UID != 0 {
			t.Fatalf("expected unmapped uid 0 for %s, got %d", e.Path, e.UID)
		}
	}

	// Restore with offset=0 in unprivileged tempdir and verify tree equality.
	if err := RestoreCheckpoint(man, dst, 0, false, keys, bs); err != nil {
		t.Fatalf("RestoreCheckpoint: %v", err)
	}
	if err := VerifyTreesEqual(src, dst, false); err != nil {
		t.Fatalf("VerifyTreesEqual: %v", err)
	}

	// Incremental checkpoint with zero mutations must skip all files and upload only manifest.
	_, _, sum2, err := CreateCheckpoint(src, "u_test", 2, uidOffset, keys, bs, idx)
	if err != nil {
		t.Fatalf("CreateCheckpoint #2: %v", err)
	}
	if sum2.SkippedViaIndex != sum.ScannedFiles {
		t.Fatalf("expected %d skipped files, got %d", sum.ScannedFiles, sum2.SkippedViaIndex)
	}

	// Negative test: wrong owner AAD must fail AEAD open.
	var fileChunkID string
	for _, e := range man.Entries {
		if len(e.Chunks) > 0 {
			fileChunkID = e.Chunks[0]
			break
		}
	}
	if fileChunkID == "" {
		t.Fatal("no chunks found in manifest")
	}
	blob, err := bs.Get(fileChunkID)
	if err != nil {
		t.Fatalf("bs.Get: %v", err)
	}
	if _, err := openBlob("u_other", fileChunkID, keys.kEnc, blob, nil); err == nil {
		t.Fatal("expected AAD mismatch error for wrong owner, got nil")
	}
	// Flip a ciphertext byte and verify tamper fails.
	tampered := bytes.Clone(blob)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := openBlob("u_test", fileChunkID, keys.kEnc, tampered, nil); err == nil {
		t.Fatal("expected tamper error on corrupted ciphertext, got nil")
	}
}
