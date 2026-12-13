package crypto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/keys"
)

type vectorFile struct {
	FormatVersion int `json:"format_version"`
	Vectors       []struct {
		Name         string `json:"name"`
		Generator    string `json:"generator"`
		Cipher       string `json:"cipher"`
		CipherID     uint8  `json:"cipher_id"`
		Version      uint8  `json:"version"`
		OwnerID      string `json:"owner_id"`
		ChunkID      string `json:"chunk_id"`
		KeyID        string `json:"key_id"`
		KeyHex       string `json:"vector_material_hex"`
		NonceHex     string `json:"nonce_hex"`
		PlaintextHex string `json:"plaintext_hex"`
		AADHex       string `json:"aad_hex"`
		BlobHex      string `json:"blob_hex"`
	} `json:"vectors"`
}

func makeTestDerivedKey(t *testing.T, rawHex, ownerID, keyID string, ver uint32, purpose keys.Purpose) keys.DerivedKey {
	t.Helper()
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := keys.SecretKeyFromBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return keys.DerivedKey{
		Key:        sk,
		KeyID:      keyID,
		KeyVersion: ver,
		OwnerID:    ownerID,
		Purpose:    purpose,
	}
}

func TestIndependentTestVectors(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatalf("parse vectors.json: %v", err)
	}
	if vf.FormatVersion != int(FormatVersion) || len(vf.Vectors) == 0 {
		t.Fatalf("unexpected vectors metadata: %+v", vf)
	}

	for _, vec := range vf.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			t.Parallel()
			cipherID, err := ParseCipherName(vec.Cipher)
			if err != nil || uint8(cipherID) != vec.CipherID {
				t.Fatalf("cipher mismatch: %v %d", err, cipherID)
			}
			dk := makeTestDerivedKey(t, vec.KeyHex, vec.OwnerID, vec.KeyID, 1, keys.PurposeEnc)
			nonce, _ := hex.DecodeString(vec.NonceHex)
			pt, _ := hex.DecodeString(vec.PlaintextHex)
			wantAAD, _ := hex.DecodeString(vec.AADHex)
			wantBlob, _ := hex.DecodeString(vec.BlobHex)

			hdr := Header{Version: vec.Version, CipherID: cipherID, KeyID: vec.KeyID}
			gotAAD, err := BuildAAD(vec.OwnerID, vec.ChunkID, hdr)
			if err != nil {
				t.Fatalf("BuildAAD: %v", err)
			}
			if !bytes.Equal(gotAAD, wantAAD) {
				t.Fatalf("AAD mismatch:\ngot  %x\nwant %x", gotAAD, wantAAD)
			}

			sealer, err := NewSealer(WithCipher(cipherID))
			if err != nil {
				t.Fatal(err)
			}
			gotBlob, err := sealer.sealWithNonce(vec.OwnerID, vec.ChunkID, dk, pt, nonce)
			if err != nil {
				t.Fatalf("sealWithNonce: %v", err)
			}
			if !bytes.Equal(gotBlob, wantBlob) {
				t.Fatalf("blob mismatch vs %s:\ngot  %x\nwant %x", vec.Generator, gotBlob, wantBlob)
			}

			gotPT, err := sealer.Open(vec.OwnerID, vec.ChunkID, dk, wantBlob)
			if err != nil {
				t.Fatalf("Open independent vector: %v", err)
			}
			if !bytes.Equal(gotPT, pt) {
				t.Fatalf("plaintext mismatch: got %x want %x", gotPT, pt)
			}
		})
	}
}

func TestTamperEveryRegionAndContextMismatch(t *testing.T) {
	t.Parallel()
	const owner = "u_alice"
	const chunk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	dk := makeTestDerivedKey(t, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840", owner, "loc-v1-test", 1, keys.PurposeEnc)
	wrongDK := makeTestDerivedKey(t, "c1a967a45759a93e797b5b9d23506a6fc735431e353114c3ce4330160cb95175", owner, "loc-v1-test", 1, keys.PurposeEnc)
	wrongPurposeDK := makeTestDerivedKey(t, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840", owner, "loc-v1-test", 1, keys.PurposeID)
	plaintext := []byte("sensitive ubuntu rootfs chunk bytes for tamper tests")

	for _, cid := range []CipherID{CipherXChaCha20Poly1305, CipherAES256GCM} {
		t.Run(cid.String(), func(t *testing.T) {
			t.Parallel()
			sealer, err := NewSealer(WithCipher(cid), WithMaxPlaintextSize(1024))
			if err != nil {
				t.Fatal(err)
			}
			blob, err := sealer.Seal(owner, chunk, dk, plaintext)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}

			// Flip every single byte across magic, version, cipher_id, key_id_len, key_id, nonce, ciphertext, and tag.
			for i := range len(blob) {
				corrupted := append([]byte(nil), blob...)
				corrupted[i] ^= 0x01
				if _, err := sealer.Open(owner, chunk, dk, corrupted); err == nil {
					t.Fatalf("bit flip at byte %d unexpectedly succeeded", i)
				}
			}

			// Truncate at every prefix length.
			for n := range len(blob) {
				if _, err := sealer.Open(owner, chunk, dk, blob[:n]); err == nil {
					t.Fatalf("truncated blob of len %d unexpectedly succeeded", n)
				}
			}

			// Wrong key / wrong key_id / wrong purpose.
			if _, err := sealer.Open(owner, chunk, wrongDK, blob); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong key: got %v, want ErrAuthFailed", err)
			}
			wrongKeyID := dk
			wrongKeyID.KeyID = "loc-v1-other"
			if _, err := sealer.Open(owner, chunk, wrongKeyID, blob); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong key_id: got %v, want ErrAuthFailed", err)
			}
			if _, err := sealer.Seal(owner, chunk, wrongPurposeDK, plaintext); !errors.Is(err, ErrWrongKeyPurpose) {
				t.Fatalf("wrong Seal key purpose: got %v, want ErrWrongKeyPurpose", err)
			}
			if _, err := sealer.Open(owner, chunk, wrongPurposeDK, blob); !errors.Is(err, ErrWrongKeyPurpose) {
				t.Fatalf("wrong Open key purpose: got %v, want ErrWrongKeyPurpose", err)
			}

			// Wrong owner / wrong chunk_id.
			if _, err := sealer.Open("u_bob", chunk, dk, blob); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong owner: got %v, want ErrAuthFailed", err)
			}
			if _, err := sealer.Open(owner, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", dk, blob); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong chunk_id: got %v, want ErrAuthFailed", err)
			}

			// Cipher downgrade/swap (1 <-> 2) and unknown cipher/version.
			swapped := append([]byte(nil), blob...)
			if cid == CipherXChaCha20Poly1305 {
				swapped[5] = uint8(CipherAES256GCM)
			} else {
				swapped[5] = uint8(CipherXChaCha20Poly1305)
			}
			if _, err := sealer.Open(owner, chunk, dk, swapped); err == nil {
				t.Fatalf("cipher_id swap unexpectedly succeeded")
			}

			for _, badVer := range []uint8{0, 1, 3, 255} {
				vBlob := append([]byte(nil), blob...)
				vBlob[4] = badVer
				if _, err := sealer.Open(owner, chunk, dk, vBlob); !errors.Is(err, ErrUnsupportedVersion) {
					t.Fatalf("version %d: got %v, want ErrUnsupportedVersion", badVer, err)
				}
			}

			for _, badCipher := range []uint8{0, 3, 255} {
				cBlob := append([]byte(nil), blob...)
				cBlob[5] = badCipher
				if _, err := sealer.Open(owner, chunk, dk, cBlob); !errors.Is(err, ErrUnsupportedCipher) {
					t.Fatalf("cipher %d: got %v, want ErrUnsupportedCipher", badCipher, err)
				}
			}
		})
	}
}

func TestBoundaryAmbiguityAndSizeCaps(t *testing.T) {
	t.Parallel()
	dk := makeTestDerivedKey(t, "3c22f505a712ab8b486531033e985116c7cab6c5d5130cdb9a985ceba52e691c", "a", "kid", 1, keys.PurposeManifest)
	sealer, err := NewSealer(WithMaxPlaintextSize(64))
	if err != nil {
		t.Fatal(err)
	}

	blob, err := sealer.Seal("a", "bc", dk, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.Open("ab", "c", dk, blob); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("boundary ambiguity (a+bc vs ab+c) was not rejected: got %v", err)
	}

	// Oversize plaintext rejected on Seal.
	if _, err := sealer.Seal("a", "bc", dk, make([]byte, 65)); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("oversize Seal: got %v, want ErrBlobTooLarge", err)
	}
	// Oversize blob rejected before AEAD allocation on Open.
	bigSealer, _ := NewSealer(WithMaxPlaintextSize(1024))
	bigBlob, err := bigSealer.Seal("a", "bc", dk, make([]byte, 128))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.Open("a", "bc", dk, bigBlob); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("oversize Open: got %v, want ErrBlobTooLarge", err)
	}
}

func TestAESGCMPerKeyInvocationLimit(t *testing.T) {
	t.Parallel()
	sealer, err := NewSealer(WithCipher(CipherAES256GCM), WithAESGCMMaxMessages(3))
	if err != nil {
		t.Fatal(err)
	}
	dk1 := makeTestDerivedKey(t, "3c22f505a712ab8b486531033e985116c7cab6c5d5130cdb9a985ceba52e691c", "u_alice", "k-v1", 1, keys.PurposeEnc)
	dk2 := makeTestDerivedKey(t, "778f79e707a56f9f1c2be80cc290a3280dbc959639104f0ac9e553e076de691d", "u_alice", "k-v2", 2, keys.PurposeEnc)

	for i := range 3 {
		if _, err := sealer.Seal("u_alice", fmt.Sprintf("chunk_%d", i), dk1, []byte("msg")); err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
	}
	if _, err := sealer.Seal("u_alice", "chunk_over", dk1, []byte("msg")); !errors.Is(err, ErrKeyInvocationLimitExceeded) {
		t.Fatalf("expected ErrKeyInvocationLimitExceeded on 4th msg, got %v", err)
	}
	// Rotating to dk2 succeeds with its own counter.
	if _, err := sealer.Seal("u_alice", "chunk_rotated", dk2, []byte("msg")); err != nil {
		t.Fatalf("rotated key failed: %v", err)
	}
}

func TestNonceUniquenessAndConcurrencyRace(t *testing.T) {
	t.Parallel()
	for _, cid := range []CipherID{CipherXChaCha20Poly1305, CipherAES256GCM} {
		t.Run(cid.String(), func(t *testing.T) {
			t.Parallel()
			sealer, err := NewSealer(WithCipher(cid))
			if err != nil {
				t.Fatal(err)
			}
			dk := makeTestDerivedKey(t, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840", "u_alice", "loc-v1", 1, keys.PurposeEnc)

			const total = 10000
			nonces := make(map[string]struct{}, total)
			var mu sync.Mutex
			var wg sync.WaitGroup
			workers := 8
			perWorker := total / workers

			for w := range workers {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					localNonces := make([]string, 0, perWorker)
					for i := range perWorker {
						chunkID := fmt.Sprintf("c_%d_%d", worker, i)
						pt := []byte("chunk payload")
						blob, err := sealer.Seal("u_alice", chunkID, dk, pt)
						if err != nil {
							t.Errorf("Seal: %v", err)
							return
						}
						parsed, err := ParseBlob(blob, sealer.maxPlaintext)
						if err != nil {
							t.Errorf("ParseBlob: %v", err)
							return
						}
						gotPT, err := sealer.Open("u_alice", chunkID, dk, blob)
						if err != nil || !bytes.Equal(gotPT, pt) {
							t.Errorf("Open mismatch: err=%v", err)
							return
						}
						localNonces = append(localNonces, string(parsed.Nonce))
					}
					mu.Lock()
					for _, n := range localNonces {
						if _, dup := nonces[n]; dup {
							t.Errorf("duplicate nonce observed!")
						}
						nonces[n] = struct{}{}
					}
					mu.Unlock()
				}(w)
			}
			wg.Wait()
			if len(nonces) != total {
				t.Fatalf("expected %d unique nonces, got %d", total, len(nonces))
			}
		})
	}
}

func TestComputeChunkIDAndNoSecretLeakage(t *testing.T) {
	t.Parallel()
	idKey := makeTestDerivedKey(t, "c1a967a45759a93e797b5b9d23506a6fc735431e353114c3ce4330160cb95175", "u_alice", "k1", 1, keys.PurposeID)
	encKey := makeTestDerivedKey(t, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840", "u_alice", "k1", 1, keys.PurposeEnc)

	if _, err := ComputeChunkID(encKey, []byte("hello")); !errors.Is(err, ErrWrongKeyPurpose) {
		t.Fatalf("ComputeChunkID accepted PurposeEnc: %v", err)
	}
	id1, err := ComputeChunkID(idKey, []byte("hello"))
	if err != nil || len(id1) != 64 {
		t.Fatalf("ComputeChunkID: err=%v id=%q", err, id1)
	}
	id2, _ := ComputeChunkID(idKey, []byte("hello!"))
	if id1 == id2 {
		t.Fatalf("distinct chunks produced identical ID")
	}

	// Verify errors never leak key bytes or plaintext.
	sealer, _ := NewSealer()
	secretPT := "SUPER_SECRET_PLAINTEXT_MARKER_998877"
	blob, err := sealer.Seal("u_alice", id1, encKey, []byte(secretPT))
	if err != nil {
		t.Fatal(err)
	}
	blob[len(blob)-1] ^= 0xff
	_, openErr := sealer.Open("u_alice", id1, encKey, blob)
	if openErr == nil {
		t.Fatal("expected error")
	}
	errStr := openErr.Error()
	if strings.Contains(errStr, secretPT) || strings.Contains(errStr, "2a4a81dce8b9b25a") {
		t.Fatalf("error leaked secret/plaintext: %s", errStr)
	}
}

func FuzzParseAndOpen(f *testing.F) {
	dk := keys.DerivedKey{
		KeyID:      "fuzz-k1",
		KeyVersion: 1,
		OwnerID:    "u_fuzz",
		Purpose:    keys.PurposeEnc,
	}
	rawKey, _ := hex.DecodeString("2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840")
	sk, _ := keys.SecretKeyFromBytes(rawKey)
	dk.Key = sk

	sealer, _ := NewSealer(WithMaxPlaintextSize(4096))
	if sample, err := sealer.Seal("u_fuzz", "chunk0", dk, []byte("hello fuzz")); err == nil {
		f.Add(sample)
		f.Add(sample[:len(sample)/2])
	}
	f.Add([]byte("STRB\x02\x01\x03k1\x00"))
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseBlob(data, 4096)
		_, _ = sealer.Open("u_fuzz", "chunk0", dk, data)
	})
}
