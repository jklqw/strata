package crypto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/keys"
)

func TestS065XChaCha10MNonceUniqueness(t *testing.T) {
	sealer, err := NewSealer(WithCipher(CipherXChaCha20Poly1305))
	if err != nil {
		t.Fatal(err)
	}
	dk := makeTestDerivedKey(
		t,
		"2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840",
		"u_nonce",
		"loc-v1-1758a8c3d896daef05cadaa5",
		1,
		keys.PurposeEnc,
	)
	defer dk.Zeroize()

	const total = s065NonceSealIterations
	workers := min(max(runtime.NumCPU(), 2), 16)
	perWorker := total / workers
	extra := total % workers
	const sampleRate = 8 // sample 1 in 8 across all 10M seals cleanly under fixed RAM (<24 MiB)

	hdrLen := fixedHeaderLen + len(dk.KeyID)
	nonceLen := CipherXChaCha20Poly1305.NonceSize()
	plaintext := []byte("x")

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		workerSeeds = make([][]uint64, workers)
		errFirst    error
	)

	for w := range workers {
		count := perWorker
		if w < extra {
			count++
		}
		wg.Add(1)
		go func(wid, n int) {
			defer wg.Done()
			samples := make([]uint64, 0, n/sampleRate+1)
			chunkID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
			for i := range n {
				blob, sErr := sealer.Seal("u_nonce", chunkID, dk, plaintext)
				if sErr != nil {
					mu.Lock()
					if errFirst == nil {
						errFirst = sErr
					}
					mu.Unlock()
					return
				}
				if i%sampleRate == 0 {
					nonce := blob[hdrLen : hdrLen+nonceLen]
					// Fold full 192 bits into 64-bit collision check token.
					h0 := binary.LittleEndian.Uint64(nonce[0:8])
					h1 := binary.LittleEndian.Uint64(nonce[8:16])
					h2 := binary.LittleEndian.Uint64(nonce[16:24])
					samples = append(samples, h0^h1^h2)
				}
			}
			workerSeeds[wid] = samples
		}(w, count)
	}
	wg.Wait()
	if errFirst != nil {
		t.Fatalf("Seal failed during nonce uniqueness test: %v", errFirst)
	}

	seen := make(map[uint64]struct{}, total/sampleRate+workers)
	for _, sl := range workerSeeds {
		for _, fp := range sl {
			if _, dup := seen[fp]; dup {
				t.Fatalf("duplicate 64-bit folded nonce sample observed (%016x) across %d seals", fp, total)
			}
			seen[fp] = struct{}{}
		}
	}
	t.Logf("verified %d XChaCha20-Poly1305 seals (%d sampled nonces unique)", total, len(seen))
}

func TestS065AESGCMPerKeyCapAndRestartCaveat(t *testing.T) {
	sealer, err := NewSealer(WithCipher(CipherAES256GCM), WithAESGCMMaxMessages(3))
	if err != nil {
		t.Fatal(err)
	}
	dkV1 := makeTestDerivedKey(
		t,
		"3c22f505a712ab8b486531033e985116c7cab6c5d5130cdb9a985ceba52e691c",
		"u_gcm",
		"loc-v1-aabbccddeeff001122334455",
		1,
		keys.PurposeEnc,
	)
	defer dkV1.Zeroize()
	dkV2 := makeTestDerivedKey(
		t,
		"9f8e7d6c5b4a392817061524334251607f8e9d0c1b2a39485766758493a2b1c0",
		"u_gcm",
		"loc-v2-aabbccddeeff001122334455",
		2,
		keys.PurposeEnc,
	)
	defer dkV2.Zeroize()

	chunkID := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	for i := range 3 {
		if _, err := sealer.Seal("u_gcm", chunkID, dkV1, []byte("msg")); err != nil {
			t.Fatalf("seal %d unexpectedly failed: %v", i, err)
		}
	}
	if _, err := sealer.Seal("u_gcm", chunkID, dkV1, []byte("msg4")); !errors.Is(err, ErrKeyInvocationLimitExceeded) {
		t.Fatalf("expected ErrKeyInvocationLimitExceeded on 4th seal, got %v", err)
	}
	// Rotating key_version grants a fresh per-key invocation budget.
	if _, err := sealer.Seal("u_gcm", chunkID, dkV2, []byte("msg-v2")); err != nil {
		t.Fatalf("seal with rotated key_version=2 failed: %v", err)
	}

	// Process-restart caveat: creating a new Sealer resets the in-memory counter (documented
	// caveat requiring operators using aes256gcm to rotate key_version or use xchacha20poly1305).
	restarted, err := NewSealer(WithCipher(CipherAES256GCM), WithAESGCMMaxMessages(3))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Seal("u_gcm", chunkID, dkV1, []byte("after-restart")); err != nil {
		t.Fatalf("restarted Sealer unexpectedly blocked before cap: %v", err)
	}
}

func TestS065AADMismatchAllFieldsAndCipherDowngrade(t *testing.T) {
	chunkID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	plain := []byte("sensitive checkpoint payload")

	for _, tc := range []struct {
		name   string
		cipher CipherID
		keyHex string
	}{
		{"xchacha20poly1305", CipherXChaCha20Poly1305, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840"},
		{"aes256gcm", CipherAES256GCM, "3c22f505a712ab8b486531033e985116c7cab6c5d5130cdb9a985ceba52e691c"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealer, err := NewSealer(WithCipher(tc.cipher))
			if err != nil {
				t.Fatal(err)
			}
			dk := makeTestDerivedKey(t, tc.keyHex, "u_alice", "loc-v1-1758a8c3d896daef05cadaa5", 1, keys.PurposeEnc)
			defer dk.Zeroize()

			sealed, err := sealer.Seal("u_alice", chunkID, dk, plain)
			if err != nil {
				t.Fatal(err)
			}

			// 1. owner_id mismatch in AAD.
			if _, err := sealer.Open("u_bob", chunkID, dk, sealed); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("owner mismatch: want ErrAuthFailed, got %v", err)
			}
			// 2. chunk_id mismatch in AAD.
			if _, err := sealer.Open("u_alice", "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", dk, sealed); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("chunk_id mismatch: want ErrAuthFailed, got %v", err)
			}
			// 3. magic tampered.
			badMagic := bytes.Clone(sealed)
			badMagic[0] = 'X'
			if _, err := sealer.Open("u_alice", chunkID, dk, badMagic); !errors.Is(err, ErrInvalidBlobFormat) {
				t.Fatalf("bad magic: want ErrInvalidBlobFormat, got %v", err)
			}
			// 4. version tampered (downgrade/upgrade).
			for _, ver := range []byte{0, 1, 3} {
				badVer := bytes.Clone(sealed)
				badVer[4] = ver
				if _, err := sealer.Open("u_alice", chunkID, dk, badVer); !errors.Is(err, ErrUnsupportedVersion) {
					t.Fatalf("bad version %d: want ErrUnsupportedVersion, got %v", ver, err)
				}
			}
			// 5. cipher_id swap / downgrade (1 <-> 2) and unknown cipher (0, 3).
			otherCipher := byte(CipherAES256GCM)
			if tc.cipher == CipherAES256GCM {
				otherCipher = byte(CipherXChaCha20Poly1305)
			}
			swapCipher := bytes.Clone(sealed)
			swapCipher[5] = otherCipher
			if _, err := sealer.Open("u_alice", chunkID, dk, swapCipher); err == nil {
				t.Fatalf("cipher_id swap unexpectedly succeeded")
			}
			unkCipher := bytes.Clone(sealed)
			unkCipher[5] = 99
			if _, err := sealer.Open("u_alice", chunkID, dk, unkCipher); !errors.Is(err, ErrUnsupportedCipher) {
				t.Fatalf("unknown cipher_id: want ErrUnsupportedCipher, got %v", err)
			}
			// 6. key_id mutated in header while using same raw key or forged key.
			badKeyID := bytes.Clone(sealed)
			badKeyID[len(fixedMagicAndMeta())-1] ^= 0xff // invalid header/char or swapped byte
			if _, err := sealer.Open("u_alice", chunkID, dk, badKeyID); err == nil {
				t.Fatalf("mutated key_id unexpectedly opened")
			}
			otherDK := makeTestDerivedKey(t, tc.keyHex, "u_alice", "loc-v1-1758a8c3d896daef05cadaa6", 1, keys.PurposeEnc)
			defer otherDK.Zeroize()
			if _, err := sealer.Open("u_alice", chunkID, otherDK, sealed); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("wrong DerivedKey.KeyID: want ErrAuthFailed, got %v", err)
			}
			// 7. key_id_len mutated (0 and > MaxKeyIDLen).
			for _, badLen := range []byte{0, MaxKeyIDLen + 1} {
				badLenBlob := bytes.Clone(sealed)
				badLenBlob[6] = badLen
				if _, err := sealer.Open("u_alice", chunkID, dk, badLenBlob); !errors.Is(err, ErrInvalidBlobFormat) {
					t.Fatalf("bad key_id_len %d: want ErrInvalidBlobFormat, got %v", badLen, err)
				}
			}
		})
	}
}

func fixedMagicAndMeta() []byte {
	return []byte("STRB\x02\x01\x1floc-v1-1758a8c3d896daef05cadaa5")
}

func TestS065IndependentPythonVectorsVerification(t *testing.T) {
	scriptPath := filepath.Join("..", "..", "scripts", "verify-crypto-vectors.py")
	cmd := exec.CommandContext(t.Context(), "python3", scriptPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("verify-crypto-vectors.py failed: %v\n%s", err, string(out))
	}
	t.Logf("%s", bytes.TrimSpace(out))
}

func FuzzS065ParseBlob(f *testing.F) {
	sealer, err := NewSealer(WithCipher(CipherXChaCha20Poly1305))
	if err != nil {
		f.Fatal(err)
	}
	sk, _ := keys.SecretKeyFromBytes(bytes.Repeat([]byte{0x42}, keys.KeySize))
	dk := keys.DerivedKey{Key: sk, KeyID: "loc-v1-1758a8c3d896daef05cadaa5", KeyVersion: 1, OwnerID: "u_fuzz", Purpose: keys.PurposeEnc}
	if sealed, sErr := sealer.Seal("u_fuzz", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", dk, []byte("seed")); sErr == nil {
		f.Add(sealed)
	}
	f.Add([]byte("STRB\x02\x01\x01a" + string(make([]byte, 40))))
	f.Add([]byte("STRB\x02\x02\xff"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ParseBlob(data, DefaultMaxPlaintextSize)
		_, _ = ExtractKeyID(data)
	})
}
