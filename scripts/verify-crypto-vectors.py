#!/usr/bin/env python3
"""Independently verify Strata v2 crypto test vectors using Python cryptography.

Implements STRB v2 framing, canonical length-prefixed AAD construction, HChaCha20
for XChaCha20-Poly1305 subkey derivation + ChaCha20Poly1305, and AES256-GCM without
sharing any Go code.
"""

from __future__ import annotations

import json
import pathlib
import struct
import sys

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

BLOB_MAGIC = b"STRB"
FORMAT_VERSION = 2
CIPHER_XCHACHA20_POLY1305 = 1
CIPHER_AES256_GCM = 2
AAD_DOMAIN = b"strata/v2/blob-aad"


def rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl32(s[b] ^ s[c], 7)


def hchacha20(key32: bytes, nonce16: bytes) -> bytes:
    """RFC 8439 / draft-irtf-cfrg-xchacha HChaCha20 subkey derivation."""
    assert len(key32) == 32 and len(nonce16) == 16
    state = list(struct.unpack("<4I8I4I", b"expand 32-byte k" + key32 + nonce16))
    for _ in range(10):
        quarter_round(state, 0, 4, 8, 12)
        quarter_round(state, 1, 5, 9, 13)
        quarter_round(state, 2, 6, 10, 14)
        quarter_round(state, 3, 7, 11, 15)
        quarter_round(state, 0, 5, 10, 15)
        quarter_round(state, 1, 6, 11, 12)
        quarter_round(state, 2, 7, 8, 13)
        quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def xchacha20_poly1305_encrypt(key32: bytes, nonce24: bytes, plaintext: bytes, aad: bytes) -> bytes:
    assert len(nonce24) == 24
    subkey = hchacha20(key32, nonce24[:16])
    chacha_nonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return ChaCha20Poly1305(subkey).encrypt(chacha_nonce, plaintext, aad)


def xchacha20_poly1305_decrypt(key32: bytes, nonce24: bytes, ct_tag: bytes, aad: bytes) -> bytes:
    assert len(nonce24) == 24
    subkey = hchacha20(key32, nonce24[:16])
    chacha_nonce = b"\x00\x00\x00\x00" + nonce24[16:24]
    return ChaCha20Poly1305(subkey).decrypt(chacha_nonce, ct_tag, aad)


def encode_len_prefixed(*fields: bytes) -> bytes:
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


def build_aad(owner_id: str, chunk_id: str, version: int, cipher_id: int, key_id: str) -> bytes:
    return encode_len_prefixed(
        AAD_DOMAIN,
        owner_id.encode("utf-8"),
        chunk_id.encode("utf-8"),
        BLOB_MAGIC,
        bytes([version]),
        bytes([cipher_id]),
        key_id.encode("utf-8"),
    )


def main() -> int:
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    vec_path = repo_root / "internal" / "crypto" / "testdata" / "vectors.json"
    doc = json.loads(vec_path.read_text(encoding="utf-8"))

    assert doc["format_version"] == FORMAT_VERSION, f"unexpected format_version {doc['format_version']}"
    vectors = doc["vectors"]
    assert len(vectors) >= 3, f"expected >= 3 vectors, got {len(vectors)}"

    for vec in vectors:
        name = vec["name"]
        cipher_id = int(vec["cipher_id"])
        version = int(vec["version"])
        owner_id = vec["owner_id"]
        chunk_id = vec["chunk_id"]
        key_id = vec["key_id"]

        key = bytes.fromhex(vec["vector_material_hex"])
        nonce = bytes.fromhex(vec["nonce_hex"])
        pt = bytes.fromhex(vec["plaintext_hex"])
        want_aad = bytes.fromhex(vec["aad_hex"])
        want_blob = bytes.fromhex(vec["blob_hex"])

        aad = build_aad(owner_id, chunk_id, version, cipher_id, key_id)
        if aad != want_aad:
            raise AssertionError(f"{name}: AAD mismatch: got {aad.hex()} want {want_aad.hex()}")

        key_id_b = key_id.encode("utf-8")
        hdr = BLOB_MAGIC + bytes([version, cipher_id, len(key_id_b)]) + key_id_b
        if cipher_id == CIPHER_XCHACHA20_POLY1305:
            ct_tag = xchacha20_poly1305_encrypt(key, nonce, pt, aad)
            dec = xchacha20_poly1305_decrypt(key, nonce, ct_tag, aad)
        elif cipher_id == CIPHER_AES256_GCM:
            ct_tag = AESGCM(key).encrypt(nonce, pt, aad)
            dec = AESGCM(key).decrypt(nonce, ct_tag, aad)
        else:
            raise AssertionError(f"{name}: unknown cipher_id {cipher_id}")

        got_blob = hdr + nonce + ct_tag
        if got_blob != want_blob:
            raise AssertionError(f"{name}: blob mismatch:\n got={got_blob.hex()}\nwant={want_blob.hex()}")
        if dec != pt:
            raise AssertionError(f"{name}: decrypted plaintext mismatch")

    print(
        f"OK: verified {len(vectors)} STRB v2 test vectors independently "
        f"(python {sys.version.split()[0]}, cryptography {cryptography.__version__})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
