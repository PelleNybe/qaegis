"""Streaming chunked multi-recipient hybrid X25519 + ML-KEM-768 + AES-256-GCM file encryption."""

from __future__ import annotations

import base64
import hashlib
import os
import struct
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

import oqs
import orjson
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, Field

from qaegis.core.identity import (
    DeviceIdentity,
    PublicIdentityBundle,
    TrustKeyring,
    compute_key_fingerprint,
    constant_time_equal,
    resolve_oqs_kem_algorithm,
)

if TYPE_CHECKING:
    from qaegis.core.identity import SignedRevocationList

STREAM_MAGIC = b"QAEGIS\x01\x00"
STREAM_CIPHER_SUITE = "HYBRID-X25519-MLKEM768-AES256GCM-STREAM-V1"
DEFAULT_CHUNK_SIZE = 65536


class WrappedRecipientKey(BaseModel):
    """Per-recipient hybrid X25519 + ML-KEM-768 wrapped File Encryption Key (FEK)."""

    recipient_node_id: str
    recipient_key_id: str
    ephemeral_x25519_pub_b64: str
    kem_alg: str
    kem_ciphertext_b64: str
    wrap_nonce_b64: str
    wrapped_fek_b64: str


class StreamHeader(BaseModel):
    """Canonical header authenticated by ML-DSA-65/SLH-DSA and bound to every encrypted chunk."""

    stream_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    cipher_suite: str = STREAM_CIPHER_SUITE
    chunk_size: int = Field(default=DEFAULT_CHUNK_SIZE, ge=1024, le=16 * 1024 * 1024)
    original_filename: str
    sender_node_id: str
    sender_key_id: str
    base_nonce_b64: str
    recipients: list[WrappedRecipientKey] = Field(min_length=1)
    sig_alg: str
    sender_sig_pub_b64: str
    header_signature_b64: str = ""

    def signing_transcript(self) -> bytes:
        """Canonical header bytes excluding `header_signature_b64`."""
        doc = {
            "base_nonce_b64": self.base_nonce_b64,
            "chunk_size": self.chunk_size,
            "cipher_suite": self.cipher_suite,
            "original_filename": self.original_filename,
            "recipients": [r.model_dump(mode="json") for r in self.recipients],
            "sender_key_id": self.sender_key_id,
            "sender_node_id": self.sender_node_id,
            "sender_sig_pub_b64": self.sender_sig_pub_b64,
            "sig_alg": self.sig_alg,
            "stream_id": self.stream_id,
        }
        return orjson.dumps(doc, option=orjson.OPT_SORT_KEYS)


class StreamEncryptionSummary(BaseModel):
    """Result metadata from streaming multi-recipient hybrid file encryption."""

    stream_id: str
    cipher_suite: str
    plaintext_bytes: int
    ciphertext_bytes: int
    chunk_count: int
    recipient_count: int
    sig_alg: str
    elapsed_ms: float


class StreamDecryptionSummary(BaseModel):
    """Result metadata from authenticated streaming file decryption."""

    stream_id: str
    sender_node_id: str
    sender_key_id: str
    plaintext_bytes: int
    chunk_count: int
    elapsed_ms: float


def is_stream_encrypted_file(path: Path) -> bool:
    """Return True if `path` begins with the Q-Aegis streaming encryption magic header."""
    if not path.is_file():
        return False
    with path.open("rb") as handle:
        return handle.read(len(STREAM_MAGIC)) == STREAM_MAGIC


def _derive_wrap_key(ikm: bytes, salt: bytes, stream_id: str, recipient_key_id: str) -> bytes:
    info = f"qaegis-stream-wrap-v1|{stream_id}|{recipient_key_id}".encode()
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(ikm)


def _chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    """Derive a unique 96-bit chunk nonce via XOR with the 64-bit big-endian chunk index."""
    idx_bytes = b"\x00\x00\x00\x00" + chunk_index.to_bytes(8, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, idx_bytes, strict=True))


def _chunk_aad(header_sha256: bytes, chunk_index: int, is_final: bool) -> bytes:
    return header_sha256 + chunk_index.to_bytes(8, "big") + bytes([1 if is_final else 0])


def _wrap_fek_for_recipient(
    fek: bytes,
    recipient: PublicIdentityBundle,
    stream_id: str,
) -> WrappedRecipientKey:
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    recipient_x25519_bytes = base64.b64decode(recipient.x25519_public_b64)
    ss_x25519 = eph_priv.exchange(X25519PublicKey.from_public_bytes(recipient_x25519_bytes))

    kem_alg = resolve_oqs_kem_algorithm(recipient.kem_alg)
    recipient_kem_pub = base64.b64decode(recipient.kem_public_b64)
    with oqs.KeyEncapsulation(kem_alg) as kem:
        kem_ct, ss_kem = kem.encap_secret(recipient_kem_pub)

    salt = hashlib.sha384(eph_pub_bytes + recipient_x25519_bytes + kem_ct).digest()
    wrap_key = _derive_wrap_key(ss_x25519 + ss_kem, salt, stream_id, recipient.key_id)
    wrap_nonce = os.urandom(12)
    wrap_aad = f"{stream_id}|{recipient.node_id}|{recipient.key_id}".encode()
    wrapped_fek = AESGCM(wrap_key).encrypt(wrap_nonce, fek, wrap_aad)

    return WrappedRecipientKey(
        recipient_node_id=recipient.node_id,
        recipient_key_id=recipient.key_id,
        ephemeral_x25519_pub_b64=base64.b64encode(eph_pub_bytes).decode("ascii"),
        kem_alg=kem_alg,
        kem_ciphertext_b64=base64.b64encode(kem_ct).decode("ascii"),
        wrap_nonce_b64=base64.b64encode(wrap_nonce).decode("ascii"),
        wrapped_fek_b64=base64.b64encode(wrapped_fek).decode("ascii"),
    )


def _unwrap_fek(
    entry: WrappedRecipientKey,
    recipient_identity: DeviceIdentity,
    stream_id: str,
) -> bytes:
    eph_pub_bytes = base64.b64decode(entry.ephemeral_x25519_pub_b64)
    ss_x25519 = recipient_identity.x25519_private.exchange(
        X25519PublicKey.from_public_bytes(eph_pub_bytes)
    )
    kem_ct = base64.b64decode(entry.kem_ciphertext_b64)
    ss_kem = recipient_identity.decap_kem(kem_ct)

    salt = hashlib.sha384(eph_pub_bytes + recipient_identity.x25519_public_bytes + kem_ct).digest()
    wrap_key = _derive_wrap_key(ss_x25519 + ss_kem, salt, stream_id, recipient_identity.key_id)
    wrap_nonce = base64.b64decode(entry.wrap_nonce_b64)
    wrapped_fek = base64.b64decode(entry.wrapped_fek_b64)
    wrap_aad = f"{stream_id}|{recipient_identity.node_id}|{recipient_identity.key_id}".encode()
    return AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_fek, wrap_aad)


def encrypt_file_stream(
    input_path: Path,
    output_path: Path,
    sender: DeviceIdentity,
    recipients: list[PublicIdentityBundle],
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    use_stateless_sig: bool = False,
) -> StreamEncryptionSummary:
    """Stream-encrypt `input_path` in constant memory for one or more PQC recipients."""
    if not recipients:
        raise ValueError("At least one recipient PublicIdentityBundle is required")
    t0 = time.perf_counter()

    stream_id = uuid.uuid4().hex
    fek = os.urandom(32)
    base_nonce = os.urandom(12)
    wrapped_keys = [_wrap_fek_for_recipient(fek, rec, stream_id) for rec in recipients]

    sender_pub = sender.fallback_sig_public if use_stateless_sig else sender.primary_sig_public
    unsigned_header = StreamHeader(
        stream_id=stream_id,
        chunk_size=chunk_size,
        original_filename=input_path.name,
        sender_node_id=sender.node_id,
        sender_key_id=sender.key_id,
        base_nonce_b64=base64.b64encode(base_nonce).decode("ascii"),
        recipients=wrapped_keys,
        sig_alg=sender.fallback_sig_alg if use_stateless_sig else sender.primary_sig_alg,
        sender_sig_pub_b64=base64.b64encode(sender_pub).decode("ascii"),
    )
    sig_alg, sig_bytes = sender.sign(
        unsigned_header.signing_transcript(), use_fallback=use_stateless_sig
    )
    header = unsigned_header.model_copy(
        update={
            "sig_alg": sig_alg,
            "header_signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
        }
    )
    header_bytes = orjson.dumps(header.model_dump(mode="json"), option=orjson.OPT_SORT_KEYS)
    header_sha256 = hashlib.sha256(header_bytes).digest()

    output_path.parent.mkdir(parents=True, exist_ok=True)
    aes = AESGCM(fek)
    plaintext_total = 0
    chunk_count = 0

    with input_path.open("rb") as src, output_path.open("wb") as dst:
        dst.write(STREAM_MAGIC)
        dst.write(struct.pack(">I", len(header_bytes)))
        dst.write(header_bytes)

        # Read-ahead by one chunk so we know cleanly which chunk is final
        current = src.read(chunk_size)
        while True:
            nxt = src.read(chunk_size)
            is_final = len(nxt) == 0
            plaintext_total += len(current)
            ct = aes.encrypt(
                _chunk_nonce(base_nonce, chunk_count),
                current,
                _chunk_aad(header_sha256, chunk_count, is_final),
            )
            dst.write(struct.pack(">I", len(ct)))
            dst.write(ct)
            chunk_count += 1
            if is_final:
                break
            current = nxt

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return StreamEncryptionSummary(
        stream_id=stream_id,
        cipher_suite=header.cipher_suite,
        plaintext_bytes=plaintext_total,
        ciphertext_bytes=output_path.stat().st_size,
        chunk_count=chunk_count,
        recipient_count=len(recipients),
        sig_alg=header.sig_alg,
        elapsed_ms=elapsed_ms,
    )


def decrypt_file_stream(
    input_path: Path,
    output_path: Path,
    recipient_identity: DeviceIdentity,
    expected_sender: PublicIdentityBundle | None = None,
    expected_sender_keyring: TrustKeyring | None = None,
    revocation_list: SignedRevocationList | None = None,
) -> StreamDecryptionSummary:
    """Verify header signature/revocation and stream-decrypt a Q-Aegis `.qenc` file."""
    t0 = time.perf_counter()
    with input_path.open("rb") as src:
        magic = src.read(len(STREAM_MAGIC))
        if magic != STREAM_MAGIC:
            raise ValueError("Input file is not a valid Q-Aegis encrypted stream")
        raw_hlen = src.read(4)
        if len(raw_hlen) != 4:
            raise ValueError("Truncated encrypted stream header length")
        header_len = struct.unpack(">I", raw_hlen)[0]
        header_bytes = src.read(header_len)
        if len(header_bytes) != header_len:
            raise ValueError("Truncated encrypted stream header")

        header = StreamHeader.model_validate(orjson.loads(header_bytes))
        if header.cipher_suite != STREAM_CIPHER_SUITE:
            raise ValueError(f"Unsupported stream cipher suite: {header.cipher_suite}")

        # Verify sender signature & optional trust/revocation constraints
        sender_pub = base64.b64decode(header.sender_sig_pub_b64)
        sender_fp = compute_key_fingerprint(sender_pub)
        if revocation_list is not None and revocation_list.is_revoked(
            key_id=header.sender_key_id, fingerprint=sender_fp
        ):
            raise ValueError(f"Sender key '{header.sender_key_id}' has been revoked")

        if expected_sender is not None:
            if expected_sender.is_expired():
                raise ValueError(f"Sender key '{expected_sender.key_id}' has expired")
            allowed_pubs = (
                base64.b64decode(expected_sender.primary_sig_public_b64),
                base64.b64decode(expected_sender.fallback_sig_public_b64),
            )
            if not any(constant_time_equal(sender_pub, p) for p in allowed_pubs):
                raise ValueError("Stream sender public key does not match expected sender")

        if expected_sender_keyring is not None:
            kr_entry = expected_sender_keyring.get_by_key_id(header.sender_key_id)
            if kr_entry is None:
                raise ValueError(f"Sender key_id '{header.sender_key_id}' not in TrustKeyring")
            if kr_entry.is_expired():
                raise ValueError(f"Sender key '{kr_entry.key_id}' has expired")
            allowed_kr = (
                base64.b64decode(kr_entry.primary_sig_public_b64),
                base64.b64decode(kr_entry.fallback_sig_public_b64),
            )
            if not any(constant_time_equal(sender_pub, p) for p in allowed_kr):
                raise ValueError("Stream sender public key does not match TrustKeyring entry")

        sig_bytes = base64.b64decode(header.header_signature_b64)
        if not DeviceIdentity.verify(
            header.signing_transcript(), sig_bytes, sender_pub, header.sig_alg
        ):
            raise ValueError("Stream header post-quantum signature verification failed")

        # Locate matching recipient wrapped FEK
        matching_entry = next(
            (
                r
                for r in header.recipients
                if r.recipient_key_id == recipient_identity.key_id
                and r.recipient_node_id == recipient_identity.node_id
            ),
            None,
        )
        if matching_entry is None:
            raise ValueError(
                f"No wrapped key entry found for recipient "
                f"'{recipient_identity.node_id}/{recipient_identity.key_id}'"
            )

        fek = _unwrap_fek(matching_entry, recipient_identity, header.stream_id)
        base_nonce = base64.b64decode(header.base_nonce_b64)
        header_sha256 = hashlib.sha256(header_bytes).digest()
        aes = AESGCM(fek)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = output_path.with_name(f".{output_path.name}.tmp-{uuid.uuid4().hex[:8]}")
        plaintext_total = 0
        chunk_count = 0
        try:
            with tmp_path.open("wb") as dst:
                raw_clen = src.read(4)
                if len(raw_clen) != 4:
                    raise ValueError("Encrypted stream contains zero data chunks")
                while True:
                    ct_len = struct.unpack(">I", raw_clen)[0]
                    ct = src.read(ct_len)
                    if len(ct) != ct_len:
                        raise ValueError("Truncated ciphertext chunk in encrypted stream")
                    next_len = src.read(4)
                    is_final = len(next_len) == 0
                    if not is_final and len(next_len) != 4:
                        raise ValueError("Corrupted trailing chunk length in encrypted stream")
                    try:
                        pt = aes.decrypt(
                            _chunk_nonce(base_nonce, chunk_count),
                            ct,
                            _chunk_aad(header_sha256, chunk_count, is_final),
                        )
                    except InvalidTag as exc:
                        raise ValueError(
                            f"Chunk #{chunk_count} authentication failed (tampered or truncated)"
                        ) from exc
                    dst.write(pt)
                    plaintext_total += len(pt)
                    chunk_count += 1
                    if is_final:
                        break
                    raw_clen = next_len
            os.replace(tmp_path, output_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return StreamDecryptionSummary(
        stream_id=header.stream_id,
        sender_node_id=header.sender_node_id,
        sender_key_id=header.sender_key_id,
        plaintext_bytes=plaintext_total,
        chunk_count=chunk_count,
        elapsed_ms=elapsed_ms,
    )
