"""Tests for streaming chunked multi-recipient hybrid PQC encryption (`.qenc`)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from qaegis.core.identity import IdentityManager
from qaegis.modules.chameleon_fw.stream_crypto import (
    decrypt_file_stream,
    encrypt_file_stream,
    is_stream_encrypted_file,
)


@pytest.mark.crypto
def test_streaming_multi_recipient_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    """Verify 3-recipient streaming encryption, constant-memory chunking, and tamper rejection."""
    sender = IdentityManager(tmp_path / "sender", "sender-01").generate()
    rec_a = IdentityManager(tmp_path / "rec_a", "recipient-a").generate()
    rec_b = IdentityManager(tmp_path / "rec_b", "recipient-b").generate()
    outsider = IdentityManager(tmp_path / "outsider", "outsider-x").generate()

    src_file = tmp_path / "model_weights.bin"
    payload = os.urandom(350_000)  # spans 6 chunks at 64 KiB
    src_file.write_bytes(payload)

    enc_file = tmp_path / "model_weights.qenc"
    summary = encrypt_file_stream(
        input_path=src_file,
        output_path=enc_file,
        sender=sender,
        recipients=[rec_a.public_bundle(), rec_b.public_bundle()],
        chunk_size=65536,
    )
    assert is_stream_encrypted_file(enc_file) is True
    assert summary.chunk_count == 6
    assert summary.recipient_count == 2
    assert summary.plaintext_bytes == len(payload)

    # Both authorized recipients decrypt identically
    for idx, rec in enumerate((rec_a, rec_b)):
        out = tmp_path / f"decrypted_{idx}.bin"
        dec = decrypt_file_stream(
            input_path=enc_file,
            output_path=out,
            recipient_identity=rec,
            expected_sender=sender.public_bundle(),
        )
        assert dec.chunk_count == 6
        assert out.read_bytes() == payload

    # Unauthorized third party is rejected cleanly
    with pytest.raises(ValueError, match="No wrapped key entry"):
        decrypt_file_stream(
            input_path=enc_file,
            output_path=tmp_path / "outsider.bin",
            recipient_identity=outsider,
        )

    # Truncation attack (dropping final chunk bytes) is rejected by final-chunk AAD
    truncated = tmp_path / "truncated.qenc"
    raw = enc_file.read_bytes()
    truncated.write_bytes(raw[:-2048])
    with pytest.raises(ValueError, match=r"Truncated|authentication failed"):
        decrypt_file_stream(
            input_path=truncated,
            output_path=tmp_path / "trunc_out.bin",
            recipient_identity=rec_a,
        )

    # Bit-flip inside ciphertext chunk is rejected by AES-256-GCM tag
    tampered = tmp_path / "tampered.qenc"
    mut = bytearray(raw)
    mut[-32] ^= 0xFF
    tampered.write_bytes(bytes(mut))
    with pytest.raises(ValueError, match="authentication failed"):
        decrypt_file_stream(
            input_path=tampered,
            output_path=tmp_path / "tamp_out.bin",
            recipient_identity=rec_a,
        )


@pytest.mark.crypto
def test_streaming_edge_cases_slh_dsa_empty_file_and_crl(tmp_path: Path) -> None:
    """Verify empty-file streaming, SLH-DSA header sig, keyring, CRL, and error guards."""
    sender_mgr = IdentityManager(tmp_path / "s_edge", "sender-edge")
    sender = sender_mgr.generate()
    rec = IdentityManager(tmp_path / "r_edge", "rec-edge").generate()
    other = IdentityManager(tmp_path / "o_edge", "other-edge").generate()

    # Non-stream and missing files return False
    plain = tmp_path / "plain.txt"
    plain.write_text("not a qenc stream", encoding="utf-8")
    assert is_stream_encrypted_file(plain) is False
    assert is_stream_encrypted_file(tmp_path / "does_not_exist.qenc") is False

    # Empty recipients and bad chunk_size rejected
    with pytest.raises(ValueError, match="recipient"):
        encrypt_file_stream(plain, tmp_path / "x.qenc", sender, recipients=[])
    with pytest.raises(ValueError, match="chunk_size"):
        encrypt_file_stream(
            plain, tmp_path / "x.qenc", sender, recipients=[rec.public_bundle()], chunk_size=0
        )

    # Empty (0-byte) file round-trip with SLH-DSA stateless hash signature
    empty_in = tmp_path / "empty.bin"
    empty_in.write_bytes(b"")
    empty_enc = tmp_path / "empty.qenc"
    empty_dec = tmp_path / "empty_out.bin"
    s_empty = encrypt_file_stream(
        input_path=empty_in,
        output_path=empty_enc,
        sender=sender,
        recipients=[rec.public_bundle()],
        use_stateless_sig=True,
    )
    assert s_empty.chunk_count == 1
    assert s_empty.plaintext_bytes == 0

    keyring = sender_mgr.load_keyring()
    d_empty = decrypt_file_stream(
        input_path=empty_enc,
        output_path=empty_dec,
        recipient_identity=rec,
        expected_sender_keyring=keyring,
    )
    assert d_empty.plaintext_bytes == 0
    assert empty_dec.read_bytes() == b""

    # Wrong expected_sender rejected
    with pytest.raises(ValueError, match="does not match expected sender"):
        decrypt_file_stream(
            input_path=empty_enc,
            output_path=tmp_path / "bad_sender.bin",
            recipient_identity=rec,
            expected_sender=other.public_bundle(),
        )

    # Invalid magic header rejected
    with pytest.raises(ValueError, match="valid Q-Aegis encrypted stream"):
        decrypt_file_stream(
            input_path=plain,
            output_path=tmp_path / "bad_magic.bin",
            recipient_identity=rec,
        )

    # Revoked sender rejected via signed CRL
    crl = sender_mgr.revoke_key(sender.key_id, reason="compromised")
    with pytest.raises(ValueError, match="revoked"):
        decrypt_file_stream(
            input_path=empty_enc,
            output_path=tmp_path / "revoked.bin",
            recipient_identity=rec,
            revocation_list=crl,
        )
