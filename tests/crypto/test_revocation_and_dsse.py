"""Tests for PQC Signed Revocation Lists (CRL) and in-toto DSSE/SLSA v1.0 attestations."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from qaegis import QAegisClient
from qaegis.cli import app
from qaegis.core.identity import IdentityManager
from qaegis.modules.chameleon_fw.crypto_agility import CryptoAgilityEngine
from qaegis.modules.chameleon_fw.features import ThreatTier
from qaegis.modules.reality_stamp.signer import (
    sign_file_dsse,
    verify_artifact_file,
    verify_file_dsse,
    verify_reality_stamp,
)


@pytest.mark.crypto
async def test_signed_crl_revocation_and_dsse_slsa_attestation(tmp_path: Path) -> None:
    """Verify CRL invalidates revoked keys across stamps, files, DSSE, and Chameleon decrypt."""
    async with QAegisClient(tmp_path / "crl_ws", strict_nist_checks=False) as client:
        v1_key_id = client.identity.key_id
        stamp_v1 = await client.stamp("cam-01", "vehicle", confidence=0.95)
        assert client.verify_stamp(stamp_v1).valid is True

        artifact = tmp_path / "release.tar.zst"
        artifact.write_bytes(b"slsa-provenance-protected-binary-v1.0.0" * 64)
        sig_v1 = await client.sign_file(artifact)
        dsse_v1 = await client.sign_file_dsse(artifact, annotations={"env": "prod"})
        assert client.verify_file(artifact, sig_v1).valid is True
        assert client.verify_file_dsse(artifact, dsse_v1).valid is True

        # Encrypt envelope with v1 key
        peer = IdentityManager(tmp_path / "peer", "peer-01").generate()
        env_v1 = CryptoAgilityEngine(client.identity).encrypt(
            b"secret-payload", peer.public_bundle(), ThreatTier.QUANTUM_CRITICAL
        )

        # Revoke v1 key (auto-rotates to v2 and signs CRL with v2)
        crl = await client.revoke_key(v1_key_id, reason="compromised")
        assert crl.verify(keyring=client.keyring) is True
        assert crl.is_revoked(key_id=v1_key_id) is True
        assert crl.is_revoked(key_id="nonexistent-key") is False
        # Tampered CRL fails cryptographic verification
        tampered_crl = crl.model_copy(update={"issuer_node_id": "forged-node"})
        assert tampered_crl.verify(keyring=client.keyring) is False
        assert client.identity.public_bundle().expires_at_utc is None

        # All v1 artifacts and envelopes are now rejected when CRL is enforced
        assert (
            verify_reality_stamp(stamp_v1, keyring=client.keyring, revocation_list=crl).valid
            is False
        )
        assert (
            verify_artifact_file(
                artifact, sig_v1, keyring=client.keyring, revocation_list=crl
            ).valid
            is False
        )
        assert (
            verify_file_dsse(artifact, dsse_v1, keyring=client.keyring, revocation_list=crl).valid
            is False
        )
        with pytest.raises(ValueError, match="revoked"):
            CryptoAgilityEngine(peer).decrypt(env_v1, revocation_list=crl)

        # Fresh v2 signatures succeed against the exact same CRL
        dsse_v2 = sign_file_dsse(artifact, client.identity)
        assert (
            verify_file_dsse(artifact, dsse_v2, keyring=client.keyring, revocation_list=crl).valid
            is True
        )

        # Tampered file fails DSSE verification
        bad_file = tmp_path / "tampered.tar.zst"
        bad_file.write_bytes(artifact.read_bytes() + b"!")
        bad_res = verify_file_dsse(bad_file, dsse_v2, keyring=client.keyring, revocation_list=crl)
        assert bad_res.valid is False
        assert bad_res.digest_ok is False

        # SDK high-level DSSE & streaming encryption helpers
        sdk_dsse = await client.sign_file_dsse(artifact)
        assert client.verify_file_dsse(artifact, sdk_dsse).valid is True

        # DSSE malformed envelope, expected fingerprint mismatch, and unknown keyring rejection
        bad_b64_dsse = sdk_dsse.model_copy(update={"payload": "%%%not-base64%%%"})
        assert verify_file_dsse(artifact, bad_b64_dsse).valid is False
        assert (
            verify_file_dsse(
                artifact, sdk_dsse, expected_public_key_fingerprint="0" * 64
            ).fingerprint_ok
            is False
        )
        peer_kr = IdentityManager(tmp_path / "peer", "peer-01").load_keyring()
        assert verify_file_dsse(artifact, sdk_dsse, keyring=peer_kr).valid is False
        bad_alg_sig = sdk_dsse.signatures[0].model_copy(update={"alg": "UNKNOWN-ALG"})
        bad_alg_dsse = sdk_dsse.model_copy(update={"signatures": [bad_alg_sig]})
        assert verify_file_dsse(artifact, bad_alg_dsse).signature_ok is False
        qenc_path = tmp_path / "sdk_stream.qenc"
        dec_path = tmp_path / "sdk_stream.out"
        enc_sum = await client.encrypt_file_stream(artifact, qenc_path)
        assert enc_sum.recipient_count == 1
        dec_sum = await client.decrypt_file_stream(qenc_path, dec_path)
        assert dec_sum.plaintext_bytes == len(artifact.read_bytes())
        assert dec_path.read_bytes() == artifact.read_bytes()


@pytest.mark.integration
def test_cli_revoke_key_dsse_and_stream_encrypt(tmp_path: Path) -> None:
    """Verify CLI `revoke-key`, `sign-file --format dsse`, and `encrypt --stream`."""
    runner = CliRunner()
    cfg_a = tmp_path / "a.yaml"
    cfg_b = tmp_path / "b.yaml"
    for p, nid, sub in ((cfg_a, "cli-a", "a"), (cfg_b, "cli-b", "b")):
        p.write_text(
            yaml.safe_dump(
                {
                    "node_id": nid,
                    "data_dir": str(tmp_path / sub / "data"),
                    "keys_dir": str(tmp_path / sub / "keys"),
                    "db_path": str(tmp_path / sub / "data" / "q.db"),
                    "reality_stamp": {"strict_nist_checks": False},
                }
            ),
            encoding="utf-8",
        )
    assert runner.invoke(app, ["init-identity", "-c", str(cfg_a)]).exit_code == 0
    assert runner.invoke(app, ["init-identity", "-c", str(cfg_b)]).exit_code == 0

    target = tmp_path / "firmware.bin"
    target.write_bytes(b"firmware-image-block-" * 512)
    dsse_path = tmp_path / "firmware.intoto.json"
    assert (
        runner.invoke(
            app,
            ["sign-file", str(target), "--format", "dsse", "-o", str(dsse_path), "-c", str(cfg_a)],
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["verify-file", str(target), str(dsse_path)]).exit_code == 0

    # Multi-recipient streaming CLI encrypt & decrypt
    pub_a = tmp_path / "a" / "keys" / "device_identity.public.json"
    pub_b = tmp_path / "b" / "keys" / "device_identity.public.json"
    qenc = tmp_path / "firmware.qenc"
    dec_b = tmp_path / "firmware_b.bin"
    r_enc = runner.invoke(
        app,
        [
            "encrypt",
            str(target),
            "-o",
            str(qenc),
            "-r",
            str(pub_a),
            "-r",
            str(pub_b),
            "-c",
            str(cfg_a),
        ],
    )
    assert r_enc.exit_code == 0, r_enc.stdout
    r_dec = runner.invoke(app, ["decrypt", str(qenc), "-o", str(dec_b), "-c", str(cfg_b)])
    assert r_dec.exit_code == 0, r_dec.stdout
    assert dec_b.read_bytes() == target.read_bytes()

    # Revoke node A's v1 key and confirm CLI verify-file --crl rejects dsse_path
    v1_kid = IdentityManager(tmp_path / "a" / "keys", "cli-a").load().key_id
    crl_out = tmp_path / "node_a.crl.json"
    r_rev = runner.invoke(
        app, ["revoke-key", v1_kid, "--reason", "compromised", "-o", str(crl_out), "-c", str(cfg_a)]
    )
    assert r_rev.exit_code == 0, r_rev.stdout
    r_ver_rev = runner.invoke(
        app, ["verify-file", str(target), str(dsse_path), "--crl", str(crl_out)]
    )
    assert r_ver_rev.exit_code == 1
