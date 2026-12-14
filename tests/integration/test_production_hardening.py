"""Production hardening tests: expiry, CSP/HSTS/rate-limit/readyz, backup/restore, deep doctor."""

from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from qaegis.cli import app
from qaegis.core.config import QAegisConfig, RealityStampConfig
from qaegis.core.identity import IdentityManager
from qaegis.core.storage import StorageEngine
from qaegis.dashboard import DashboardKernelRuntime, DashboardServer
from qaegis.dashboard.server import generate_self_signed_tls_cert
from qaegis.modules.chameleon_fw.crypto_agility import CryptoAgilityEngine
from qaegis.modules.chameleon_fw.detector import ThreatTier
from qaegis.modules.chameleon_fw.stream_crypto import decrypt_file_stream, encrypt_file_stream
from qaegis.modules.reality_stamp.signer import (
    sign_artifact_file,
    sign_file_dsse,
    verify_artifact_file,
    verify_file_dsse,
    verify_reality_stamp,
)
from qaegis.sdk import QAegisClient


@pytest.mark.crypto
async def test_key_expiry_enforcement_across_all_verifiers(tmp_path: Path) -> None:
    """Verify expired keys are rejected across stamps, artifacts, DSSE, Chameleon, and .qenc."""
    mgr = IdentityManager(tmp_path / "keys", "expiry-node")
    with pytest.raises(ValueError, match="positive integer"):
        mgr.generate(ttl_days=0)

    ident = mgr.generate(ttl_days=30)
    assert ident.expires_at_utc is not None
    assert ident.is_expired() is False
    assert ident.public_bundle().is_expired() is False

    # Reload persists expires_at_utc cleanly
    reloaded = mgr.load()
    assert reloaded.expires_at_utc == ident.expires_at_utc
    assert reloaded.is_expired(now=datetime.now(UTC) + timedelta(days=31)) is True
    # Naive datetime expiry is normalized to UTC
    naive_past = datetime(2020, 1, 1, 0, 0, 0)
    assert ident.public_bundle().model_copy(update={"expires_at_utc": naive_past}).is_expired()
    reloaded.expires_at_utc = naive_past
    assert reloaded.is_expired() is True
    reloaded.expires_at_utc = None
    assert reloaded.is_expired() is False

    # Build a keyring whose entry has already expired
    past = datetime.now(UTC) - timedelta(seconds=5)
    expired_bundle = ident.public_bundle().model_copy(update={"expires_at_utc": past})
    assert expired_bundle.is_expired() is True
    kr = mgr.load_keyring()
    kr.keys[ident.key_id] = expired_bundle

    async with QAegisClient(tmp_path / "ws", strict_nist_checks=False) as client:
        stamp = await client.stamp("cam-exp", "target", confidence=0.9)
    # Use expired keyring entry matching stamp's key_id
    stamp_kr = kr.model_copy(
        update={"keys": {stamp.key_id: expired_bundle.model_copy(update={"key_id": stamp.key_id})}}
    )
    res_stamp = verify_reality_stamp(stamp, keyring=stamp_kr)
    assert res_stamp.valid is False
    assert "expired" in (res_stamp.error or "").lower()

    artifact = tmp_path / "payload.bin"
    artifact.write_bytes(b"qaegis-v1.1.0-expiry-test")
    art_sig = sign_artifact_file(artifact, ident)
    res_art = verify_artifact_file(artifact, art_sig, keyring=kr)
    assert res_art.valid is False
    assert "expired" in (res_art.error or "").lower()

    dsse = sign_file_dsse(artifact, ident)
    res_dsse = verify_file_dsse(artifact, dsse, keyring=kr)
    assert res_dsse.valid is False
    assert "expired" in (res_dsse.error or "").lower()

    peer = IdentityManager(tmp_path / "peer", "peer-exp").generate()
    env = CryptoAgilityEngine(ident).encrypt(
        b"secret", peer.public_bundle(), ThreatTier.QUANTUM_CRITICAL
    )
    with pytest.raises(ValueError, match="expired"):
        CryptoAgilityEngine(peer).decrypt(env, expected_sender=expired_bundle)

    qenc = tmp_path / "payload.qenc"
    encrypt_file_stream(artifact, qenc, ident, [peer.public_bundle()])
    with pytest.raises(ValueError, match="expired"):
        decrypt_file_stream(qenc, tmp_path / "out1.bin", peer, expected_sender=expired_bundle)
    with pytest.raises(ValueError, match="expired"):
        decrypt_file_stream(qenc, tmp_path / "out2.bin", peer, expected_sender_keyring=kr)


@pytest.mark.integration
async def test_dashboard_csp_hsts_readyz_and_rate_limiting(tmp_path: Path) -> None:
    """Verify CSP/Permissions-Policy/HSTS headers, /readyz readiness, and 429 rate limiting."""
    cert_p, key_p = generate_self_signed_tls_cert(tmp_path / "tls.crt", tmp_path / "tls.key")
    cfg = QAegisConfig(
        node_id="qaegis-hardened",
        data_dir=tmp_path / "data",
        keys_dir=tmp_path / "keys",
        db_path=tmp_path / "data" / "h.db",
        reality_stamp=RealityStampConfig(strict_nist_checks=False),
    )
    runtime = DashboardKernelRuntime(config=cfg)
    async with (
        DashboardServer(
            runtime=runtime,
            host="127.0.0.1",
            port=0,
            tls_cert_path=cert_p,
            tls_key_path=key_p,
            rate_limit_rps=1.0,
            rate_limit_burst=3,
        ) as server,
        httpx.AsyncClient(
            base_url=server.url,
            verify=ssl.create_default_context(cafile=str(cert_p)),
            timeout=10.0,
        ) as client,
    ):
        ready_resp = await client.get("/readyz")
        assert ready_resp.status_code == 200
        assert ready_resp.json()["ready"] is True
        assert "default-src 'self'" in ready_resp.headers["content-security-policy"]
        assert "strict-transport-security" in ready_resp.headers
        assert "permissions-policy" in ready_resp.headers

        # Burst of 3 requests allowed, 4th triggers 429 Too Many Requests with Retry-After
        # Also verify JSON null field type returns 400 (not 500)
        bad_null = await client.post("/api/reality/qrng", json={"num_bytes": None})
        assert bad_null.status_code == 400
        statuses = [(await client.get("/api/overview")).status_code for _ in range(3)]
        assert statuses[:2] == [200, 200]
        assert statuses[2] == 429


@pytest.mark.integration
def test_storage_maintenance_cli_backup_restore_and_deep_doctor(tmp_path: Path) -> None:
    """Verify WAL checkpoint, dream pruning, CLI backup/restore, and doctor --deep."""
    cfg_path = tmp_path / "prod.yaml"
    data_dir = tmp_path / "node_data"
    keys_dir = tmp_path / "node_keys"
    db_path = data_dir / "qaegis.db"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "node_id": "prod-edge-01",
                "data_dir": str(data_dir),
                "keys_dir": str(keys_dir),
                "db_path": str(db_path),
                "reality_stamp": {"strict_nist_checks": False},
            }
        ),
        encoding="utf-8",
    )

    runner = CliRunner()
    res_init = runner.invoke(app, ["init-identity", "--ttl-days", "90", "-c", str(cfg_path)])
    assert res_init.exit_code == 0, res_init.stdout
    assert "Expires At (UTC)" in res_init.stdout

    # Populate audit chain and completed dream problems, then verify WAL checkpoint + pruning
    async def _seed_and_prune() -> None:
        async with StorageEngine(db_path) as store:
            await store.append_audit_event("boot", "prod", {"v": "1.1.0"})
            for idx in range(4):
                pid = f"prob-{idx}"
                await store.enqueue_dream_problem(pid, 50, "routing", {"q": [[1.0]]})
                await store.update_dream_problem_solution(pid, "COMPLETED", {"bitstring": "0"})
            pruned = await store.prune_completed_dream_problems(keep_latest=2)
            assert pruned == 2
            with pytest.raises(ValueError, match="keep_latest"):
                await store.prune_completed_dream_problems(keep_latest=-1)
            busy, _log, _ckpt = await store.wal_checkpoint_truncate()
            assert busy == 0

    asyncio.run(_seed_and_prune())

    # Deep production pre-flight diagnostics
    res_doc = runner.invoke(app, ["doctor", "--deep", "-c", str(cfg_path)])
    assert res_doc.exit_code == 0, res_doc.stdout
    assert "Ephemeral PQC Sign" in res_doc.stdout

    # Online backup with keys -> 0o600 archive -> restore into fresh node directory
    archive = tmp_path / "backup.tar.gz"
    res_bk = runner.invoke(
        app, ["backup", "-o", str(archive), "--include-keys", "-c", str(cfg_path)]
    )
    assert res_bk.exit_code == 0, res_bk.stdout
    assert (archive.stat().st_mode & 0o777) == 0o600

    restore_cfg = tmp_path / "restored.yaml"
    restore_cfg.write_text(
        yaml.safe_dump(
            {
                "node_id": "prod-edge-01",
                "data_dir": str(tmp_path / "restored_data"),
                "keys_dir": str(tmp_path / "restored_keys"),
                "db_path": str(tmp_path / "restored_data" / "qaegis.db"),
            }
        ),
        encoding="utf-8",
    )
    res_rst = runner.invoke(app, ["restore", str(archive), "-c", str(restore_cfg)])
    assert res_rst.exit_code == 0, res_rst.stdout
    assert "Restore verified:" in res_rst.stdout
    assert (
        tmp_path / "restored_keys" / "device_identity.secret.json"
    ).stat().st_mode & 0o777 == 0o600

    # Verify restore rejects tampered SHA-256, missing manifest, and path traversal
    import io
    import tarfile

    bad_manifest = tmp_path / "no_manifest.tar.gz"
    with tarfile.open(bad_manifest, "w:gz") as tf:
        info = tarfile.TarInfo("qaegis.db")
        data = b"dummy"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    assert runner.invoke(app, ["restore", str(bad_manifest), "-c", str(restore_cfg)]).exit_code == 1

    bad_sha = tmp_path / "bad_sha.tar.gz"
    with tarfile.open(bad_sha, "w:gz") as tf:
        m_bytes = b'{"files": {"qaegis.db": "0000"}}'
        m_info = tarfile.TarInfo("manifest.json")
        m_info.size = len(m_bytes)
        tf.addfile(m_info, io.BytesIO(m_bytes))
        d_info = tarfile.TarInfo("qaegis.db")
        d_info.size = 5
        tf.addfile(d_info, io.BytesIO(b"hello"))
    assert runner.invoke(app, ["restore", str(bad_sha), "-c", str(restore_cfg)]).exit_code == 1

    bad_path = tmp_path / "traversal.tar.gz"
    with tarfile.open(bad_path, "w:gz") as tf:
        t_info = tarfile.TarInfo("../evil.txt")
        t_info.size = 3
        tf.addfile(t_info, io.BytesIO(b"bad"))
    assert runner.invoke(app, ["restore", str(bad_path), "-c", str(restore_cfg)]).exit_code == 1

    # Also test rotate-keys --ttl-days and backup without keys
    res_rot = runner.invoke(
        app, ["init-identity", "--rotate", "--ttl-days", "45", "-c", str(cfg_path)]
    )
    assert res_rot.exit_code == 0, res_rot.stdout
    archive_no_keys = tmp_path / "backup_nokeys.tar.gz"
    assert (
        runner.invoke(app, ["backup", "-o", str(archive_no_keys), "-c", str(cfg_path)]).exit_code
        == 0
    )
    # Missing declared file & missing qaegis.db in restore archive
    missing_decl = tmp_path / "missing_decl.tar.gz"
    with tarfile.open(missing_decl, "w:gz") as tf:
        m_bytes = b'{"files": {"qaegis.db": "0000"}}'
        m_info = tarfile.TarInfo("manifest.json")
        m_info.size = len(m_bytes)
        tf.addfile(m_info, io.BytesIO(m_bytes))
    assert runner.invoke(app, ["restore", str(missing_decl), "-c", str(restore_cfg)]).exit_code == 1
    empty_manifest = tmp_path / "empty_manifest.tar.gz"
    with tarfile.open(empty_manifest, "w:gz") as tf:
        m_bytes = b'{"files": {}}'
        m_info = tarfile.TarInfo("manifest.json")
        m_info.size = len(m_bytes)
        tf.addfile(m_info, io.BytesIO(m_bytes))
    assert (
        runner.invoke(app, ["restore", str(empty_manifest), "-c", str(restore_cfg)]).exit_code == 1
    )
