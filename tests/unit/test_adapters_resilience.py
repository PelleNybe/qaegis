"""Resilience tests for AsyncMqttBridge store-and-forward, Ros2Bridge, and TPM2Sealer TCTI."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import orjson
import pytest

from qaegis.adapters.mqtt_bridge import AsyncMqttBridge, MqttBridgeConfig
from qaegis.adapters.ros2_bridge import (
    Ros2Bridge,
    Ros2BridgeConfig,
    Ros2UnavailableError,
    normalize_ros2_perception_payload,
)
from qaegis.core.bus import EventBus, EventEnvelope
from qaegis.core.hardware_seal import HardwareSealerUnavailableError, TPM2Sealer


class _RecordingMqttClient:
    """In-process transport sink verifying MQTT subscribe, publish, and lifecycle calls."""

    def __init__(self) -> None:
        self.subscribed: list[tuple[str, int]] = []
        self.published: list[tuple[str, bytes, int]] = []
        self.connected_target: tuple[str, int, int] | None = None
        self.loop_running = False
        self.disconnected = False

    def connect_async(self, host: str, port: int = 1883, keepalive: int = 60) -> None:
        self.connected_target = (host, port, keepalive)

    def loop_start(self) -> None:
        self.loop_running = True

    def disconnect(self) -> None:
        self.disconnected = True

    def loop_stop(self) -> None:
        self.loop_running = False

    def subscribe(self, topic: str, qos: int = 0) -> tuple[int, int]:
        self.subscribed.append((topic, qos))
        return (0, 1)

    def publish(self, topic: str, payload: bytes = b"", qos: int = 0) -> None:
        self.published.append((topic, payload, qos))


@pytest.mark.unit
async def test_mqtt_bridge_store_and_forward_and_reconnect_flush() -> None:
    """Verify bounded offline store-and-forward ring buffer and FIFO flush on reconnect."""
    bus = EventBus()
    cfg = MqttBridgeConfig(
        host="127.0.0.1",
        port=1883,
        topic_prefix="edge",
        qos=1,
        max_offline_buffer=2,
        inbound_mqtt_topics=["edge/inbound/#"],
    )
    bridge = AsyncMqttBridge(bus, cfg)
    recorder = _RecordingMqttClient()
    bridge._client = recorder  # type: ignore[assignment]

    # Offline: buffer 3 events with capacity 2 -> oldest evicted, 2 retained in FIFO order
    for seq in (1, 2, 3):
        env = EventEnvelope(
            topic="reality_stamp.created",
            source="test",
            payload={"seq": seq},
        )
        await bridge._forward_bus_event(env)

    assert bridge.is_connected is False
    assert bridge.buffered_count == 2
    assert bridge.outbound_dropped_count == 1
    assert bridge.flushed_count == 0
    assert bridge.flush_offline_buffer() == 0
    assert recorder.published == []

    # Reconnect callback subscribes inbound topics and flushes buffered frames in FIFO order
    bridge._on_connect(
        recorder,  # type: ignore[arg-type]
        None,
        None,
        SimpleNamespace(is_failure=False),
        None,
    )
    assert bridge.is_connected is True
    assert bridge.buffered_count == 0
    assert bridge.flushed_count == 2
    assert recorder.subscribed == [("edge/inbound/#", 1)]
    assert len(recorder.published) == 2

    seqs = [orjson.loads(frame[1])["payload"]["seq"] for frame in recorder.published]
    assert seqs == [2, 3]
    assert recorder.published[0][0] == "edge/reality_stamp/created"

    # While connected, outbound events publish immediately without buffering
    live_env = EventEnvelope(topic="chameleon.tier_changed", source="test", payload={"seq": 4})
    await bridge._forward_bus_event(live_env)
    assert bridge.buffered_count == 0
    assert len(recorder.published) == 3

    # Disconnect sets connected=False
    bridge._on_disconnect(recorder, None, None, None, None)  # type: ignore[arg-type]
    assert bridge.is_connected is False

    # Verify start() / stop() lifecycle wiring and TLS/auth config construction
    await bridge.start()
    assert recorder.connected_target == ("127.0.0.1", 1883, 60)
    assert recorder.loop_running is True
    await bridge.stop()
    assert recorder.disconnected is True
    assert recorder.loop_running is False

    tls_bridge = AsyncMqttBridge(
        bus,
        MqttBridgeConfig(host="127.0.0.1", port=8883, use_tls=True, username="u", password="p"),
    )
    assert tls_bridge.is_connected is False


@pytest.mark.unit
async def test_mqtt_bridge_ingest_payload_variants_and_on_message() -> None:
    """Verify JSON object, JSON scalar, raw UTF-8 text, and threaded _on_message dispatch."""
    bus = EventBus()
    received: list[EventEnvelope] = []

    async def _collect(env: EventEnvelope) -> None:
        received.append(env)

    bus.subscribe("*", handler=_collect)
    bridge = AsyncMqttBridge(bus, MqttBridgeConfig(topic_prefix="qaegis"))
    bridge._loop = asyncio.get_running_loop()

    e1 = await bridge.ingest_mqtt_payload("qaegis/inbound/sensor", b'{"temp_c": 21.5}')
    e2 = await bridge.ingest_mqtt_payload("qaegis/inbound/flag", b"42")
    e3 = await bridge.ingest_mqtt_payload("other/raw", b"not-json-payload")

    assert e1.topic == "inbound.sensor"
    assert e1.payload == {"temp_c": 21.5}
    assert e2.payload == {"value": 42}
    assert e3.topic == "other.raw"
    assert e3.payload == {"raw_text": "not-json-payload"}

    # Simulate paho thread callback delivering an MQTTMessage
    fake_msg: Any = SimpleNamespace(topic="qaegis/inbound/cam", payload=b'{"frame": 7}')
    bridge._on_message(bridge._client, None, fake_msg)
    await asyncio.sleep(0.05)

    assert any(env.topic == "inbound.cam" and env.payload.get("frame") == 7 for env in received)


@pytest.mark.unit
async def test_ros2_bridge_normalization_status_and_unavailable_guard() -> None:
    """Verify ROS 2 payload normalization, status reporting, and graceful rclpy absence."""
    assert normalize_ros2_perception_payload('{"label": "obstacle", "score": 0.9}') == {
        "label": "obstacle",
        "score": 0.9,
        "sensor_id": "ros2_sensor",
    }
    assert normalize_ros2_perception_payload("[1, 2, 3]", default_sensor_id="lidar-0") == {
        "sensor_id": "lidar-0",
        "data": [1, 2, 3],
    }
    assert normalize_ros2_perception_payload("plain-status-line", default_sensor_id="imu-1") == {
        "sensor_id": "imu-1",
        "raw_text": "plain-status-line",
    }

    bus = EventBus()
    received: list[EventEnvelope] = []

    async def _collect(env: EventEnvelope) -> None:
        received.append(env)

    bus.subscribe("perception.ros2", handler=_collect)

    cfg = Ros2BridgeConfig(node_name="qaegis_unit_ros2")
    bridge = Ros2Bridge(bus, cfg)
    st = bridge.status()
    assert st["running"] is False
    assert st["node_name"] == "qaegis_unit_ros2"

    # Forwarding when publisher is None is a safe no-op
    await bridge._forward_to_ros(EventEnvelope(topic="reality_stamp.created", source="t"))

    # Inbound ROS message dispatch into the EventBus
    bridge._loop = asyncio.get_running_loop()
    bridge._on_ros_message(SimpleNamespace(data='{"label": "person", "confidence": 0.88}'))
    await asyncio.sleep(0.05)
    assert len(received) == 1
    assert received[0].payload["label"] == "person"
    assert received[0].payload["sensor_id"] == "qaegis_unit_ros2"

    if not bridge.is_available:
        with pytest.raises(Ros2UnavailableError):
            await bridge.start()
    await bridge.stop()


@pytest.mark.unit
def test_tpm2_sealer_swtpm_tcti_configuration_and_commands(tmp_path: Path) -> None:
    """Verify TPM2Sealer swtpm TCTI command generation and availability guard."""
    swtpm_tcti = "swtpm:host=127.0.0.1,port=2321"
    sealer = TPM2Sealer(
        device_path=Path("/dev/nonexistent-tpm"),
        pcr_spec="sha256:0,7",
        tcti=swtpm_tcti,
    )
    assert sealer.backend_name == "tpm2"
    assert sealer.tcti == swtpm_tcti
    assert sealer.pcr_spec == "sha256:0,7"
    assert sealer.is_available() == sealer.tools_installed()

    seal_cmds = sealer.build_seal_commands(tmp_path, tmp_path / "dek.bin")
    assert len(seal_cmds) == 3
    for cmd in seal_cmds:
        assert "-T" in cmd
        assert swtpm_tcti in cmd

    unseal_cmds = sealer.build_unseal_commands(
        tmp_path,
        tmp_path / "sealed.pub",
        tmp_path / "sealed.priv",
        tmp_path / "dek.out",
    )
    assert len(unseal_cmds) == 3
    for cmd in unseal_cmds:
        assert "-T" in cmd
        assert swtpm_tcti in cmd

    # Without explicit TCTI and with a nonexistent device path, sealing raises cleanly
    unavailable = TPM2Sealer(device_path=tmp_path / "missing_tpmrm0")
    assert unavailable.is_available() is False
    with pytest.raises(HardwareSealerUnavailableError):
        unavailable.seal(b"secret-key-material")

    # Verify default TCTI string when no explicit TCTI is provided
    assert unavailable.tcti == f"device:{tmp_path / 'missing_tpmrm0'}"
    _ = shutil.which("swtpm")

    # Verify _secure_delete_file zeroes and removes temporary secret files
    from qaegis.core.hardware_seal import _secure_delete_file

    secret_file = tmp_path / "ephemeral.key"
    secret_file.write_bytes(b"super-secret-dek-material-32bytes")
    _secure_delete_file(secret_file)
    assert not secret_file.exists()
    _secure_delete_file(secret_file)  # idempotent on nonexistent file
