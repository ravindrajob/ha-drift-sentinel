"""Unit tests for HA Drift Sentinel (Zero-PII, offline)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import ha_drift_sentinel as sentinel  # noqa: E402


def test_clean_baseline_reports_zero_drift(tmp_path: Path) -> None:
    z2m_cfg = tmp_path / "configuration.yaml"
    z2m_state = tmp_path / "state.json"
    matter_dir = tmp_path / "matter"
    matter_dir.mkdir()
    ha_yaml = tmp_path / "ha.yaml"

    z2m_cfg.write_text(yaml.safe_dump({"permit_join": False, "devices": {"0x00158d0000000001": {}}}), encoding="utf-8")
    z2m_state.write_text(json.dumps({"0x00158d0000000001": {"operation_mode_right": "decoupled"}}), encoding="utf-8")
    (matter_dir / "fabrics.json").write_text(json.dumps({"fabrics": [{"fabricId": "1"}]}), encoding="utf-8")
    (matter_dir / "root.ep1.__number__").write_text("61", encoding="utf-8")
    ha_yaml.write_text("use_x_forwarded_for: true\nip_ban_enabled: false\n", encoding="utf-8")

    cfg = {
        "home_assistant": {
            "entity_invariants": [{"id": "sw_ok", "entity_id": "switch.bath", "expected_state": "on", "severity": "critical"}]
        },
        "zigbee2mqtt": {
            "enabled": True,
            "config_path": str(z2m_cfg),
            "state_path": str(z2m_state),
            "forbid_permit_join": True,
            "allowed_ieee_devices": ["0x00158d0000000001"],
            "device_invariants": [
                {"id": "decoupled", "ieee": "0x00158d0000000001", "expected_attributes": {"operation_mode_right": "decoupled"}}
            ],
        },
        "matter_bridge": {
            "enabled": True,
            "bridge_data_dir": str(matter_dir),
            "allowed_fabric_ids": ["1"],
            "pinned_endpoints": {"root.ep1.__number__": "61"},
        },
        "config_guardrails": [
            {"id": "ha_http", "path": str(ha_yaml), "required": ["use_x_forwarded_for: true"], "forbidden": ["ip_ban_enabled: true"]}
        ],
    }
    findings, statuses, healed = sentinel.run_scan(cfg, ha_states_override={"switch.bath": {"entity_id": "switch.bath", "state": "on"}})
    assert findings == []
    assert healed == 0
    assert all(v == 0 for v in statuses.values())


def test_detects_zigbee_matter_config_and_auto_heals_ha(tmp_path: Path) -> None:
    z2m_cfg = tmp_path / "configuration.yaml"
    z2m_state = tmp_path / "state.json"
    matter_dir = tmp_path / "matter"
    matter_dir.mkdir()
    ha_yaml = tmp_path / "ha.yaml"

    z2m_cfg.write_text(
        yaml.safe_dump({"permit_join": True, "devices": {"0x00158d0000000001": {}, "0x00158d0000000009": {}}}),
        encoding="utf-8",
    )
    z2m_state.write_text(json.dumps({"0x00158d0000000001": {"operation_mode_right": "control_relay"}}), encoding="utf-8")
    (matter_dir / "fabrics.json").write_text(json.dumps({"fabrics": [{"fabricId": "1"}, {"fabricId": "9"}]}), encoding="utf-8")
    (matter_dir / "root.ep1.__number__").write_text("99", encoding="utf-8")
    ha_yaml.write_text("ip_ban_enabled: true\n", encoding="utf-8")

    healed_calls = []
    cfg = {
        "home_assistant": {
            "entity_invariants": [
                {
                    "id": "sw_relay",
                    "entity_id": "switch.bath",
                    "expected_state": "on",
                    "severity": "critical",
                    "auto_heal": {"domain": "switch", "service": "turn_on", "data": {"entity_id": "switch.bath"}},
                }
            ]
        },
        "zigbee2mqtt": {
            "enabled": True,
            "config_path": str(z2m_cfg),
            "state_path": str(z2m_state),
            "forbid_permit_join": True,
            "allowed_ieee_devices": ["0x00158d0000000001"],
            "device_invariants": [
                {"id": "decoupled", "ieee": "0x00158d0000000001", "expected_attributes": {"operation_mode_right": "decoupled"}}
            ],
        },
        "matter_bridge": {
            "enabled": True,
            "bridge_data_dir": str(matter_dir),
            "allowed_fabric_ids": ["1"],
            "pinned_endpoints": {"root.ep1.__number__": "61"},
        },
        "config_guardrails": [
            {"id": "ha_http", "path": str(ha_yaml), "required": ["use_x_forwarded_for: true"], "forbidden": ["ip_ban_enabled: true"]}
        ],
    }

    def fake_heal(domain: str, service: str, data: dict) -> bool:
        healed_calls.append((domain, service, data))
        return True

    findings, statuses, healed = sentinel.run_scan(
        cfg,
        auto_heal=True,
        ha_states_override={"switch.bath": {"entity_id": "switch.bath", "state": "off"}},
        heal_fn=fake_heal,
    )
    surfaces = {f.surface for f in findings}
    assert surfaces == {"home_assistant", "zigbee2mqtt", "matter", "config"}
    assert healed == 1
    assert healed_calls == [("switch", "turn_on", {"entity_id": "switch.bath"})]
    assert statuses["z2m_permit_join"] == 1
    assert statuses["matter_fabrics"] == 1


def test_prometheus_render_and_demo_mode() -> None:
    rc = sentinel.main(["--demo"])
    assert rc == 0
    st = sentinel.SentinelState()
    st.update([sentinel.DriftFinding("check_a", "zigbee2mqtt", "critical", "drift")], {"check_a": 1}, 1)
    prom = st.render_prometheus()
    assert "ha_drift_sentinel_up 1" in prom
    assert "ha_drift_sentinel_drifts_total 1" in prom
    assert "ha_drift_sentinel_critical_drifts_total 1" in prom
    assert 'ha_drift_sentinel_check_drift{check="check_a"} 1' in prom
