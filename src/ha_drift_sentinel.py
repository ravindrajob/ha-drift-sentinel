#!/usr/bin/env python3
"""
HA Drift Sentinel — Sovereign Golden State anti-drift engine for
Home Assistant, Zigbee2MQTT, and Matter Bridges.

Zero external cloud calls, read-only by default, Prometheus /metrics server,
and explicit allowlisted --auto-heal support.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import urllib.error
import urllib.request

import yaml


@dataclass
class DriftFinding:
    check_id: str
    surface: str
    severity: str
    message: str
    healed: bool = False


class SentinelState:
    """Thread-safe snapshot exposed on /metrics and /healthz."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_scan_ts: float = 0.0
        self.findings: List[DriftFinding] = []
        self.check_statuses: Dict[str, int] = {}
        self.healed_total: int = 0
        self.last_alert_ts: Dict[str, float] = {}

    def update(self, findings: List[DriftFinding], check_statuses: Dict[str, int], healed_delta: int) -> None:
        with self._lock:
            self.last_scan_ts = time.time()
            self.findings = list(findings)
            self.check_statuses = dict(check_statuses)
            self.healed_total += healed_delta

    def render_prometheus(self) -> str:
        with self._lock:
            crit = sum(1 for f in self.findings if f.severity == "critical")
            lines = [
                "# HELP ha_drift_sentinel_up Sentinel runtime health (1 = up)",
                "# TYPE ha_drift_sentinel_up gauge",
                "ha_drift_sentinel_up 1",
                "# HELP ha_drift_sentinel_drifts_total Active drifts detected on last scan",
                "# TYPE ha_drift_sentinel_drifts_total gauge",
                f"ha_drift_sentinel_drifts_total {len(self.findings)}",
                "# HELP ha_drift_sentinel_critical_drifts_total Active critical drifts on last scan",
                "# TYPE ha_drift_sentinel_critical_drifts_total gauge",
                f"ha_drift_sentinel_critical_drifts_total {crit}",
                "# HELP ha_drift_sentinel_healed_total Total allowlisted auto-heal actions executed",
                "# TYPE ha_drift_sentinel_healed_total counter",
                f"ha_drift_sentinel_healed_total {self.healed_total}",
                "# HELP ha_drift_sentinel_last_scan_timestamp_seconds Unix timestamp of last scan",
                "# TYPE ha_drift_sentinel_last_scan_timestamp_seconds gauge",
                f"ha_drift_sentinel_last_scan_timestamp_seconds {int(self.last_scan_ts)}",
                "# HELP ha_drift_sentinel_check_drift Per-check drift status (0=ok, 1=drift)",
                "# TYPE ha_drift_sentinel_check_drift gauge",
            ]
            for cid, status in sorted(self.check_statuses.items()):
                safe_cid = cid.replace('"', "'")
                lines.append(f'ha_drift_sentinel_check_drift{{check="{safe_cid}"}} {int(status)}')
            return "\n".join(lines) + "\n"

    def render_health(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "status": "ok" if not self.findings else "drift_detected",
                "last_scan_timestamp": int(self.last_scan_ts),
                "drifts_count": len(self.findings),
                "healed_total": self.healed_total,
                "findings": [asdict(f) for f in self.findings],
            }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_ha_states(ha_url: str, ha_token: str, timeout: float = 6.0) -> Dict[str, Dict[str, Any]]:
    if not ha_url or not ha_token:
        return {}
    req = urllib.request.Request(
        f"{ha_url.rstrip('/')}/api/states",
        headers={"Authorization": f"Bearer {ha_token}", "Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
    return {str(item.get("entity_id", "")): item for item in raw if isinstance(item, dict) and item.get("entity_id")}


def call_ha_service(
    ha_url: str,
    ha_token: str,
    domain: str,
    service: str,
    data: Dict[str, Any],
    timeout: float = 6.0,
) -> bool:
    if not ha_url or not ha_token or not domain or not service:
        return False
    body = json.dumps(data).encode("utf-8")
    req = urllib.request.Request(
        f"{ha_url.rstrip('/')}/api/services/{domain}/{service}",
        data=body,
        headers={"Authorization": f"Bearer {ha_token}", "Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return 200 <= resp.status < 300


def evaluate_config_guardrails(rules: List[Dict[str, Any]], check_statuses: Dict[str, int]) -> List[DriftFinding]:
    findings: List[DriftFinding] = []
    for rule in rules or []:
        cid = str(rule.get("id") or "config_rule")
        fpath = Path(str(rule.get("path") or ""))
        sev = str(rule.get("severity") or "warning")
        drifted = False
        if not fpath.is_file():
            findings.append(DriftFinding(cid, "config", sev, f"Missing guarded config file: {fpath}"))
            drifted = True
        else:
            content = fpath.read_text(encoding="utf-8", errors="replace")
            for req_tok in rule.get("required") or []:
                if req_tok not in content:
                    findings.append(DriftFinding(cid, "config", sev, f"Missing required directive '{req_tok}' in {fpath.name}"))
                    drifted = True
            for forb_tok in rule.get("forbidden") or []:
                if forb_tok in content:
                    findings.append(DriftFinding(cid, "config", sev, f"Forbidden directive '{forb_tok}' present in {fpath.name}"))
                    drifted = True
            expected_sha = rule.get("sha256")
            if expected_sha and sha256_file(fpath) != expected_sha:
                findings.append(DriftFinding(cid, "config", sev, f"SHA-256 mismatch on {fpath.name}"))
                drifted = True
        check_statuses[cid] = 1 if drifted else 0
    return findings


def evaluate_zigbee2mqtt(cfg: Dict[str, Any], check_statuses: Dict[str, int]) -> List[DriftFinding]:
    findings: List[DriftFinding] = []
    if not cfg or not cfg.get("enabled", False):
        return findings

    z2m_cfg_path = Path(str(cfg.get("config_path") or ""))
    z2m_state_path = Path(str(cfg.get("state_path") or ""))
    z2m_cfg: Dict[str, Any] = {}
    z2m_state: Dict[str, Any] = {}

    if z2m_cfg_path.is_file():
        z2m_cfg = yaml.safe_load(z2m_cfg_path.read_text(encoding="utf-8")) or {}
    if z2m_state_path.is_file():
        z2m_state = json.loads(z2m_state_path.read_text(encoding="utf-8")) or {}

    if cfg.get("forbid_permit_join", True):
        pj = bool(z2m_cfg.get("permit_join", False))
        check_statuses["z2m_permit_join"] = 1 if pj else 0
        if pj:
            findings.append(DriftFinding("z2m_permit_join", "zigbee2mqtt", "critical", "Zigbee2MQTT permit_join is enabled"))

    allowed = set(str(x).lower() for x in (cfg.get("allowed_ieee_devices") or []))
    if allowed:
        actual = set(str(k).lower() for k in (z2m_cfg.get("devices") or {}).keys())
        unknown = sorted(actual - allowed)
        check_statuses["z2m_ieee_whitelist"] = 1 if unknown else 0
        for ieee in unknown:
            findings.append(DriftFinding("z2m_ieee_whitelist", "zigbee2mqtt", "critical", f"Unauthorized Zigbee IEEE device: {ieee}"))

    for inv in cfg.get("device_invariants") or []:
        cid = str(inv.get("id") or "z2m_device_inv")
        ieee = str(inv.get("ieee") or "")
        st_entry = z2m_state.get(ieee) or {}
        drifted = False
        for attr, expected in (inv.get("expected_attributes") or {}).items():
            actual_val = st_entry.get(attr)
            if actual_val != expected:
                findings.append(
                    DriftFinding(
                        cid,
                        "zigbee2mqtt",
                        str(inv.get("severity") or "critical"),
                        f"Device {ieee} attribute '{attr}' drifted: expected '{expected}', got '{actual_val}'",
                    )
                )
                drifted = True
        check_statuses[cid] = 1 if drifted else 0
    return findings


def evaluate_matter_bridge(cfg: Dict[str, Any], check_statuses: Dict[str, int]) -> List[DriftFinding]:
    findings: List[DriftFinding] = []
    if not cfg or not cfg.get("enabled", False):
        return findings

    bdir = Path(str(cfg.get("bridge_data_dir") or ""))
    allowed_fabrics = set(str(x) for x in (cfg.get("allowed_fabric_ids") or []))
    if allowed_fabrics and bdir.is_dir():
        fabric_drifted = False
        fabrics_file = bdir / "fabrics.json"
        if fabrics_file.is_file():
            raw = json.loads(fabrics_file.read_text(encoding="utf-8")) or {}
            fabric_ids = [str(f.get("fabricId") or f) for f in (raw.get("fabrics") if isinstance(raw, dict) else raw)]
            for fid in fabric_ids:
                if fid not in allowed_fabrics:
                    findings.append(DriftFinding("matter_fabrics", "matter", "critical", f"Unauthorized Matter fabric ID: {fid}"))
                    fabric_drifted = True
        check_statuses["matter_fabrics"] = 1 if fabric_drifted else 0

    pinned = cfg.get("pinned_endpoints") or {}
    if pinned and bdir.is_dir():
        ep_drifted = False
        for fname, expected_num in pinned.items():
            ep_path = bdir / fname
            if not ep_path.is_file():
                findings.append(DriftFinding("matter_pinned_endpoints", "matter", "warning", f"Missing pinned Matter endpoint file: {fname}"))
                ep_drifted = True
                continue
            val = ep_path.read_text(encoding="utf-8").strip().strip('"')
            if val != str(expected_num):
                findings.append(DriftFinding("matter_pinned_endpoints", "matter", "warning", f"Endpoint {fname} drifted: expected {expected_num}, got {val}"))
                ep_drifted = True
        check_statuses["matter_pinned_endpoints"] = 1 if ep_drifted else 0
    return findings


def evaluate_ha_entities(
    cfg: Dict[str, Any],
    ha_states: Dict[str, Dict[str, Any]],
    check_statuses: Dict[str, int],
    auto_heal: bool = False,
    heal_fn: Optional[Callable[[str, str, Dict[str, Any]], bool]] = None,
) -> tuple[List[DriftFinding], int]:
    findings: List[DriftFinding] = []
    healed_count = 0
    for inv in (cfg or {}).get("entity_invariants") or []:
        cid = str(inv.get("id") or inv.get("entity_id") or "ha_entity")
        eid = str(inv.get("entity_id") or "")
        sev = str(inv.get("severity") or "warning")
        st_obj = ha_states.get(eid)
        drifted = False
        reason = ""

        if st_obj is None:
            drifted = True
            reason = f"Entity {eid} missing from Home Assistant"
        else:
            actual_state = str(st_obj.get("state", ""))
            expected_state = inv.get("expected_state")
            forbidden_states = [str(x) for x in (inv.get("forbidden_states") or [])]
            if expected_state is not None and actual_state != str(expected_state):
                drifted = True
                reason = f"Entity {eid} state drifted: expected '{expected_state}', got '{actual_state}'"
            elif actual_state in forbidden_states:
                drifted = True
                reason = f"Entity {eid} entered forbidden state '{actual_state}'"

        healed = False
        if drifted and auto_heal and heal_fn and isinstance(inv.get("auto_heal"), dict):
            ah = inv["auto_heal"]
            try:
                healed = bool(heal_fn(str(ah.get("domain", "")), str(ah.get("service", "")), dict(ah.get("data") or {})))
                if healed:
                    healed_count += 1
            except Exception as exc:
                reason = f"{reason} (auto-heal failed: {exc})"

        if drifted:
            findings.append(DriftFinding(cid, "home_assistant", sev, reason, healed=healed))
        check_statuses[cid] = 1 if drifted else 0
    return findings, healed_count


def run_scan(
    config: Dict[str, Any],
    auto_heal: bool = False,
    ha_states_override: Optional[Dict[str, Dict[str, Any]]] = None,
    heal_fn: Optional[Callable[[str, str, Dict[str, Any]], bool]] = None,
) -> tuple[List[DriftFinding], Dict[str, int], int]:
    check_statuses: Dict[str, int] = {}
    findings: List[DriftFinding] = []
    healed_total = 0

    ha_cfg = config.get("home_assistant") or {}
    ha_url = str(ha_cfg.get("url") or "")
    ha_token = os.getenv("HA_TOKEN", "")
    timeout = float(ha_cfg.get("timeout_seconds", 6))

    if ha_states_override is not None:
        ha_states = ha_states_override
    elif ha_cfg.get("entity_invariants"):
        try:
            ha_states = fetch_ha_states(ha_url, ha_token, timeout=timeout)
        except Exception as exc:
            findings.append(DriftFinding("ha_api_reachable", "home_assistant", "critical", f"Home Assistant API unreachable: {exc}"))
            check_statuses["ha_api_reachable"] = 1
            ha_states = {}
    else:
        ha_states = {}

    if ha_cfg.get("entity_invariants") and "ha_api_reachable" not in check_statuses:
        check_statuses["ha_api_reachable"] = 0
        eff_heal = heal_fn or (lambda d, s, data: call_ha_service(ha_url, ha_token, d, s, data, timeout=timeout))
        ha_findings, healed_total = evaluate_ha_entities(ha_cfg, ha_states, check_statuses, auto_heal=auto_heal, heal_fn=eff_heal)
        findings.extend(ha_findings)

    findings.extend(evaluate_zigbee2mqtt(config.get("zigbee2mqtt") or {}, check_statuses))
    findings.extend(evaluate_matter_bridge(config.get("matter_bridge") or {}, check_statuses))
    findings.extend(evaluate_config_guardrails(config.get("config_guardrails") or [], check_statuses))
    return findings, check_statuses, healed_total


def send_webhook_alert(webhook_url: str, findings: List[DriftFinding]) -> bool:
    if not webhook_url or not findings:
        return False
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "drifts_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=8.0) as resp:
        return 200 <= resp.status < 300


def create_baseline_snapshot(config: Dict[str, Any], output_path: Path) -> Dict[str, Any]:
    files_sha: Dict[str, str] = {}
    for rule in config.get("config_guardrails") or []:
        p = Path(str(rule.get("path") or ""))
        if p.is_file():
            files_sha[str(p)] = sha256_file(p)
    snapshot = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config_files_sha256": files_sha,
    }
    output_path.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    return snapshot


def run_demo() -> int:
    """Self-contained Zero-PII offline demo simulating 3 realistic drifts."""
    with tempfile.TemporaryDirectory(prefix="ha-drift-demo-") as tmp:
        root = Path(tmp)
        z2m_cfg = root / "configuration.yaml"
        z2m_state = root / "state.json"
        matter_dir = root / "matter"
        matter_dir.mkdir()
        ha_cfg_file = root / "ha_configuration.yaml"

        z2m_cfg.write_text(
            yaml.safe_dump({
                "permit_join": True,
                "devices": {
                    "0x00158d0000000001": {"friendly_name": "bathroom_wall_switch"},
                    "0x00158d0000000099": {"friendly_name": "rogue_sensor"},
                },
            }),
            encoding="utf-8",
        )
        z2m_state.write_text(
            json.dumps({"0x00158d0000000001": {"operation_mode_right": "control_relay"}}),
            encoding="utf-8",
        )
        (matter_dir / "fabrics.json").write_text(json.dumps({"fabrics": [{"fabricId": "1"}, {"fabricId": "2"}]}), encoding="utf-8")
        (matter_dir / "root.parts.aggregator.parts.LivingRoom.__number__").write_text("61", encoding="utf-8")
        ha_cfg_file.write_text("http:\n  use_x_forwarded_for: true\n  ip_ban_enabled: false\n", encoding="utf-8")

        demo_config = {
            "home_assistant": {
                "entity_invariants": [
                    {
                        "id": "bathroom_ceiling_relay_safe",
                        "entity_id": "switch.bathroom_wall_right",
                        "expected_state": "on",
                        "severity": "critical",
                        "auto_heal": {"domain": "switch", "service": "turn_on", "data": {"entity_id": "switch.bathroom_wall_right"}},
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
                    {
                        "id": "bathroom_switch_decoupled_mode",
                        "ieee": "0x00158d0000000001",
                        "expected_attributes": {"operation_mode_right": "decoupled"},
                        "severity": "critical",
                    }
                ],
            },
            "matter_bridge": {
                "enabled": True,
                "bridge_data_dir": str(matter_dir),
                "allowed_fabric_ids": ["1"],
                "pinned_endpoints": {"root.parts.aggregator.parts.LivingRoom.__number__": "61"},
            },
            "config_guardrails": [
                {
                    "id": "ha_http_no_ip_ban",
                    "path": str(ha_cfg_file),
                    "required": ["use_x_forwarded_for: true"],
                    "forbidden": ["ip_ban_enabled: true"],
                    "severity": "warning",
                }
            ],
        }
        fake_ha = {"switch.bathroom_wall_right": {"entity_id": "switch.bathroom_wall_right", "state": "off"}}
        findings, statuses, healed = run_scan(
            demo_config,
            auto_heal=True,
            ha_states_override=fake_ha,
            heal_fn=lambda d, s, data: True,
        )
        state = SentinelState()
        state.update(findings, statuses, healed)
        print(json.dumps(state.render_health(), indent=2))
        print("\n--- Prometheus /metrics sample ---")
        print(state.render_prometheus())
        return 0


def serve_http(state: SentinelState, host: str, port: int) -> HTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/metrics":
                body = state.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/healthz":
                body = json.dumps(state.render_health()).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    server = HTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HA Drift Sentinel — Golden State Smart-Home Anti-Drift Engine")
    parser.add_argument("--config", type=Path, default=Path("config.yaml"), help="Path to YAML configuration")
    parser.add_argument("--once", action="store_true", help="Run one scan and exit (code 2 if drift detected)")
    parser.add_argument("--serve", action="store_true", help="Run continuously and expose Prometheus /metrics")
    parser.add_argument("--auto-heal", action="store_true", help="Execute explicitly allowlisted auto-heal actions")
    parser.add_argument("--init-baseline", type=Path, help="Write SHA-256 baseline snapshot JSON and exit")
    parser.add_argument("--demo", action="store_true", help="Run self-contained offline demonstration")
    args = parser.parse_args(argv)

    if args.demo:
        return run_demo()

    if not args.config.is_file():
        print(f"ERROR: configuration file not found: {args.config}", file=sys.stderr)
        return 1

    config = yaml.safe_load(args.config.read_text(encoding="utf-8")) or {}
    if args.init_baseline:
        snap = create_baseline_snapshot(config, args.init_baseline)
        print(json.dumps(snap, indent=2))
        return 0

    sentinel_cfg = config.get("sentinel") or {}
    interval = int(sentinel_cfg.get("interval_seconds", 120))
    cooldown = int(sentinel_cfg.get("alert_cooldown_seconds", 1800))
    webhook_url = os.getenv("ALERT_WEBHOOK_URL", "")
    state = SentinelState()

    if args.serve:
        host = str(sentinel_cfg.get("listen_host", "0.0.0.0"))
        port = int(sentinel_cfg.get("listen_port", 9418))
        serve_http(state, host, port)

    while True:
        findings, statuses, healed = run_scan(config, auto_heal=args.auto_heal)
        state.update(findings, statuses, healed)
        if webhook_url and findings:
            now = time.time()
            due = [f for f in findings if now - state.last_alert_ts.get(f.check_id, 0.0) >= cooldown]
            if due:
                try:
                    if send_webhook_alert(webhook_url, due):
                        for f in due:
                            state.last_alert_ts[f.check_id] = now
                except Exception as exc:
                    print(f"[ha-drift-sentinel] webhook error: {exc}", file=sys.stderr)
        if args.once or not args.serve:
            print(json.dumps(state.render_health(), indent=2))
            return 2 if findings else 0
        time.sleep(max(10, interval))


if __name__ == "__main__":
    raise SystemExit(main())
