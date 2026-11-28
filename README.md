# HA Drift Sentinel

[![CI & Release](https://github.com/ravindrajob/ha-drift-sentinel/actions/workflows/ci-release.yml/badge.svg)](https://github.com/ravindrajob/ha-drift-sentinel/actions/workflows/ci-release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Sovereign **Golden State anti-drift sentinel** for **Home Assistant**, **Zigbee2MQTT**, and **Matter Bridges** (`< 25 MB` RAM, Python 3.12 + `PyYAML`, zero cloud dependency).

Detects silent radio, entity, and security drifts (decoupled switch relay resets, `permit_join` left enabled, rogue Zigbee IEEE or Matter Fabric IDs, YAML guardrail regressions), exports Prometheus `/metrics`, and runs optional allowlisted `--auto-heal`.

- Technical write-up (FR): [Sentinelle souveraine anti-dérive domotique Matter, Zigbee & Aqara](https://blog.ravindra-job.fr/iot/sentinelle-souveraine-anti-derive-domotique-matter-zigbee-aqara/)

![HA Drift Sentinel Architecture](assets/architecture.webp)

---

## Try the Offline Demo in 5 Seconds

Runs a self-contained synthetic audit (detects `permit_join=true`, rogue Zigbee IEEE, unauthorized Matter Fabric, and heals a drifted relay):

```bash
python3 src/ha_drift_sentinel.py --demo
# Or via Docker:
docker build -t ha-drift-sentinel:local . && docker run --rm ha-drift-sentinel:local --demo
```

## Production Setup

```bash
cp config.yaml.example config.yaml
export HA_TOKEN="your-long-lived-access-token"
python3 src/ha_drift_sentinel.py --config config.yaml --once
python3 src/ha_drift_sentinel.py --config config.yaml --serve   # exposes :9418/metrics & /healthz
```

## Checked Surfaces

| Surface | Drift Checks | Remediation |
| :--- | :--- | :--- |
| **Home Assistant** | Expected / forbidden entity states via local REST API | Optional allowlisted service call (`--auto-heal`) |
| **Zigbee2MQTT** | `permit_join`, IEEE whitelist, switch `decoupled` / `anti_flicker_mode` | Critical Prometheus metric + webhook alert |
| **Matter Bridge** | Authorized `fabricId` whitelist & pinned endpoint numbers | Critical Prometheus metric + webhook alert |
| **Config Files** | Required / forbidden directives + SHA-256 baseline (`--init-baseline`) | Warning/Critical drift gauge |

## Prometheus Metrics & Alerts

Exposed on `:9418/metrics` (see [`monitoring/prometheus-alerts.yml`](monitoring/prometheus-alerts.yml)):
- `ha_drift_sentinel_up`, `ha_drift_sentinel_drifts_total`, `ha_drift_sentinel_critical_drifts_total`
- `ha_drift_sentinel_healed_total`, `ha_drift_sentinel_last_scan_timestamp_seconds`, `ha_drift_sentinel_check_drift{check="..."}`

## Security & Tests

- **Read-only by default**; zero secrets in YAML (`HA_TOKEN` / `ALERT_WEBHOOK_URL` via env only); hardened container (`UID 10001`, `read_only: true`, `cap_drop: [ALL]`, `96 MB` RAM). See [`SECURITY.md`](SECURITY.md).
- Run unit tests: `pip install -r requirements.txt pytest && pytest -v tests/`

## License

MIT — see [`LICENSE`](LICENSE).
