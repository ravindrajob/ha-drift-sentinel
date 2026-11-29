# HA Drift Sentinel

[![CI & Release](https://github.com/ravindrajob/ha-drift-sentinel/actions/workflows/ci-release.yml/badge.svg)](https://github.com/ravindrajob/ha-drift-sentinel/actions/workflows/ci-release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Sovereign **Golden State anti-drift sentinel** for **Home Assistant**, **Zigbee2MQTT**, and **Matter Bridges** (`< 25 MB` RAM, Python 3.12 + `PyYAML`, zero cloud dependency).

Detects silent radio, entity, and security drifts (decoupled switch relay resets, `permit_join` left enabled, rogue Zigbee IEEE or Matter Fabric IDs, YAML guardrail regressions), exports Prometheus `/metrics`, and runs optional allowlisted `--auto-heal`.

- Technical write-up (FR): [Sentinelle souveraine anti-dérive domotique Matter, Zigbee & Aqara](https://blog.ravindra-job.fr/iot/sentinelle-souveraine-anti-derive-domotique-matter-zigbee-aqara/)

![HA Drift Sentinel Architecture](assets/architecture.webp)

---

## Installation

### Option 1 - Home Assistant OS Add-on (1-Click, Recommended)

[![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fravindrajob%2Fhome-assistant-addons)

Click the button above (or add `https://github.com/ravindrajob/home-assistant-addons` in **Add-on Store -> Repositories**) and install **HA Drift Sentinel**. On first launch it generates a ready-to-edit YAML config pre-wired to `http://supervisor/core` with automatic `SUPERVISOR_TOKEN`.

### Option 2 - Offline Demo or Standalone / Docker

```bash
# 5-second self-contained offline demo:
python3 src/ha_drift_sentinel.py --demo

# Production (Docker or Python, exposes :9418/metrics & /healthz):
cp config.yaml.example config.yaml && export HA_TOKEN="your-long-lived-access-token"
python3 src/ha_drift_sentinel.py --config config.yaml --serve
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
