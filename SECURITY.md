# Security Policy

## Threat Model & Design Principles

- **Zero secrets in configuration files**: tokens (`HA_TOKEN`) and webhook URLs (`ALERT_WEBHOOK_URL`) are injected strictly via environment variables.
- **Read-only by default**: `ha_drift_sentinel.py` never mutates Home Assistant, Zigbee2MQTT, or Matter state unless `--auto-heal` is explicitly enabled and a matching allowlisted remediation action is configured.
- **Least-privilege container**: runs as unprivileged user `sentinel` (`UID 10001`), read-only root filesystem, all Linux capabilities dropped (`cap_drop: [ALL]`), and strict cgroup limits.
- **No external cloud calls**: all checks run strictly against local files and configured local endpoints.

## Reporting a Vulnerability

Please open a private security advisory on GitHub (`Security` -> `Report a vulnerability`) rather than filing a public issue with exploit details.
