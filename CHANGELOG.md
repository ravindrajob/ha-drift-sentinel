# Changelog

## [1.0.0] - 2026-11-25
### Added
- Golden State anti-drift engine covering Home Assistant entities, Zigbee2MQTT (`permit_join`, IEEE whitelist, switch invariants), Matter fabrics/endpoints, and YAML directive guardrails.
- Offline `--demo` mode with synthetic fixtures and `--init-baseline` SHA-256 snapshot generator.
- Built-in stdlib Prometheus `/metrics` and `/healthz` HTTP server (`:9418`).
- Allowlisted `--auto-heal` Home Assistant service hook with cooldown anti-spam webhook alerting.
- Hardened non-root Dockerfile, `docker-compose.yml`, Prometheus alert rules, pytest suite, and GitHub Actions CI/Release workflow.
