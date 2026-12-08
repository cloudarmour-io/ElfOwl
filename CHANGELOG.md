# Changelog

All notable changes to elf-owl are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Until 1.0, minor releases may include breaking changes.

## [0.1.0] - [8-12-2026]

First public release.

### Added

- **eBPF monitors** (cilium/ebpf, CO-RE) for process, network, DNS, file, capability and TLS events.
- **TLS visibility**: JA3 fingerprints of outbound ClientHellos and SNI certificate details (SHA-256, issuer, expiry), cached per SNI.
- **Event filters**: `watch_paths` / `ignore_paths` for file events and `allow_protocols` / `ignore_protocols` for network events.
- **Kubernetes enrichment** with pod, container, service account, RBAC and NetworkPolicy context, backed by informer caches.
- **Kubernetes and host modes**: `kubernetes_only` discards events without pod context; with `kubernetes_metadata` off, the agent runs on hosts without Kubernetes.
- **CIS rule engine** with 46 CIS Kubernetes v1.8 controls defined in `config/rules/cis-controls.yaml`, with optional live reload from a ConfigMap.
- **Evidence pipeline**: HMAC-SHA256 signing, AES-256-GCM encryption, a durable on-disk queue that survives restarts, and push to an API with retry and backoff.
- **Outbound webhook** that batches enriched events as JSON for an ingest service you run ([docs](docs/usage/WEBHOOK.md)).
- **Operations**: `/health` endpoint with readiness based on buffered events and push failures, and Prometheus metrics on `/metrics`.
- **Deployment**: Helm chart and kustomize base with production overlays. The chart requires `owl.endpoint` to be set explicitly.
- **Container image**: multi-stage `Dockerfile` producing a static binary on a distroless base, with license texts included. `make docker` builds it.

### Licensing

- Go code is licensed under GPL-3.0.
- eBPF programs in `pkg/ebpf/programs/` are dual-licensed under GPL-2.0-only or BSD-2-Clause.

[0.1.0]: https://github.com/cloudarmour-io/ElfOwl/releases/tag/v0.1.0
