# AGENTS.md

Guidance for AI coding agents working in this repository. Human contributors should read [CONTRIBUTING.md](CONTRIBUTING.md); everything there applies here too.

## Project

elf-owl is a read-only, push-only Kubernetes compliance agent. Pipeline: eBPF events → Kubernetes enrichment → CIS rule matching → signed and encrypted evidence → buffered push to an API and/or webhook. The agent never enforces or blocks anything.

## Layout

| Path | Purpose |
|------|---------|
| `cmd/elf-owl/main.go` | Entry point |
| `pkg/agent/` | Orchestration, config, compliance watcher, webhook pusher |
| `pkg/ebpf/` | cilium/ebpf loaders and monitors; C sources in `pkg/ebpf/programs/` |
| `pkg/enrichment/` | Adds pod, container and RBAC context to events |
| `pkg/kubernetes/` | Kubernetes API client and informer-backed caches |
| `pkg/rules/` | Rule engine, YAML loader, built-in fallback rules |
| `pkg/evidence/` | HMAC signing, AES-GCM encryption, durable buffer |
| `pkg/api/` | Evidence push client |
| `pkg/ja3/` | TLS ClientHello / JA3 parsing |
| `config/rules/cis-controls.yaml` | Canonical CIS rules (mirrored in `deploy/helm/files/`) |
| `deploy/helm/`, `deploy/kustomize/` | Deployment manifests |
| `docs/architecture/` | Per-file design notes |

## Commands

```bash
go build ./...
go vet ./...
go test -race ./...
gofmt -l .                      # must print nothing for files you touched
make ebpf                       # needs clang, bpftool, kernel BTF
```

Root-only kernel tests: `sudo ELFOWL_EBPF_INTEGRATION=1 go test -tags integration ./pkg/ebpf/...` (needs `make ebpf` first; they skip otherwise).

## Rules

- Read the surrounding code before editing. For non-trivial changes, outline the plan first.
- Keep changes minimal; don't add features or refactors beyond the request.
- Add an `ANCHOR` comment (format in CONTRIBUTING.md) to new functions and non-obvious fixes.
- Use the `zap` logger and handle every error. Failures in Kubernetes lookups or a single monitor must not crash the agent.
- When changing a rule, edit `config/rules/cis-controls.yaml` and `deploy/helm/files/cis-controls.yaml` identically.
- Treat `pkg/evidence/`, `pkg/api/` TLS handling, and RBAC/permission logic as security-sensitive. Cover edge cases with tests.
- Use Conventional Commit types (`feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `style`, `chore`, `ci`).
- Don't commit build outputs (`elf-owl`, `pkg/ebpf/programs/bin/*.o`, `vmlinux.h`).
