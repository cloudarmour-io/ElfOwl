# elf-owl

A read-only Kubernetes compliance agent. elf-owl watches runtime activity with eBPF, enriches it with Kubernetes context, and reports CIS Kubernetes v1.8 control violations. It never enforces or blocks anything and accepts no inbound commands.

> **Status:** early development, v0.1.0. Configuration and APIs may change before 1.0.

## What it does

- **eBPF monitors** for process, network, DNS, file, capability and TLS events, including JA3 fingerprints of outbound TLS.
- **Kubernetes enrichment** with pod, container and RBAC context. It can also run on hosts without Kubernetes.
- **CIS rule engine** mapping events to CIS Kubernetes controls ([`config/rules/cis-controls.yaml`](config/rules/cis-controls.yaml)).
- **Signed and encrypted evidence** (HMAC-SHA256, AES-256-GCM), pushed to an API and/or a [webhook](docs/usage/WEBHOOK.md) you run.

## Requirements

Linux with kernel BTF (5.8+), and root or the equivalent capabilities to load eBPF programs. Building needs Go, `clang` and `bpftool`; see [`SETUP_LINUX.md`](docs/runbooks/SETUP_LINUX.md).

## Quick start

**Run on a Linux host, without Kubernetes:**

```bash
make ebpf && make build
sudo OWL_K8S_IN_CLUSTER=false OWL_KUBERNETES_METADATA=false OWL_KUBERNETES_ONLY=false ./elf-owl
curl -s http://127.0.0.1:9091/health
```

**Deploy to a cluster with Helm:**

```bash
make docker   # builds elf-owl:0.1.0; push it to a registry your nodes can pull from
helm upgrade --install elf-owl ./deploy/helm \
  --namespace elf-owl-system --create-namespace \
  --set clusterID=my-cluster \
  --set owl.endpoint=https://<your-owl-api-endpoint> \
  --set secrets.create=true \
  --set secrets.apiToken=<your-api-token> \
  --set secrets.signingKey="$(openssl rand -base64 32)" \
  --set secrets.encryptionKey="$(openssl rand -base64 32)"
```

Health is served on `:9091/health` and Prometheus metrics on `:9090/metrics`.

## Documentation

| Topic | Where |
|---|---|
| Host setup, configuration and environment variables | [docs/runbooks/SETUP_LINUX.md](docs/runbooks/SETUP_LINUX.md) |
| Devuan installation with OpenRC and troubleshooting | [docs/runbooks/DEVUAN_OPENRC.md](docs/runbooks/DEVUAN_OPENRC.md) |
| Installing with Helm or kustomize | [docs/installation/INSTALLATION.md](docs/installation/INSTALLATION.md) |
| Usage and configuration guide | [docs/usage/USAGE.md](docs/usage/USAGE.md) |
| Outbound webhook | [docs/usage/WEBHOOK.md](docs/usage/WEBHOOK.md) |
| CIS controls and remediation | [docs/compliance/](docs/compliance/remediation.md) |
| Development in a Multipass VM | [scripts/README.md](scripts/README.md), [docs/runbooks/CHEATSHEET.md](docs/runbooks/CHEATSHEET.md) |
| Code architecture | [docs/architecture/](docs/architecture/README.md) |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately through the repository's Security tab, not in public issues.

## License

Go code: [GPL-3.0](LICENSE). eBPF programs in [`pkg/ebpf/programs/`](pkg/ebpf/programs/): [GPL-2.0-only](LICENSES/GPL-2.0-only.txt) or [BSD-2-Clause](LICENSES/BSD-2-Clause.txt), at your option.
