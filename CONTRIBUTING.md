# Contributing to elf-owl

Bug reports, CIS rule improvements and pull requests are welcome. For large changes, open an issue first.

**Security issues:** don't open a public issue. Use *Report a vulnerability* on the repository's Security tab.

## Setup

You need Linux with kernel BTF, Go (version in [`go.mod`](go.mod)), and `clang`, `bpftool` and libbpf headers. Full host setup: [`docs/runbooks/SETUP_LINUX.md`](docs/runbooks/SETUP_LINUX.md).

```bash
make ebpf            # compile the eBPF programs (needed before running the agent)
make build           # build ./elf-owl
go test -race ./...  # run tests
```

Before opening a pull request, `go vet ./...`, `gofmt -l .` (no output) and `go test -race ./...` must pass.

## Conventions

- Log with the `zap` logger and handle every error. A failed Kubernetes lookup or monitor must not crash the agent.
- Add tests next to the code you change.
- Explain non-obvious code with an `ANCHOR` comment:
  ```go
  // ANCHOR: <what this does> - <Fix|Feature|Perf>: <short reason> - <Mon DD, YYYY>
  ```
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, …) and keep each pull request to one logical change.

## Adding a CIS rule

Add it to [`config/rules/cis-controls.yaml`](config/rules/cis-controls.yaml) and make the identical change in [`deploy/helm/files/cis-controls.yaml`](deploy/helm/files/cis-controls.yaml). Add a test in `pkg/rules/` and remediation guidance in [`docs/compliance/remediation.md`](docs/compliance/remediation.md).

## License

Contributions are licensed under [GPL-3.0](LICENSE), except the eBPF programs in `pkg/ebpf/programs/`, which are `GPL-2.0-only OR BSD-2-Clause`. Keep their `SPDX-License-Identifier` header and use `SEC("license") = "Dual BSD/GPL"` in new programs.
