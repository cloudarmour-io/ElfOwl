# Contributing to elf-owl

Thanks for your interest in elf-owl, a read-only Kubernetes compliance agent that maps eBPF runtime events to CIS Kubernetes controls. This guide covers how to build, test, and submit changes.

## Ways to contribute

- **Bug reports and feature requests**: open a GitHub issue with steps to reproduce, the kernel version (`uname -r`), the Kubernetes version, and relevant agent logs.
- **New or improved CIS rules**: see [Adding a CIS rule](#adding-a-cis-rule).
- **Code, docs, and tests**: pick an open issue or propose a change in a new issue before starting large work.

**Security issues:** please do **not** open a public issue. Report them privately through GitHub's *Report a vulnerability* button on the repository's Security tab.

## Development setup

Requirements:

- Linux with kernel BTF (`/sys/kernel/btf/vmlinux` must exist)
- Go (version in [`go.mod`](go.mod))
- `clang`, `llvm`, `bpftool`, and libbpf headers to build the eBPF programs
- Optional: a Kubernetes cluster (kind, k3s) for metadata enrichment; [Multipass](https://multipass.run/) for the VM scripts in [`scripts/`](scripts/README.md)

Full host setup for Ubuntu/Debian and Fedora is in [`docs/runbooks/SETUP_LINUX.md`](docs/runbooks/SETUP_LINUX.md).

## Build

```bash
make ebpf     # compile pkg/ebpf/programs/*.c into pkg/ebpf/programs/bin/*.o
make build    # build ./elf-owl with version info
```

The eBPF objects are embedded into the binary with `go:embed`. `go build` succeeds without them, but the agent fails at startup when it tries to load a monitor, so run `make ebpf` before running the agent.

## Test

```bash
go vet ./...
go test -race ./...
```

Kernel-level eBPF loader tests need root and are behind a build tag:

```bash
sudo ELFOWL_EBPF_INTEGRATION=1 go test -tags integration ./pkg/ebpf/...
```

The VM-based end-to-end suite is documented in the README under *Testing*.

All of `go vet`, `gofmt -l .` (no output), and `go test -race ./...` should pass before you open a pull request.

## Code conventions

- Format with `gofmt`. Keep functions focused and testable.
- Log with the structured `zap` logger from `pkg/logger`, not `fmt` or `log`.
- Handle errors explicitly. The agent must keep running when Kubernetes lookups or a single monitor fail.
- Add tests next to the code you change (`*_test.go` in the same package).
- Keep changes minimal and targeted. Don't mix refactoring with behavior changes in one pull request.

### ANCHOR comments

Non-obvious code in elf-owl carries an `ANCHOR` comment explaining *why* it is written that way. Add one for new functions, bug fixes, security-sensitive code, concurrency, and integration points:

```go
// ANCHOR: <what this does> - <Fix|Feature|Perf>: <short reason> - <Mon DD, YYYY>
// One or two lines on the approach and why it was chosen.
```

Reference public issue numbers (`#123`) where relevant. Skip anchors for self-explanatory code.

## Adding a CIS rule

1. Add the rule to [`config/rules/cis-controls.yaml`](config/rules/cis-controls.yaml) with a `controlID`, `title`, `severity`, `eventTypes`, and `conditions`.
2. Copy the same change to [`deploy/helm/files/cis-controls.yaml`](deploy/helm/files/cis-controls.yaml). The two files must stay identical.
3. If the rule needs a field the engine doesn't extract yet, add it in `pkg/rules/engine.go` (and enrichment in `pkg/enrichment` if needed).
4. Add a test in `pkg/rules/` and remediation guidance in [`docs/compliance/remediation.md`](docs/compliance/remediation.md).

## Commits and pull requests

Use [Conventional Commits](https://www.conventionalcommits.org/):

| Type | Use for |
|------|---------|
| `feat` | new functionality |
| `fix` | bug fixes |
| `perf` | performance improvements |
| `refactor` | code changes with no behavior change |
| `test` | adding or updating tests |
| `docs` | documentation only |
| `style` | formatting only |
| `chore` | maintenance, dependencies |
| `ci` | CI/CD configuration |

Subject line: imperative mood, 50 characters or fewer, for example `fix: correct NetworkPolicy selector matching`. Use the body to explain *why*, and reference issues with `Fixes #123`.

For pull requests:

1. Fork the repository and branch from `main`.
2. Keep each pull request to one logical change.
3. Describe what changed, why, and how you tested it.
4. Make sure CI passes and respond to review feedback.

## License

By contributing, you agree that your contributions are licensed under the project's [LICENSE](LICENSE) (GPL-3.0). Contributions to the eBPF programs in `pkg/ebpf/programs/` are licensed under `GPL-2.0-only OR BSD-2-Clause`; keep the `SPDX-License-Identifier` header at the top of those files and use `SEC("license") = "Dual BSD/GPL"` in new programs. See the License section of the README.
