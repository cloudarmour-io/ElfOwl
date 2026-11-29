# VM Test Helper Scripts

Helpers for building and testing elf-owl inside a disposable [Multipass](https://multipass.run/) Ubuntu VM, so eBPF programs never load into your workstation's kernel. To run directly on a Linux host instead, see [docs/runbooks/SETUP_LINUX.md](../docs/runbooks/SETUP_LINUX.md).

## Prerequisites

**On the host**

- Linux with [Multipass](https://multipass.run/) installed (`multipass version`)
- `bash`, `tar`, and this repository checked out
- Enough free resources for the VM (defaults: 4 CPUs, 8 GB RAM, 30 GB disk)

**In the VM**: nothing to prepare. `setup-vm.sh` installs everything it needs (clang/llvm, libbpf, Go, jq, dnsutils, …) and `setup-k8s-vm.sh` installs k3s. The VM image is Ubuntu 24.04 by default and Go is installed as the `linux-amd64` build.

> **Go version:** `setup-vm.sh` defaults to Go `1.23.0`, but `go.mod` requires a newer release. Pass `--go-version` with the version from `go.mod`, for example `scripts/setup-vm.sh --go-version 1.25.0`.

## Defaults and overrides

Every script accepts `--help`. Defaults can be changed with flags; there are no environment-variable overrides.

| Setting | Default | Override |
|---------|---------|----------|
| VM name | `elf-owl-dev` | `--name` (all VM scripts) |
| Project directory in the VM | `/home/ubuntu/work/owl-agent` | `--project-dir` (`setup-vm`, `start-vm`, `sync-vm-src`, `vm-exec`, `build-ebpf-vm`, `start-agent`, `test-ebpf-kernel`, `test-events`) |
| VM resources | 4 CPUs, `8G` RAM, `30G` disk, image `24.04` | `--cpus`, `--memory`, `--disk`, `--image` (`setup-vm`) |
| Go version installed in the VM | `1.23.0` | `--go-version` (`setup-vm`) |
| Kubeconfig written in the VM | `/home/ubuntu/.kube/config` | `--kubeconfig` (`setup-k8s-vm`, `start-agent`, `test-live-events`) |
| Agent log / PID file in the VM | `/var/log/elf-owl/agent.log`, `/var/run/elf-owl/agent.pid` | Fixed |
| Agent log level | `info` | `--log-level` (`start-agent`, `test-live-events`) |

If you change `--name` or `--project-dir`, pass the same values to every script you run against that VM.

`sync-vm-src.sh` packs the repository into a temporary `.owl-agent-src.tgz` in the project root (ignored by git) and copies it into the VM with `multipass transfer`. Use `--keep-archive` to keep it for debugging.

## Recommended Flow

1. `scripts/setup-vm.sh --go-version 1.25.0`
2. `scripts/start-vm.sh`
3. `scripts/setup-k8s-vm.sh` (skip for no-Kubernetes testing)
4. `scripts/test-ebpf-kernel.sh --sync --pull`
5. `scripts/test-events.sh --sync --kernel`
6. Live pipeline check: `scripts/test-live-events.sh --sync --rebuild`
7. `scripts/check-state.sh`
8. `scripts/check-logs.sh --type startup`

## Scripts

- `setup-vm.sh`: create/provision VM, install base packages + Go, sync source into VM.
- `setup-k8s-vm.sh`: install/ensure `k3s` API server in VM and write kubeconfig at `/home/ubuntu/.kube/config` by default.
- `sync-vm-src.sh`: copy current repo snapshot into VM project directory.
- `start-vm.sh`: start VM and confirm source availability.
- `vm-exec.sh`: execute arbitrary command in VM (defaults to project dir; `--no-cd` to skip).
- `build-ebpf-vm.sh`: compile all `pkg/ebpf/programs/*.c` inside VM and validate ELF artifacts (`--pull` copies them back locally).
- `generate-vmlinux.sh`: generate `pkg/ebpf/programs/vmlinux.h` from kernel BTF (CO-RE builds). Runs on the machine you call it on, not in the VM (`--btf`, `--out`, `--sudo`).
- `test-ebpf-kernel.sh`: run VM unit tests + root kernel integration tests for process/network/file/capability/DNS event capture, with pass/fail matrix.
- `test-events.sh`: run event-path tests (`pkg/ebpf`, `pkg/rules` integration, and Kubernetes compliance event builders in `pkg/agent`) and print a pass/fail matrix (`--kernel` also runs root kernel eBPF integration checks; `--full` runs `go test ./...`).
- `start-agent.sh`: build/start agent in VM and fail fast with logs if startup fails (`--sync`, `--rebuild`, `--no-k8s`, `--enable-webhook --webhook-url <url>`).
- `stop-agent.sh`: stop running agent process.
- `generate-events.sh`: trigger concrete process/network/dns/file/capability/TLS activity in VM for live log validation (targets configurable with `--dns-domain`, `--network-ip`, `--network-port`, `--file-path`, `--cap-mount`, `--tls-host`).
- `check-event-values.sh`: print per-event counts and latest event lines with captured values from agent log.
- `test-live-events.sh`: one-shot live test (`setup-k8s` optional, restart agent, generate events, show state/summary/value samples); supports `--without-k8s` for monitor-only mode.
- `check-state.sh`: process state + health + metrics + recent errors.
- `check-logs.sh`: filtered logs by category (`--type startup|monitors|events|violations|push|errors|all`).
- `event-summary.sh`: count event/violation log lines (use debug level for event-sent counts).

## Important Notes

- Kubernetes mode: use `scripts/setup-k8s-vm.sh` and run `start-agent.sh --kubeconfig /home/ubuntu/.kube/config`.
- No-K8s mode: run `start-agent.sh --no-k8s` (disables Kubernetes client and pod metadata enrichment).
- `test-events.sh --kernel` is the primary automated eBPF verification path.
- `test-live-events.sh` is the quickest way to validate live event capture and inspect actual values in logs.
- For day-to-day commands (log streams, Kubernetes filtering checks, troubleshooting), see [docs/runbooks/CHEATSHEET.md](../docs/runbooks/CHEATSHEET.md).
