# elf-owl Linux Setup (Bare Metal, No VM)

This guide builds and runs `elf-owl` directly on a Linux host, with no Multipass VM or container. Kubernetes is optional. For the Multipass VM workflow, see [CHEATSHEET.md](CHEATSHEET.md).

## 1) Requirements

| Item | Minimum |
|------|---------|
| Kernel | 5.8+ with BTF (CO-RE); 6.1+ recommended |
| Access | `sudo` / root (loading eBPF programs needs privileges) |
| RAM / disk | 512 MB free / 2 GB free |
| Network | Needed for Go modules, packages, and optional k3s |

Tested on Debian 12 (Bookworm) and Ubuntu; Fedora package names are listed below.

Check the kernel and BTF:

```bash
uname -r
ls -l /sys/kernel/btf/vmlinux     # must exist
```

### If `/sys/kernel/btf/vmlinux` is missing

```bash
grep CONFIG_DEBUG_INFO_BTF /boot/config-$(uname -r)    # needs CONFIG_DEBUG_INFO_BTF=y
```

Without kernel BTF, CO-RE programs cannot load. Upgrade to a distribution kernel that has BTF enabled (on Debian: `sudo apt-get install -y linux-image-amd64 && sudo reboot`).

## 2) Install dependencies

### Debian / Ubuntu

```bash
sudo apt-get update
sudo apt-get install -y \
  git curl ca-certificates build-essential make \
  gcc clang llvm lld libbpf-dev linux-libc-dev linux-headers-$(uname -r) \
  bpftool jq dnsutils python3
```

On some Debian releases `bpftool` is provided by `linux-perf`; install that if `bpftool` is not found.

### Fedora / RHEL / CentOS Stream

```bash
sudo dnf install -y \
  git curl ca-certificates make gcc clang llvm jq \
  libbpf-devel kernel-headers bpftool bind-utils python3
```

## 3) Install Go

Use the Go version required by [`go.mod`](../../go.mod) (currently 1.25). Distribution packages are often older, so install from go.dev:

```bash
GO_VERSION=1.25.0
cd /tmp
curl -fsSLO "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf "go${GO_VERSION}.linux-amd64.tar.gz"
rm -f "go${GO_VERSION}.linux-amd64.tar.gz"
echo 'export PATH=/usr/local/go/bin:$PATH' >> ~/.bashrc
export PATH=/usr/local/go/bin:$PATH
go version
```

## 4) Clone and build

```bash
git clone https://github.com/cloudarmour-io/ElfOwl.git elf-owl
cd elf-owl

make ebpf      # compiles pkg/ebpf/programs/*.c to bin/*.o (generates vmlinux.h from kernel BTF)
make build     # builds ./elf-owl with the eBPF objects embedded
```

Build the eBPF objects first. The Go build succeeds without them, but the agent fails at startup when it tries to load the monitors. To regenerate `vmlinux.h` on its own, run `scripts/generate-vmlinux.sh`.

## 5) Configuration

There is no `--config` flag. The agent loads the **first** file it finds:

1. `./config/elf-owl.yaml` (relative to the working directory)
2. `/etc/elf-owl/elf-owl.yaml`
3. `$HOME/.config/elf-owl/elf-owl.yaml`

When you run from the repository root, `./config/elf-owl.yaml` always wins. Its defaults assume Kubernetes (`kubernetes_metadata: true`, `kubernetes_only: true`). Edit that file, or override settings with environment variables:

| Env var | Overrides |
|---------|-----------|
| `OWL_CLUSTER_ID` | `agent.cluster_id` |
| `OWL_NODE_NAME` | `agent.node_name` |
| `OWL_LOG_LEVEL` | `agent.logging.level` |
| `OWL_K8S_IN_CLUSTER` | `agent.kubernetes.in_cluster` |
| `OWL_KUBERNETES_METADATA` | `agent.enrichment.kubernetes_metadata` |
| `OWL_KUBERNETES_ONLY` | `agent.enrichment.kubernetes_only` |
| `OWL_API_ENDPOINT` | `agent.owl_api.endpoint` |
| `OWL_JWT_TOKEN` | API token (inline, instead of the token file) |
| `OWL_WEBHOOK_ENABLED` | `agent.webhook.enabled` |
| `OWL_WEBHOOK_TARGET_URL` | `agent.webhook.target_url` |
| `ELF_OWL_SIGNING_KEY` | HMAC-SHA256 evidence signing key |
| `ELF_OWL_ENCRYPTION_KEY` | AES-256-GCM evidence encryption key |

For a host without Kubernetes, set **both** `kubernetes_metadata` and `kubernetes_only` to `false`. `kubernetes_only=true` without metadata would discard every event, so the agent refuses to start with that combination.

### Evidence keys (optional for local testing)

The signing and encryption keys are standard base64 of 32 random bytes:

```bash
openssl rand -base64 32     # correct: 44 chars, decodes to 32 bytes
# not: openssl rand -hex 32 (decodes to the wrong length)
```

The agent reads each key from its env var, then from `/var/run/secrets/elf-owl-signing-key` and `/var/run/secrets/elf-owl-encryption-key`. If neither is set, it generates a temporary key and logs a warning. That is fine for testing, but evidence won't verify across restarts.

To persist keys:

```bash
sudo mkdir -p /var/run/secrets
openssl rand -base64 32 | sudo tee /var/run/secrets/elf-owl-signing-key >/dev/null
openssl rand -base64 32 | sudo tee /var/run/secrets/elf-owl-encryption-key >/dev/null
sudo chmod 600 /var/run/secrets/elf-owl-*-key
```

The API token (`/var/run/secrets/owl-jwt-token` or `OWL_JWT_TOKEN`) is only needed when pushing to an API; without it the agent logs a warning and keeps running.

## 6) Kubernetes mode (optional)

Skip this section for host-only monitoring. With an existing cluster, point `KUBECONFIG` at it and go to step 7. For a local single-node test cluster, use k3s:

```bash
curl -sfL https://get.k3s.io | sh -
sudo systemctl enable --now k3s
sudo k3s kubectl get nodes -o wide

mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
sudo chown "$USER:$USER" ~/.kube/config
chmod 600 ~/.kube/config
```

Optional test workload:

```bash
kubectl create ns owl-test || true
kubectl -n owl-test run owl-test-nginx --image=nginx:stable --restart=Always || true
kubectl -n owl-test get pods -o wide
```

Clean up afterwards:

```bash
kubectl delete ns owl-test --ignore-not-found=true
sudo /usr/local/bin/k3s-uninstall.sh || true
```

## 7) Run the agent

Prepare log and PID directories:

```bash
sudo mkdir -p /var/log/elf-owl /var/run/elf-owl
sudo truncate -s 0 /var/log/elf-owl/agent.log
```

**Host-only (no Kubernetes):** run from the repository root:

```bash
sudo env \
  OWL_CLUSTER_ID=local-test \
  OWL_K8S_IN_CLUSTER=false \
  OWL_KUBERNETES_METADATA=false \
  OWL_KUBERNETES_ONLY=false \
  OWL_LOG_LEVEL=debug \
  nohup ./elf-owl >/var/log/elf-owl/agent.log 2>&1 < /dev/null &
echo $! | sudo tee /var/run/elf-owl/agent.pid
```

**Kubernetes mode (out-of-cluster):**

```bash
sudo env \
  KUBECONFIG="$HOME/.kube/config" \
  OWL_K8S_IN_CLUSTER=false \
  OWL_LOG_LEVEL=debug \
  nohup ./elf-owl >/var/log/elf-owl/agent.log 2>&1 < /dev/null &
echo $! | sudo tee /var/run/elf-owl/agent.pid
```

Set `OWL_KUBERNETES_ONLY=false` as well to also process host (non-pod) events.

To pass keys stored in root-only files, read them inside the root shell. `sudo VAR="$(cat file)"` runs `cat` as your user and fails:

```bash
sudo bash -c '
  ELF_OWL_SIGNING_KEY=$(cat /var/run/secrets/elf-owl-signing-key) \
  ELF_OWL_ENCRYPTION_KEY=$(cat /var/run/secrets/elf-owl-encryption-key) \
  ./elf-owl
'
```

## 8) Validate

```bash
curl -sf http://127.0.0.1:9091/health
curl -sf http://127.0.0.1:9090/metrics | grep '^elf_owl_' | head
sudo tail -n 120 /var/log/elf-owl/agent.log
```

Trigger each event type:

```bash
# process
/bin/sh -lc 'echo process-test >/dev/null'
/usr/bin/id >/dev/null

# file
echo "file-test-$(date +%s)" > /tmp/elf-owl-test.txt
cat /tmp/elf-owl-test.txt >/dev/null

# network
timeout 3 bash -lc 'cat </dev/null >/dev/tcp/1.1.1.1/80' || true

# dns
python3 - <<'PY'
import socket, struct, random
tid=random.randint(0,65535)
hdr=struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
q=b"\x07example\x03com\x00"+struct.pack("!HH",1,1)
sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
sock.sendto(hdr+q, ("127.0.0.1",53))
sock.close()
PY

# capability
sudo mkdir -p /tmp/elf-owl-cap-test
sudo mount -t tmpfs tmpfs /tmp/elf-owl-cap-test || true
sudo umount /tmp/elf-owl-cap-test || true
sudo rmdir /tmp/elf-owl-cap-test || true
```

Watch them arrive:

```bash
sudo tail -F -n 200 /var/log/elf-owl/agent.log \
| grep --line-buffered -E 'process event sent|network event sent|dns event sent|file event sent|capability event sent'
```

## 9) Stop the agent

```bash
if sudo test -f /var/run/elf-owl/agent.pid; then
  sudo kill "$(sudo cat /var/run/elf-owl/agent.pid)" || true
  sudo rm -f /var/run/elf-owl/agent.pid
fi
sudo pkill -x elf-owl || true
```

## 10) Run as a systemd service (optional)

Install the binary and a config file. `/etc/elf-owl/elf-owl.yaml` is used because the service doesn't run from the repo:

```bash
sudo mkdir -p /opt/elf-owl /etc/elf-owl
sudo install -m 0755 elf-owl /opt/elf-owl/elf-owl
sudo cp config/elf-owl.yaml /etc/elf-owl/elf-owl.yaml    # then edit for this host

sudo bash -c 'umask 077; cat > /etc/elf-owl/secrets.env' <<EOF
ELF_OWL_SIGNING_KEY=$(openssl rand -base64 32)
ELF_OWL_ENCRYPTION_KEY=$(openssl rand -base64 32)
EOF
```

Create `/etc/systemd/system/elf-owl.service`:

```ini
[Unit]
Description=elf-owl compliance agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/elf-owl
ExecStart=/opt/elf-owl/elf-owl
EnvironmentFile=-/etc/elf-owl/secrets.env
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=elf-owl
# Same capabilities as the Helm DaemonSet, plus the split BPF capabilities on newer kernels
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE CAP_BPF CAP_PERFMON
AmbientCapabilities=CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_SYS_PTRACE CAP_BPF CAP_PERFMON

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now elf-owl
sudo systemctl status elf-owl
sudo journalctl -u elf-owl -f
```

## 11) TLS-only profile

To test the TLS path without load from the other monitors, use the bundled profile, which disables every monitor except TLS:

```bash
cp config/elf-owl.tls-only.yaml config/elf-owl.yaml
make ebpf && make build
sudo OWL_K8S_IN_CLUSTER=false OWL_KUBERNETES_METADATA=false OWL_KUBERNETES_ONLY=false ./elf-owl
```

## 12) Troubleshooting

**eBPF programs fail to load**

```bash
ls /sys/kernel/btf/vmlinux        # BTF present?
uname -r                          # 5.8+?
sudo bpftool prog list | head     # can root load/list programs?
sudo dmesg | grep -i bpf | tail   # lockdown / LSM denials
```

Make sure you ran `make ebpf` before `make build`, and that the agent runs as root.

**Config error: `kubernetes_metadata=false with kubernetes_only=true will discard all events`**

Set `kubernetes_only=false` (or `OWL_KUBERNETES_ONLY=false`) whenever Kubernetes metadata is disabled.

**Kubernetes errors at startup**

- Confirm the `KUBECONFIG` path exists and is readable by root.
- Set `OWL_K8S_IN_CLUSTER=false` when running outside a cluster.
- Check the API server: `sudo systemctl is-active k3s`.

**Port 9090 / 9091 already in use**

```bash
ss -tlnp | grep -E ':9090|:9091'
```

Change `metrics.listen_address` / `health.listen_address` in the config.

**TLS events not appearing**

- Check that `ebpf.tls.enabled` is `true` (the default).
- Run with `OWL_LOG_LEVEL=debug` and look for `tls event read` or `tls ja3 parsed`.
- TLS capture needs outbound HTTPS traffic, for example `curl -sk https://example.com`.
- If `tls.o` is missing, rebuild the eBPF programs with `make ebpf`.

**High memory or lost events**

Lower or raise `buffer_size` per monitor under `agent.ebpf.*` in the config.

`/var/log/elf-owl/agent.log` (or `journalctl -u elf-owl`) is the primary source of truth when debugging locally.
