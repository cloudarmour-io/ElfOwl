# elf-owl VM Cheatsheet

Quick reference for the Multipass VM workflow: VM setup, k3s, agent control, log inspection, test scripts, and Kubernetes filtering checks. To run on a Linux host without a VM, see [SETUP_LINUX.md](SETUP_LINUX.md).

Requires [Multipass](https://multipass.run/) on the host. Replace `elf-owl-dev` with your VM name if different.

## 1) Defaults and Paths

```text
VM name:                elf-owl-dev
VM project dir:         /home/ubuntu/work/owl-agent
Kubeconfig in VM:       /home/ubuntu/.kube/config
Agent log in VM:        /var/log/elf-owl/agent.log
Agent PID file in VM:   /var/run/elf-owl/agent.pid
```

## 2) Full Manual Validation Flow (2 Terminals)

### 2.1 Host: start agent in debug mode

```bash
scripts/setup-vm.sh --name elf-owl-dev --cpus 2 --memory 6G --disk 20G
scripts/setup-k8s-vm.sh --name elf-owl-dev --kubeconfig /home/ubuntu/.kube/config
scripts/build-ebpf-vm.sh --name elf-owl-dev --sync --pull


scripts/start-agent.sh --name elf-owl-dev --log-level debug --kubeconfig /home/ubuntu/.kube/config
```

### 2.2 Terminal A: VM shell + live event watch

```bash
multipass shell elf-owl-dev
```

```bash
sudo tail -F -n 150 /var/log/elf-owl/agent.log | grep --line-buffered -E 'process event sent|network event sent|dns event sent|file event sent|capability event sent'
```

### 2.3 Terminal B: VM shell + event triggers

```bash
multipass shell elf-owl-dev
```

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

## 3) Timestamped Live Event Streams (Inside VM)

`Ctrl + C` to stop any stream.

### Process only
```bash
sudo tail -F -n 200 /var/log/elf-owl/agent.log \
| awk '/process event sent/ { ts=$1; sub(/^.*process event sent[[:space:]]+/, "", $0); print ts "\t" $0; fflush(); }' \
| jq -Rr 'split("\t") as $p | ($p[0] // "-") as $ts | ($p[1] // "" | fromjson?) as $j | select($j) | "\($ts) PROCESS pid=\($j.pid // "-") uid=\($j.uid // "-") gid=\($j.gid // "-") file=\($j.filename // "-") cmd=\($j.command // "-")"'
```

### Network only
```bash
sudo tail -F -n 200 /var/log/elf-owl/agent.log \
| awk '/network event sent/ { ts=$1; sub(/^.*network event sent[[:space:]]+/, "", $0); print ts "\t" $0; fflush(); }' \
| jq -Rr 'split("\t") as $p | ($p[0] // "-") as $ts | ($p[1] // "" | fromjson?) as $j | select($j) | "\($ts) NETWORK pid=\($j.pid // "-") \($j.src // "-"):\($j.src_port // "-") -> \($j.dest // "-"):\($j.dest_port // "-") proto=\($j.protocol // "-")"'
```

### DNS only
```bash
sudo tail -F -n 200 /var/log/elf-owl/agent.log \
| awk '/dns event sent/ { ts=$1; sub(/^.*dns event sent[[:space:]]+/, "", $0); print ts "\t" $0; fflush(); }' \
| jq -Rr 'split("\t") as $p | ($p[0] // "-") as $ts | ($p[1] // "" | fromjson?) as $j | select($j) | "\($ts) DNS pid=\($j.pid // "-") domain=\($j.domain // "-") type=\($j.query_type // "-") rcode=\($j.response_code // "-") allowed=\($j.allowed // "-")"'
```

### File only
```bash
sudo tail -F -n 200 /var/log/elf-owl/agent.log \
| awk '/file event sent/ { ts=$1; sub(/^.*file event sent[[:space:]]+/, "", $0); print ts "\t" $0; fflush(); }' \
| jq -Rr 'split("\t") as $p | ($p[0] // "-") as $ts | ($p[1] // "" | fromjson?) as $j | select($j) | "\($ts) FILE pid=\($j.pid // "-") op=\($j.operation // "-") path=\($j.file // "-") flags=\($j.flags // "-")"'
```

### Capability only
```bash
sudo tail -F -n 200 /var/log/elf-owl/agent.log \
| awk '/capability event sent/ { ts=$1; sub(/^.*capability event sent[[:space:]]+/, "", $0); print ts "\t" $0; fflush(); }' \
| jq -Rr 'split("\t") as $p | ($p[0] // "-") as $ts | ($p[1] // "" | fromjson?) as $j | select($j) | "\($ts) CAP pid=\($j.pid // "-") cap=\($j.capability // "-") check=\($j.check_type // "-") syscall=\($j.syscall // "-")"'
```

## 4) Kubernetes Status (Inside VM Shell)

```bash
sudo systemctl is-active k3s
sudo systemctl status k3s --no-pager -l
sudo k3s kubectl get nodes -o wide
sudo k3s kubectl get ns
sudo k3s kubectl get pods -A -o wide
```

## 5) Script Usage and Help

### Show help for every script

```bash
for s in scripts/*.sh; do
  echo "===== $s ====="
  "$s" --help || true
  echo
done
```

### Script catalog

```text
scripts/setup-vm.sh
  Purpose: create/provision VM, install base deps + Go, sync repository into VM.
  Common:  scripts/setup-vm.sh --name elf-owl-dev --cpus 4 --memory 8G --disk 30G

scripts/start-vm.sh
  Purpose: start VM and verify source path exists.
  Common:  scripts/start-vm.sh --name elf-owl-dev

scripts/sync-vm-src.sh
  Purpose: sync local repo snapshot to VM project dir.
  Common:  scripts/sync-vm-src.sh --name elf-owl-dev

scripts/vm-exec.sh
  Purpose: run arbitrary command inside VM.
  Common:  scripts/vm-exec.sh --name elf-owl-dev --no-cd -- bash -lc 'uname -a'

scripts/setup-k8s-vm.sh
  Purpose: install/ensure k3s and place kubeconfig inside VM.
  Common:  scripts/setup-k8s-vm.sh --name elf-owl-dev --kubeconfig /home/ubuntu/.kube/config

scripts/build-ebpf-vm.sh
  Purpose: compile eBPF C programs in VM; optionally pull .o files to host.
  Common:  scripts/build-ebpf-vm.sh --name elf-owl-dev --sync --pull

scripts/test-ebpf-kernel.sh
  Purpose: run eBPF unit tests + root kernel integration event matrix.
  Common:  scripts/test-ebpf-kernel.sh --name elf-owl-dev --sync --pull

scripts/test-events.sh
  Purpose: run event-path tests (pkg/ebpf, rules integration, compliance event builders).
  Common:  scripts/test-events.sh --name elf-owl-dev --sync --kernel
  Extra:   add --full for go test ./...

scripts/start-agent.sh
  Purpose: build/start elf-owl inside VM; supports kubeconfig override.
  Common:  scripts/start-agent.sh --name elf-owl-dev --log-level debug --kubeconfig /home/ubuntu/.kube/config
  Common:  scripts/start-agent.sh --name elf-owl-dev --sync --rebuild --log-level debug --kubeconfig /home/ubuntu/.kube/config
  No-K8s:  scripts/start-agent.sh --name elf-owl-dev --sync --rebuild --log-level debug --no-k8s

scripts/stop-agent.sh
  Purpose: stop tracked and orphan elf-owl process in VM.
  Common:  scripts/stop-agent.sh --name elf-owl-dev

scripts/check-state.sh
  Purpose: process status, /health, key /metrics, and recent errors.
  Common:  scripts/check-state.sh --name elf-owl-dev

scripts/check-logs.sh
  Purpose: filtered log views by type.
  Common:  scripts/check-logs.sh --name elf-owl-dev --type startup --lines 120
  Types:   startup, monitors, events, violations, push, errors, all

scripts/event-summary.sh
  Purpose: count process/network/dns/file/capability events and violations from logs.
  Common:  scripts/event-summary.sh --name elf-owl-dev

scripts/check-event-values.sh
  Purpose: sample latest value-rich lines for each event type.
  Common:  scripts/check-event-values.sh --name elf-owl-dev --lines 10

scripts/generate-events.sh
  Purpose: trigger process/file/network/dns/capability activity in VM.
  Common:  scripts/generate-events.sh --name elf-owl-dev

scripts/test-live-events.sh
  Purpose: one-shot live flow (optional k8s setup, restart agent, generate/check events).
  Common:  scripts/test-live-events.sh --name elf-owl-dev --sync --rebuild --sample-lines 5
  No-K8s:  scripts/test-live-events.sh --name elf-owl-dev --sync --rebuild --sample-lines 5 --without-k8s
```

## 6) Daily Operations

```bash
# Stop agent, clear log, start clean in debug
scripts/stop-agent.sh --name elf-owl-dev || true
scripts/vm-exec.sh --name elf-owl-dev --no-cd -- bash -lc 'sudo truncate -s 0 /var/log/elf-owl/agent.log || true'
scripts/start-agent.sh --name elf-owl-dev --log-level debug --kubeconfig /home/ubuntu/.kube/config

# Quick state checks
scripts/check-state.sh --name elf-owl-dev
scripts/event-summary.sh --name elf-owl-dev
scripts/check-logs.sh --name elf-owl-dev --type events --lines 300
scripts/check-event-values.sh --name elf-owl-dev --lines 10

# Full reset, rebuild and event count in one go
scripts/stop-agent.sh --name elf-owl-dev && \
scripts/vm-exec.sh --name elf-owl-dev --no-cd -- bash -lc 'sudo truncate -s 0 /var/log/elf-owl/agent.log' && \
scripts/start-agent.sh --name elf-owl-dev --log-level debug --sync --rebuild && \
sleep 3 && scripts/event-summary.sh --name elf-owl-dev

# Save the agent log to the host
multipass exec elf-owl-dev -- sudo cat /var/log/elf-owl/agent.log > elf-owl-agent-$(date +%Y%m%d-%H%M%S).log
```

## 7) Kubernetes Filtering Checks

Verifies how `kubernetes_only` treats host versus pod events. Assumes the agent is running in the VM with debug logging and writing to `/var/log/elf-owl/agent.log`.

With `logging.level: debug`, the logger uses zap's plain-text development format, not JSON, so pipe through `grep`, not `jq fromjson`.

### Terminal A: watch filtering decisions

```bash
sudo tail -F -n0 /var/log/elf-owl/agent.log | grep --line-buffered -E \
  'file event sent|discarded host file event: no pod context|processing host file event \(kubernetes_only disabled\)|discarded file event: K8s lookup failed and kubernetes_only=true'
```

Metrics snapshot (take one before and after each test):

```bash
curl -s http://127.0.0.1:9090/metrics | grep -E \
  'elf_owl_(events_processed_total|host_events_discarded_total|k8s_lookup_failed_discards_total|enrichment_errors_total)'
```

### Terminal B: trigger events

**A) Host file event**

```bash
echo "k8-filter-host-$(date +%s)" > /tmp/owl-host.txt
cat /tmp/owl-host.txt > /dev/null
chmod 600 /tmp/owl-host.txt
rm -f /tmp/owl-host.txt
```

- `kubernetes_only=true` → `file event sent`, then `discarded host file event: no pod context`
- `kubernetes_only=false` → `file event sent`, then `processing host file event (kubernetes_only disabled)`

**B) Pod file event**

```bash
sudo k3s kubectl run owl-filter-test --image=busybox:1.36 --restart=Never --command -- sh -c 'sleep 600'
sudo k3s kubectl wait --for=condition=Ready pod/owl-filter-test --timeout=90s
sudo k3s kubectl exec owl-filter-test -- sh -c 'echo pod-test > /tmp/p && cat /tmp/p > /dev/null && rm -f /tmp/p'
sudo k3s kubectl delete pod owl-filter-test --force --grace-period=0
```

Expected: `file event sent` and no host-discard line for that event.

**C) Fail-closed on Kubernetes API errors (`kubernetes_only=true`)**

```bash
sudo systemctl stop k3s
echo "k8-down-test" > /tmp/owl-k8s-down.txt
rm -f /tmp/owl-k8s-down.txt
sudo systemctl start k3s
```

Expected: `discarded file event: K8s lookup failed and kubernetes_only=true`, and both `elf_owl_k8s_lookup_failed_discards_total` and `elf_owl_enrichment_errors_total` increase.

### Switch `kubernetes_only` inside the VM

```bash
# set OWL_KUBERNETES_ONLY=false or true
sudo pkill -x elf-owl || true
sudo bash -lc 'cd /home/ubuntu/work/owl-agent && env KUBECONFIG=/home/ubuntu/.kube/config OWL_K8S_IN_CLUSTER=false OWL_LOG_LEVEL=debug OWL_KUBERNETES_ONLY=false nohup ./elf-owl > /var/log/elf-owl/agent.log 2>&1 < /dev/null & echo $! > /var/run/elf-owl/agent.pid'
```

### Filtering tips

- Nothing appears? Confirm the agent was started with `OWL_LOG_LEVEL=debug` and that you're tailing the log in the same VM.
- Use the write/chmod/unlink triggers above. File hooks are `openat`, `write`, `pwrite64`, `chmod`, `fchmodat`, and `unlinkat` (no `openat2`), so a plain `cat /etc/passwd` may not show up.

## 8) Troubleshooting

### Agent won't start

```bash
scripts/check-logs.sh --name elf-owl-dev --type startup --lines 120
multipass exec elf-owl-dev -- ls -lah /home/ubuntu/work/owl-agent/elf-owl     # binary built?

# Rebuild and run in the foreground to see errors directly
scripts/vm-exec.sh --name elf-owl-dev -- bash -lc 'go build -o elf-owl ./cmd/elf-owl && sudo ./elf-owl'
```

### No events captured

```bash
multipass exec elf-owl-dev -- sudo bpftool prog list | head -20    # programs loaded?
multipass exec elf-owl-dev -- ls /sys/kernel/btf/vmlinux           # kernel BTF present?
multipass exec elf-owl-dev -- pgrep -a elf-owl                     # agent running?
multipass exec elf-owl-dev -- sudo systemctl status k3s --no-pager # k3s up (Kubernetes mode)?
```

### VM slow or unresponsive

```bash
multipass info elf-owl-dev
multipass exec elf-owl-dev -- bash -lc 'uptime; free -h; df -h'
multipass restart elf-owl-dev
```

## 9) VM Lifecycle

```sh
multipass list                     # list VMs
multipass start elf-owl-dev        # start a stopped VM
multipass stop elf-owl-dev         # stop a VM
multipass delete elf-owl-dev       # delete a VM
multipass purge                    # permanently remove deleted VMs

# Delete all VMs at once
multipass delete --all
multipass purge
```
