# Security Policy

elf-owl runs with elevated privileges on every node: it loads eBPF programs into the kernel and reads cluster metadata. We take vulnerabilities in it seriously and appreciate responsible reports.

## Supported versions

elf-owl is pre-1.0. Only the latest release receives security fixes.

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion.**

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please include:

- the affected version or commit
- how elf-owl was deployed (Helm, kustomize, host install) and the kernel version (`uname -r`)
- steps to reproduce, or a proof of concept
- the impact you think it has

## What to expect

- We aim to acknowledge your report within **7 days**.
- We'll keep you updated as we investigate, and tell you whether we accept the report.
- Please give us reasonable time to release a fix before disclosing publicly. We'll coordinate the disclosure date with you and credit you in the advisory unless you prefer otherwise.

## Scope

In scope:

- the agent (`cmd/`, `pkg/`) and its eBPF programs
- evidence signing, encryption and transport (API push and webhook)
- the Helm chart, kustomize manifests and container image in this repository

Out of scope: vulnerabilities in third-party dependencies that are already publicly known (report those upstream), and findings that need an attacker to already have root on the node.
