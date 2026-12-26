# LAB-DAI-000 — Raspberry Pi agent orchestration baseline

Date: 2026-12-25. Status: functional baseline completed; maintenance and formal evaluation remain open.

## Objective and observed evidence

Deploy a lightweight self-hosted n8n instance, securely access its editor and verify cloud inference without disturbing existing services.

| Check | Evidence / result |
|---|---|
| Platform | Operator terminal output: Raspberry Pi 4 Model B, Debian 12 Bookworm, ARM64, approximately 1.8 GiB usable RAM; 9 GB initial free disk |
| Docker | Operator reported Docker Engine and Compose verification succeeded; subsequent Compose output confirmed running container |
| Deployment | Single n8n container with persistent volume mounted at `/home/node/.n8n`; loopback-only port 5678; SQLite default; initial image tag `latest` |
| Health | Operator terminal output: HTTP health response `{"status":"ok"}` and container Up |
| Access | Operator confirmed editor access from Ubuntu via SSH local forwarding over private overlay; mobile access not yet verified |
| Inference | Screenshot showed successful Gemini Chat Model response to Hello and successful workflow execution; Gemma 4 26B and 31B present in model selector |
| Performance | Host available memory about 1.1 GiB after deployment vs earlier 1.5 GiB; attribution to individual services unknown. Initial scheduler delays stopped appearing in a subsequent two-minute log window. A short healthy interval is not load testing. |
| Limits | Docker reported no memory or swap limit support; stats returned 0B/0B. The configured 768 MiB cap cannot be relied on. |

### Reproducibility (sanitized)

The demonstration used a single service in Compose, `n8nio/n8n:latest`, restart unless stopped, `127.0.0.1:5678:5678` and a named n8n data volume. Timezone was America/Chicago; diagnostics disabled; execution retention configured for 168 hours. The exact running version/digest still needs recording. Do not mount the host Docker socket or publish the editor to the Internet. Access via `ssh -N -L 127.0.0.1:5678:127.0.0.1:5678 USER@LAB_HOST` from an authorized client. Actual credentials and host addresses intentionally omitted. The container is ordinary Docker isolation, not a Docker Sandboxes microVM.

## Initial synthetic triage case

Prompt (same for both responses):

> You are a Tier 1 SOC analyst. Analyze the following synthetic security event: Source IP: 192.168.10.25; Destination: Internal SSH server; Failed authentication attempts: 47; Observation period: 60 seconds; Successful authentication attempts: 0. Provide incident classification, severity level, supporting evidence, recommended investigation steps and alternative explanations. Do not assume that malicious activity has been confirmed.

Two operator-provided responses were discussed, understood to be Gemma 4 26B and 31B in that order; exact model IDs for each response, temperature, token usage and timing were not recorded. No system-prompt A/B experiment has occurred yet.

| Observation | Response A | Response B |
|---|---|---|
| Classification | Attempted brute force; unauthorized access | Suspected brute force / credential stuffing; unauthorized access |
| Severity | Medium-high | Medium |
| Investigation | DHCP/CMDB, authentication logs, endpoint inspection, network flow correlation | DNS/DHCP/asset lookup, account patterns, network logs, endpoint inspection, historical baseline |
| Benign hypotheses | Misconfiguration, authorized scanner, admin error | Misconfiguration, admin error, expired account |
| Gaps | Unverified criticality, asserted authorization status and statistical anomaly without baseline | Unverified authorization status and inferred credential stuffing; claimed no immediate breach from sample |

Ground truth: 47 failures, zero observed successes, 60-second window, source address and SSH destination description. The rate is approximately 0.78 failures/s; evenly spaced interval is about 1.28 seconds, not an observed interarrival measurement. Intent, endpoint identity, target criticality, history and compromise status are unknown. Suspected credential guessing is a hypothesis; severity is provisional. Read-only investigation is appropriate, not automatic containment. Earlier conversational scores (78.3% and 80.0%) were subjective impressions from a single case, not benchmark results or proof of model superiority.

## Inference budget snapshot (operator dashboard)

Free-tier per-model ceilings at this point: Gemma 4 26B and 31B each 30 RPM / 16K input TPM / 14.4K RPD; Gemini Decision 1 and 2 each 200 RPM / 50K TPM / 10K RPD; Gemini 3.1 and 3.5 Flash-Lite each 15 RPM / 250K TPM / 500 RPD. These are observed ceilings, not remaining quota, guarantees or aggregate capacity. Decision API integration has not been tested. Quotas may change. Use deterministic monitoring and bounded model calls to avoid unnecessary token consumption.

## Pending gates

- Investigate memory controller support during approved maintenance; reboot only if needed and authorized. Verify memory accounting and caps afterward.
- Record image digest/version, establish backup/restore of n8n data and encryption material, and verify Termux tunnel access.
- Verify sustained health/resource use and workflow behavior with existing services.
- Run controlled role-specific system-prompt comparison with exact metadata and ground truth.
- No agent network telemetry tools, production access, automated response or real threat simulation has been enabled.
