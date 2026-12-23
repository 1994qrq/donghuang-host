**English** · [简体中文](RELEASES.zh-CN.md)　 /　 [Donghuang](../README.md)

# Release verification

## v0.2.3 · 23 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.3) · [Signed packages](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.3) · [Verify offline](../deploy/linux/README.md#verify-a-signed-release-offline)

**Upgrade if your sites write PHP cache files, or if you run Ubuntu 24.04.** Earlier versions could write hundreds of gigabytes while recording the same cache rewrite, and could report auditing as active when no audit record arrived.

| Problem in earlier versions | Now |
| --- | --- |
| A site that rewrote one cache script every second caused a full state save each time and pushed older evidence out. | Repeats are counted on one alert and sampled at least every ten minutes. In the same ten-minute lab storm, disk writes fell from 309 MiB to 6.2 MiB for file names not seen before, and to 2.6 MiB once the pattern was known. A script with a different name still gets its own evidence. |
| Audit rules were loaded, so auditing was shown as active. On Ubuntu 24.04 the journal does not receive audit records by default, so site script writes went unseen. | `doctor` and the console report delivery separately. `sudo donghuang enable-audit` opens reception after showing its effect. |
| Some advisories from the OSV feed were never read, and query receipts grew with every scan. | Every advisory is read, with one receipt per finding. |
| On Debian, fixed advisories filled the list. A host with 1,205 packages could not finish its scan. | Fixed advisories are grouped by package. The same host finishes in 23 seconds. Its default list went from 1,004 entries to 61, with 15 that need an upgrade or restart first. |
| A replaced library marked every package of a service as needing a restart. | Only the package that owns the old file is marked, with the service to restart. |
| Debian 12 refuses kernel tracepoints, so process starts were not followed. | The agent uses the kernel process connector instead. [Limits](../deploy/linux/README.md#before-installing) |
| Below 2 GB of memory, background scans could pause and never resume. Small hosts also scanned more often than large ones. | Both fixed. |
| English text ran into the values next to it, and the recommended action was always Chinese. | Both fixed. Other server messages are still in Chinese. |

### Tested

Isolated virtual machines: Ubuntu 24.04 (4 GB), Ubuntu 22.04 (1 GB) and Debian 12 (2 GB) on x86_64, and Debian 12 on emulated arm64. Fresh installation, upgrade from v0.2.2, rollback to v0.2.2 with the newer state kept, and another upgrade. Go race tests, vet and the Python suite passed on isolated Linux. Five native syntax checks were skipped because their test runtimes were not installed there.

### Still open

- The running kernel is not compared with advisories on Debian and Ubuntu. The vulnerability page says so.
- A shell started by a site that starts shells routinely is counted and sampled, not reported each time. The contents of rewritten files are not scanned.
- This release has not yet completed a long observation period on a production host.

## v0.2.2 · 17 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.2) · [Signed packages](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.2) · [CI for this commit](https://github.com/1994qrq/donghuang-host/actions/runs/50006097948) · [Verify offline](../deploy/linux/README.md#verify-a-signed-release-offline)

**Maintainer decision: separate investigation from permission to interrupt service.** Normal deployments change web scripts. A single script change or an advisory cannot trigger an emergency stop on its own. Even when enabled, the agent must recheck authority and two independent local audit events before acting. See [response authority](../SECURITY.md#response-authority) for the conditions and remaining risks.

| Check | Result | Scope |
| --- | --- | --- |
| Build | Two clean checkouts produced identical archives for each of amd64 and arm64 | Same toolchain and environment. No claim of independent reproduction. |
| Installation and recovery | Fresh installation, upgrade from v0.2.1, rollback and another upgrade. Configuration, token, program identity and readiness checked. | Isolated Ubuntu 24.04 x86_64 guests. Local media replaced network downloads. |
| Update rejection | A damaged signature or archive was refused before stopping the original service. | Same isolated environment |
| Connection auditing | Both scoped IP families read back correctly. No rule mutations on a second refresh. | Ubuntu 24.04.5 x86_64, kernel 6.8.0-147-generic. Rejection and immutable mode were simulated separately. |
| Code checks | Go race tests, vet, module verification and 266 Python tests on isolated Linux passed. | Public CI runs an unprivileged subset. Root helpers require a dedicated guest. |

This release was cross-built for arm64 and its package contents and signature were verified. A previous v0.2.1 build booted under ARM64 emulation. That does not establish native ARM support for v0.2.2 on every host. Model tests used controlled responses and do not establish resistance to adversarial input across live models.

### What you can reproduce

1. [Verify the package offline](../deploy/linux/README.md#verify-a-signed-release-offline) from a trusted checkout. `CHANNEL.sig` covers `CHANNEL`, which binds package sizes and hashes. Git tags, commits and SBOMs are not independently signed.
2. Run the [local replay](../README.md#try-it-without-installing) to see how one sign-in sequence is grouped. This example does not measure live coverage.
3. Start in observe mode on a test server. [Review collection, permissions and receipts](OPERATIONS.md) before deploying to production.

## Upgrading an older installation

- v0.2.0 allowed broader host-wide access. Pause autonomous actions, review earlier receipts, service status and the separate emergency stop switch, then use the updated signed installer.
- Host-wide grants require a v3 declaration since v0.2.1. Standard v3 grants remain valid. Review any new grant in a trusted root terminal.
- A canonical `vX.Y.Z-local.1` installation can move to an equal or newer signed stable build. The public installer excludes RC versions. Do not edit the installed version file.

[All releases](https://github.com/1994qrq/donghuang-host/releases) · [Recovery and removal](../deploy/linux/README.md#upgrade-recover-and-uninstall) · [Report a security issue](../SECURITY.md)
