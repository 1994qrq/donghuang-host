**English** · [简体中文](README.zh-CN.md)　/　[Donghuang](../../README.md)

# Install and operate on Linux

[Preflight](#before-installing) · [Local build](#install-a-local-build) · [Signed releases](#verify-a-signed-release-offline) · [First sign-in](#first-sign-in) · [Grants](#review-and-revoke-grants) · [Recovery](#upgrade-recover-and-uninstall)

Use the [digest-pinned installer](../../README.md#install-on-linux). The reviewed `bootstrap.sh` binds `1994qrq/donghuang-releases`. Verify the stable channel with `sudo bash deploy/linux/bootstrap.sh --check`. Console checks may stage a package. Installation requires separate confirmation.

**Choose a route.** For a new host, use the signed installer above. For an existing host, use the console version menu and check [recovery requirements](#upgrade-recover-and-uninstall). For a machine without direct downloads, [verify the signed archive](#verify-a-signed-release-offline) on a trusted workstation before transferring it. Do not mix files from different versions.

[First shift and common issues](../../docs/OPERATIONS.md) · [Release verification](../../docs/RELEASES.md)

## Before installing

Run `bash deploy/linux/bootstrap.sh --doctor` from the checkout, or `bash bootstrap.sh --doctor` in a verified package directory. This check requires neither root nor network access. Exit codes: `0` basic requirements met, `2` incompatible platform, `3` missing dependencies. It cannot prove that network rules load or all sensors work.

| Requirement | What to verify on the target |
| --- | --- |
| System | Linux with systemd as PID 1, running manager version 235+, readable procfs and journal, and permission to manage nftables on the host |
| Distribution | Ubuntu 22.04+, Debian 12+, and selected modern RPM distributions are recognized. Recognition is not a live acceptance result. Alibaba Cloud Linux 3 ships Python 3.6; install `python3.11` next to it. |
| Architecture | Build targets `amd64` and `arm64`. CPU count, kernel features and permissions can affect process telemetry. Debian 12 refuses kernel tracepoints by default (`kernel.perf_event_paranoid=3`), so the agent follows the kernel process connector instead: scripts appear as their interpreter, and processes that end at once are only counted. Test unverified combinations in isolation. |
| Tools | Bash, Python 3.10+, systemd tools, nftables, account management and standard system utilities. Optional audit coverage needs auditctl, kernel auditing and journal audit reception. |
| Outside scope | CentOS/RHEL 6 or 7, Alpine/OpenRC and ordinary containers without host privileges and systemd. A different package manager will not fix an incompatible init system. |

Keep a second way to log in. Check free space and inodes on the filesystems containing `/var/tmp`, `/var/lib`, `/usr/local` and `/var/backups`. If the data volume has less than 2 GB free, assess capacity and retention first. Allow for archives, installed files, state, rollback copies and application growth.

## Install a local build

Follow the [source build instructions](../../docs/BUILD.md#package). Transfer `dist/donghuang-host-linux-amd64.tar.gz` into an empty private directory on an isolated target. Compare the archive digest with the original build record **before extracting it**. Substitute `arm64` for ARM64. The following is for a new installation, with dependencies already installed.

```bash
sha256sum donghuang-host-linux-amd64.tar.gz
tar -xzf donghuang-host-linux-amd64.tar.gz
cd donghuang-host-linux-amd64
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
sudo donghuang status
```

`install.sh` installs system services, privileged helpers and network integration. Observation mode describes how findings are handled; it does not mean that installation leaves the host untouched. Use the updater for an existing installation.

## Verify a signed release offline

Only use this procedure for a signed stable release. From a separately trusted source checkout, place the matching `CHANNEL`, `CHANNEL.sig` and `donghuang-host-linux-amd64.tar.gz` in `downloads/`. Replace the example version with the one independently expected. Use `--arch arm64` with its archive, or omit the flag to verify both.

```bash
python3 -I -B scripts/verify_release.py downloads --version v0.2.4 --arch amd64
```

The verifier requires Python 3.10+ and trusted system OpenSSL. No root, network access, on-disk extraction or execution of the package is needed. It uses the public key embedded in this checkout's `deploy/linux/bootstrap.sh`. Verify its SHA-256 fingerprint (DER SPKI) through a separate trusted source:

```text
9d6b42d855aa64bcc61d49c34dbe206ecc425472ceb868b6ac7074c9cd373a95
```

Exit `0` means the signature, expected version, archive size and digest, ELF architecture and per-file inventory agree. Stop on any error. Offline verification cannot establish freshness, revocation status or compatibility. Never take the verification tool or trust key from the package under review.

**Online installation.** This requires a separately verified entry point bound to the intended download repository. `sudo bash bootstrap.sh --check` checks the signed channel using a temporary directory and lock. It does not validate every package member or replace `--doctor`. Confirm the version and architecture before using `sudo bash bootstrap.sh` for installation or upgrade. The stable channel rejects prereleases and versions below `v0.2.0`. An unbound bootstrap supports diagnostics but stops before downloading. Changing an environment variable will not enable it. Use the [local path](#install-a-local-build) for self-built packages.

## First sign-in

Default endpoint: `127.0.0.1:18083`. Run the following on **your workstation**, replacing the example account and host. Verify the host identity and keep the tunnel open.

```bash
ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
```

Open `http://127.0.0.1:18083` locally. View the token only with `sudo donghuang key` in an interactive terminal on the server. Do not remember a session on an untrusted machine. Adjust the forwarding destination if the server port changes. For the temporary demo, use its own token file and port, not the installed service's credentials.

1. Compare `sudo donghuang status` with the console version, sensor state, timestamps and process writes. A healthy service need not have every feed or site connected.
2. Check site log mapping, listeners and directory auditing under **Settings**. Do not assign a shared log to just one listener. Prefer server-generated `server_port` values. Manually review ambiguous or silent endpoints.
3. Check **Protection → IP allowlist** and your second login route before enabling blocking. Model access, autonomous permissions and emergency stops are separate choices. Read [the security policy](../../SECURITY.md).

After installation, `sudo donghuang doctor` is a separate read-only check. Exit `0` means no item flagged by this check, `1` needs review, `2` core not ready or diagnostic incomplete. A host with no web or database service can return `1`. `sudo donghuang doctor --json` contains a fixed set of status fields and counters. Review it before sharing, even without raw logs.

## Review and revoke grants

Since v0.2.1, only v3 host-wide declarations are accepted. Review a fresh preview, authorise it at a root terminal and enable it separately. Host-wide autonomy cannot restart services or stop or restore containers. Review emergency stops and scoped grants separately. Package scripts may still restart services.

Run `sudo donghuang authorize --help` on the server. `sudo donghuang authorize --show` is read-only. `available=false` means there is no installed grant. Do not share the listed commands, targets, host identity or paths in a public report.

For a host-wide grant or fixed root commands, create a preview in the console. In a trusted interactive root terminal run `donghuang authorize --install-preview PREVIEW_ID`, substituting the current ID. Without confirmation flags it displays the scope and refuses to write. Check the revision, commands, recovery limits and failure record before following the terminal's confirmation instructions. Do not delegate confirmation to a model, pipe or unattended script. An expired or consumed preview, changed target or changed ledger requires a fresh preview.

Refresh the console, select the scope and enable it separately. To stop new autonomous work, pause it first and then use `sudo donghuang authorize --revoke` as appropriate. Revocation does not undo actions or disable deterministic blocks or emergency stops. Review final receipts for accepted work.

## Audit and log costs

On x86_64 and arm64 the helper tries scoped IPv4 and IPv6 `saddr_fam` rules. Both must read back correctly before retiring broad coverage. Rejection triggers `broad_fallback` (including Unix sockets) without repeated trials this boot. Locked kernels are only checked. Incomplete coverage is an error. Check the mode and lost counts in **Settings → Actual sensor coverage**. Executable-specific coverage is limited: children running different executables do not necessarily inherit a root service's connection coverage.

A new installation respects the existing audit reception state. The host service does not start a disabled, masked or missing audit socket. Where a previous installation explicitly relied on an active static socket, the upgrade preserves that dependency. Other reception enabled by the OS stays under OS control. Core readiness is not proof of audit reception, and neither are rules read back from the kernel: `doctor` reports `audit_active` (rules loaded) and `audit_received` (records arriving) separately. Debian 12 and Ubuntu 22.04 receive audit records by default; Ubuntu 24.04 and Alibaba Cloud Linux 3 do not.

Linux decides at process start whether a program can be recorded, and only once auditing has been switched on. A web server that was already running stays invisible until it is reloaded or restarted, however complete the rules are. `enable-audit`, `doctor` and the sensor page name such programs. Reload them at a time that suits you, for example `systemctl reload php-fpm`, or from the app store of a BT panel, or reboot. Donghuang does not restart them.

Installation can load audit rules when audit tools are available. Command arguments may be recorded by the journal, audit logs or forwarding systems. Keep secrets out of command lines. To open the input later, run `sudo donghuang enable-audit`; from an extracted package, `sudo bash install.sh --enable-journal-audit` does the same during installation. Either may restart journald. Review host policy first. To undo it, run `sudo systemctl disable --now systemd-journald-audit.socket` and restart `systemd-journald`. The installer does not modify `journald.conf`. `journalctl --disk-usage` measures retained space. Limiting retention does not cap daily writes. Kernel, audit and rsyslog copies may coexist.

## Upgrade, recover and uninstall

Check the running version, port, jobs, backup and free space. Configuration lives in `/etc/donghuang`, private state in `/var/lib/donghuang-host`, and tools in `/usr/local/bin` and `/usr/local/share/donghuang-host`. For local builds, substitute an absolute archive path and a digest obtained independently from the trusted build:

```bash
sudo /usr/local/bin/donghuang-update --archive /absolute/path/to/package.tar.gz --sha256 VERIFIED_SHA256
```

Review the update receipt and readiness. After a successful upgrade, use `sudo /usr/local/bin/donghuang-update --rollback` only if a compatible previous snapshot exists in `/var/backups/donghuang/releases`. Do not remove side logs to force rollback. Verify the version, configuration, sign-in, collection, receipts and repair helper afterwards. Upgrades and key rotation may restart the service.

Read `/var/lib/donghuang-updater/last-upgrade.json` locally alongside `sudo donghuang doctor`:

| State | Meaning |
| --- | --- |
| `installed` with `rollback_error` | Rollback refused before replacing the program. |
| `rolling_back` | Replacement has not been confirmed complete. |
| `rollback_failed` | Recovery is unconfirmed; older files may already have been restored. |
| `rolled_back` | Manual rollback and its readiness check succeeded. |

On uncertainty, inspect the running service before retrying. Individual network initialization commands have up to 20 seconds within a 60-second startup budget. Routine commands have 5 seconds. Timeouts and permission failures do not prove the kernel lacks a feature. The process may remain up while network checks fail.

Inspect quarantined files, stopped services and pending work before uninstalling. Use `sudo bash uninstall.sh` in a verified package directory matching the running version. By default it preserves configuration and evidence. It cannot restore application files, package versions or remote services. See the [packaged operator guide](CUSTOMER.md).

## Snapshot capacity and rollback

In **Inventory → Vulnerability snapshot size** or `sudo donghuang doctor --json`, compare `logical_bytes` (expanded evidence), `stored_bytes` (file length), write budget and read limit. Snapshots with at least 4,096 findings use streaming gzip, atomically replacing `snapshot.json`. The API still exports plain v1 JSON. An unchanged automatic check can be newer than the saved evidence.

Normal write budgets are 48 or 128 MiB depending on Go memory, with a separate staging space check and a limit of 50,000 records per category. Review at 90%. Exceeding a limit, failed validation or a write failure must preserve previous evidence. A retained snapshot larger than 128 MiB expanded cannot be given directly to an older reader. Budget for backups, atomic replacement and conversion using expanded size.

`original_bytes` and `original_sha256` in a migration receipt describe the original file. `evidence_sha256` covers expanded JSON across storage formats. The two hashes match for an uncompressed source.

An administrator may explicitly set `Environment=DONGHUANG_VULN_SNAPSHOT_MIB=192` in a `donghuang-host.service` drop-in after checking recovery options. It requires at least 768 MiB Go memory budget, 192 MiB staging, another 128 MiB headroom and the storage safety reserve. A lower tier applies when resources are insufficient. Reload and restart in a maintenance window. Reverting the setting will not shrink saved history.

The `snapshot-codec-gzip` marker declares read support. Before switching to a build without it, the updater checks expanded size, integrity, record count and scratch space. After stopping the service it validates published evidence and converts to equivalent plain JSON when needed. On refusal retain the binary, backup and receipt. A direct binary replacement or old install script skips this conversion.
