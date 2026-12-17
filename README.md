**English** · [简体中文](README.zh-CN.md)　 /　[Try it](#try-it-without-installing) · [Install](deploy/linux/README.md) · [How it works](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

![Donghuang · 东皇钟 — Linux host security](docs/brand/cover-en.svg)

**Donghuang** brings sign-ins, service exposure, file changes and response records together on one Linux host. Its local console lets you follow an alert back to the evidence, see what the sensors missed and check whether a response took effect.

New installations **observe by default**. Detection and rule-based blocking work without an AI provider. You decide whether to enable blocking, send evidence to a model or grant permission for specific actions.

[Website](https://safe.anyroute.top/en/) · [Browser replay](https://safe.anyroute.top/en/#replay) · [Install command](https://safe.anyroute.top/en/#install)

## Install on Linux

**Upgrading from before v0.2.1:** host-wide grants predating v3 expire. Standard v3 grants remain valid. Review a new preview, install it from an interactive root terminal, then enable it separately. Host-wide autonomy permits only evidence-based temporary source blocks and constrained upgrades of installed packages. Service restarts and container actions require individual approval. Check scoped grants and the independent emergency stop switch separately.

Run in Bash on the target host. The command checks the installer digest. The installer verifies the signed manifest, architecture and package files. Requires root access and installs system services, privileged helpers and network rules. Starts in observe mode with a loopback-only console.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "516e70ef6de7a8780fb3f90302850f6be106f8a342147d73e95be05dc012b6d8  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

For amd64 / arm64. Review the [requirements](deploy/linux/README.md) and [release files](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.2). Check for updates in the version menu and confirm before installing. Use the same command to migrate a canonical `vX.Y.Z-local.1` build at or below the signed version to the signed channel.

## Fresh install from source

Use Linux with systemd 235+, Bash, Git, Go 1.26.12 or a newer stable toolchain, Python 3.10+ and nftables. Keep a recovery login available and review the [platform and recovery guide](deploy/linux/README.md). From a clean, trusted clone you can also run:

```bash
bash scripts/install-from-source.sh
```

Start as a regular user with sudo access. The script checks prerequisites, downloads and verifies Go modules, builds for the host architecture and installs services and network integration. This produces a local build marked `v0.2.2-local.1`. No signed binary release is included. Pass `--doctor` for offline preflight only. For existing installations use the updater. The console listens on `127.0.0.1:18083` by default. Use SSH forwarding for access.

## Try it without installing

On Linux, from a trusted checkout, use a **non-root** account, Go **1.26.12** and Python **3.10+**. The first command downloads dependencies. Once cached, the demo builds offline, runs on loopback and uses a fresh temporary directory. No systemd installation, SSH traffic, model or firewall setup is required.

```bash
go mod download
go mod verify
python3 -I -B scripts/demo.py
```

Open `http://127.0.0.1:18883` after startup. In a second trusted terminal, read the temporary token file named by the demo. Enter the token in **管理令牌**, then select **进入控制台**. Never put it in the URL. Press `Ctrl+C` in the original terminal to stop the demo and remove its temporary state.

Switch between **English and Simplified Chinese** at sign-in or in the top bar. Evidence, server messages and AI replies retain their original language. The [bilingual console map](docs/CONSOLE.md) pairs the labels you see with the actions to take. If the demo runs on another host, use [SSH forwarding](deploy/linux/README.md#first-sign-in) with port `18883` at both ends.

### Follow one sign-in

The sample contains nine failed sign-ins, a successful sign-in from that address and an unrelated successful sign-in. Open **专业视图 → 原始告警** (Expert → Raw alerts). Select **查看** to inspect the account and the sequence of events. A successful login alone does not establish who was at the keyboard.

![Raw alerts in the Chinese console: repeated SSH failures, followed by a successful login from the same example address](docs/brand/replay.png)

*Console detail from a synthetic replay. 11 events produced 2 alerts. The inbox (待处理) groups them into 1 item and recognizes the documentation address. No live host was scanned.*

## On a real host

| Start with | Check | Before you act |
| --- | --- | --- |
| Coverage | Active log sources, delays, dropped samples and directory watches | Confirm that each site actually produces evidence. |
| Assets | Listening services, running versions and relevant advisories | Check distribution backports and whether a restart is still needed. |
| An alert | Accounts, processes, paths and time-correlated events | Check maintenance activity and source attribution behind proxies. |
| A response | Action receipt, current rule, expiry and drop counters | Verify service health. Blocking a source does not patch a service. |

Run `bash deploy/linux/bootstrap.sh --doctor` on the target before installing. This preflight is local, needs no root privileges and makes no changes. Target Linux systems need systemd 235+ as PID 1, nftables, Python 3.10+ and host permissions. Build targets: `amd64` and `arm64`. See the [platform and installation guide](deploy/linux/README.md) for prerequisites and recovery.

The default console listens on `127.0.0.1:18083`. Use an SSH tunnel and verify your management IP and a second way to log in before enabling blocking. After installation, `sudo donghuang doctor` reports readiness, coverage and storage. An empty alert list does not establish that a host is healthy.

## Operational boundaries

- **Visibility.** Default web monitoring reads logs after requests reach the application. The optional HTTP sensor requires explicit traffic integration. Error logs provide context only. Coverage varies by kernel and configuration; this is not an email filter, browser phishing detector or guarantee of container visibility.
- **Data.** The console and collectors run locally. Online advisory checks can send package names and versions to OSV. Model investigation requires separate configuration and permission to share redacted evidence. Redaction can miss secrets.
- **Authority.** Rule-based blocking, autonomous work and emergency service stops are separate controls. Pausing autonomy does not disable emergency stops. See the [permission table](SECURITY.md#response-authority) before granting access. The agent is non-root but has powerful Linux capabilities.
- **Cost.** The default background investigation budget is 300 model requests per UTC day plus 30 reserved for high risk. Manual chat, settings tests and advisory classification are separate. The console shows process writes and **all-source journald** activity separately. Audit logs can contain complete command lines. [Storage and privacy](SECURITY.md#command-lines-and-storage)

## Known limits and verification

- Installation and upgrade checks use isolated hosts. They do not constitute a 24-hour production run of this release. The stable installer does not accept RC tags. Never edit the version marker to force migration.
- Permission tests use controlled model responses, not a comprehensive adversarial evaluation of live models. Treat logs and web content as untrusted. Package scripts can restart services. Prefer manual response when availability is critical.
- Audit rules can load where tooling is installed. If the running kernel cannot load and return both scoped IP families, the agent tries `broad_fallback`, including Unix sockets, which may significantly increase system log writes. Review disk space, retention and journal reception before enabling `--enable-journal-audit`.
- The signed release manifest authenticates packages and their internal manifests, not Git commits or tags. There is no transparency log or offline revocation lookup. [Public CI](https://github.com/1994qrq/donghuang-host/actions/workflows/ci.yml) runs unprivileged checks. Full root helper tests require an isolated Linux host.

## Build from source

Use a clean Git checkout on Linux with Bash, Git, Go 1.26.12 and Python 3.10+. Install a C compiler for the race detector. The console is already built; Node.js is only needed to rebuild it. After `go mod download` and `go mod verify`:

```bash
go test -race -p 1 -count=1 ./...
python3 -B scripts/notices.py
DONGHUANG_VERSION=v0.2.2-local.1 bash scripts/build-host-linux.sh amd64
DONGHUANG_VERSION=v0.2.2-local.1 bash scripts/build-host-linux.sh arm64
```

Archives appear in `dist/`. These are **local builds**. A source checkout does not imply a signed release exists. The online installer only works with a reviewed, bound download repository. See [verification and rollback](deploy/linux/README.md#verify-a-signed-release-offline) and [reproducible builds](docs/BUILD.md).

## Project

Maintained by **七安**. [AGPL-3.0-only](LICENSE) permits commercial use under its terms. [Separate licensing and trademarks](COMMERCIAL-LICENSE.md) · [Third-party notices](THIRD_PARTY_NOTICES) · [Visual identity](docs/brand/README.md)

[Report a security issue privately](SECURITY.md#report-a-security-issue) · [Questions and feedback](CONTRIBUTING.md)
