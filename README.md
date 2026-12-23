**English**　 [简体中文](README.zh-CN.md)　 ·　 [Website](https://safe.anyroute.top/en/)　 [Install](#install-on-linux)　 [Guide](https://safe.anyroute.top/en/guide/)　 [Release notes](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.3)

[![Donghuang · Open source security for Linux servers](docs/brand/cover-en.svg)](https://safe.anyroute.top/en/)

**Donghuang** runs on your Linux server. Follow a sign-in through the logs, see which process changed a file or started listening on a port, and check whether a block is still in effect.

A new installation **observes first**. Detection and rule-based blocking work without a model. The English and Chinese console listens on loopback by default.

**[Try the SSH block threshold →](https://safe.anyroute.top/en/#player)**　[Signed packages](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.3)　[System requirements](deploy/linux/README.md#before-installing)

## Install on Linux

Run this in Bash **on the server**. Use amd64 or arm64, systemd 235+, Python 3.10+, nftables, curl, sha256sum and administrator access. Keep a second SSH session open.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "516e70ef6de7a8780fb3f90302850f6be106f8a342147d73e95be05dc012b6d8  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

The command pins the installer’s SHA-256. The installer checks the release signature and package before installing system services, privileged helpers and network rules. It follows the latest signed stable release. For a specific release or offline verification, see the [Linux guide](deploy/linux/README.md).

**Open the console**

1. On the server, run `sudo donghuang status` to check the service and port. Use `sudo donghuang doctor` to review coverage.
2. On **your computer**, open a separate terminal. Replace `admin@server.example` with your SSH account and server. Verify the host identity and keep this connection open.

   ```bash
   ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
   ```

3. Visit `http://127.0.0.1:18083` in your local browser. Run `sudo donghuang key` in a trusted terminal on the server. Enter the token only in your local console. The maintainer and project website never need it.

Already installed? Check for updates in the console’s version menu. **Upgrading from before v0.2.1** invalidates old host-wide grants. Check [response authority](SECURITY.md#response-authority) and [recovery requirements](deploy/linux/README.md#upgrade-recover-and-uninstall) before granting access again. The public installer excludes RC builds.

## Try it without installing

Nine sign-in failures. Then the same account signs in with a public key from the same address. Start with that successful sign-in. Who owns the key? Was maintenance scheduled?

[![Two SSH alerts from the same documentation address in an offline replay](docs/brand/replay-en.png)](https://safe.anyroute.top/en/#player)

*The released console showing [sample data](scripts/demo.py). Eleven events produce two alerts, grouped into one item. The replay uses documentation addresses and makes no live SSH connections. Server evidence keeps its original language.*

<details>
<summary>Replay locally or install from source</summary>

Use a regular Linux account, a trusted Git checkout, Go 1.26.12 and Python 3.10+. Once the modules are downloaded and verified, the demo runs locally without installing system services.

```bash
go mod download
go mod verify
python3 -I -B scripts/demo.py
```

Open `http://127.0.0.1:18883`. Read the temporary token file named by the demo in a second trusted terminal. Press `Ctrl+C` to stop and remove the temporary state. The demo has its own port and token.

### Fresh install from source

Run `bash scripts/install-from-source.sh --doctor` as a regular user. To install, run `bash scripts/install-from-source.sh`. The final step uses sudo. This produces a local build. See the [build guide](docs/BUILD.md).

</details>

## On a real host

| Question | Open | What to check |
| --- | --- | --- |
| What needs attention now? | Inbox | Last occurrence and related events. Urgent items are included in the decision count. |
| Which service opened a port? | Inventory → Assets | Compare the address, process and firewall. A listener alone does not establish public access. |
| Did a deployment change a file? | Changes | Look at the writer, hash and deployment time. Keep the question open if the writer was not recorded. |
| Does this advisory apply? | Inventory → Vulnerabilities | Check the running version, distribution backports and conditions. Unverified is not a pass. |
| Did a block take effect? | Protection → Actions | Compare the receipt, active rule, expiry and packet counter. |

**Before enabling blocks**, check site log coverage in Settings. Under **Protection → IP allowlist**, confirm the address the server sees. A proxy or shared gateway can change it. [Console guide](docs/CONSOLE.md) · [Troubleshooting](docs/OPERATIONS.md)

## Operational boundaries

- **Web traffic.** By default, Donghuang reads logs after the request reaches the application. The optional HTTP module requires explicit integration. Error logs provide context only. Keep upstream filtering, patching and backups in place.
- **Permissions.** Blocking, model investigation, autonomous action and emergency stops have separate controls. Pausing autonomy leaves emergency stops unchanged. Host-wide repair permits constrained package upgrades only. Package scripts may restart services. [Permission table](SECURITY.md#response-authority)
- **Data.** Online checks can send component names and versions to OSV. Model investigations require permission to share redacted evidence. Redaction can miss secrets. Audit logs can contain full command arguments. [Security policy](SECURITY.md)
- **Overhead.** The `journald` rate includes all sources on the host. Do not add it to process or device totals. Check sensor coverage separately from service readiness. [Audit and log costs](deploy/linux/README.md#audit-and-log-costs)

## Build from source

[Reproduce a build](docs/BUILD.md) · [Architecture](docs/ARCHITECTURE.md) · [Release verification](docs/RELEASES.md) · [Public CI](https://github.com/1994qrq/donghuang-host/actions/workflows/ci.yml)

## Project

Maintained by **七安**. [Questions and feedback](CONTRIBUTING.md) are welcome in English or Chinese. [Report security issues privately](SECURITY.md#report-a-security-issue). Keep raw logs and admin tokens out of public issues.

[AGPL-3.0-only](LICENSE) · [Commercial terms and trademarks](COMMERCIAL-LICENSE.md) · [Third-party notices](THIRD_PARTY_NOTICES) · [Brand assets](docs/brand/README.md)
