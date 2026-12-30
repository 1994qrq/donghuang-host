**English** · [简体中文](README.zh-CN.md)　/　[Donghuang](../../README.md)

# Install, upgrade, roll back, remove

On a new server with internet access, use the [one-line command](../../README.md#install) on the front page. This page covers everything else.

[Check first](#check-first) · [No internet access](#no-internet-access) · [Check the signature](#check-the-signature-offline) · [Commands](#commands) · [Audit records and disk space](#audit-records-and-disk-space) · [AI grants](#view-and-revoke-ai-grants) · [Upgrade](#upgrade) · [Roll back](#roll-back) · [Remove](#remove)

## Check first

Run one of these in the source directory or in an unpacked package. It needs no root and no network and changes nothing:

```bash
bash deploy/linux/bootstrap.sh --doctor   # source directory
bash bootstrap.sh --doctor                # unpacked package
```

Exit code 0 means you can install, 2 means the system is not supported, 3 means something is missing, and it says what.

| Item | Needed |
| --- | --- |
| System | systemd 235 or later. CentOS/RHEL 6 and 7 and Alpine do not work, and another package manager does not help, because their systemd is too old or absent |
| Tested distributions | Ubuntu 22.04, Ubuntu 24.04, Debian 12, Alibaba Cloud Linux 3. Debian 13 and recent Rocky, Alma, RHEL and Anolis are recognised but have not each been tested |
| CPU | amd64, arm64 |
| Software | Python 3.10 or later, nftables, curl. The Python in Alibaba Cloud Linux 3 is too old. Run `sudo dnf install python3.11` first; the system's own Python stays as it is |
| Disk | For a first installation, 192 MiB in `/var/tmp`, 96 MiB in `/usr/local` and 64 MiB in `/var/lib`. With less than 2 GB free, clean up first |
| Containers | Install it on the host, not in an ordinary container |

Debian 12 does not let ordinary programs use kernel tracepoints by default, so Donghuang records processes in another way there. Scripts appear as their interpreter, and processes that end at once are only counted.

The installer adds system services, a few root helpers and its own nftables table. “Only alerts” means that it blocks nobody. It does not mean that the system stays unchanged.

## No internet access

On a computer with internet access, download the archive for your architecture from the [release page](https://github.com/1994qrq/donghuang-releases/releases/latest) and [check its signature](#check-the-signature-offline). Copy it to the server and install:

```bash
tar -xzf donghuang-host-linux-amd64.tar.gz
cd donghuang-host-linux-amd64
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
```

Add `--port 28083` to the last line for another port. Packages you built yourself are installed the same way. Do not use this on a server that already has Donghuang. See [Upgrade](#upgrade).

Without internet access, advisories have to be imported by hand in the scan settings on the vulnerability page.

## Check the signature offline

In the source directory, put `CHANNEL`, `CHANNEL.sig` and the archive of the same version into `downloads/`, then run:

```bash
python3 -I -B scripts/verify_release.py downloads --version v0.2.5 --arch amd64
```

Exit code 0 means that the signature, version, size, SHA-256 and every file in the archive match. Do not install after an error.

The public key is in `deploy/linux/bootstrap.sh` in the source. Its SHA-256 is:

```text
9d6b42d855aa64bcc61d49c34dbe206ecc425472ceb868b6ac7074c9cd373a95
```

Do not check an archive with a script taken from that same archive.

## Commands

`sudo donghuang` alone opens a menu. You can also use the commands directly:

| Command | Purpose |
| --- | --- |
| `sudo donghuang status` | Version, port, and whether it is running |
| `sudo donghuang doctor` | Checks logs, audit, permissions and disk. Exit code 0: nothing found; 1: something to look at; 2: not running properly |
| `sudo donghuang key` | Show the console token |
| `sudo donghuang reset-key` | Replace the token with a new one |
| `sudo donghuang set-key` | Choose your own token, at least 32 characters |
| `sudo donghuang port 28083` | Change the port. With browser access on, allow the new port in your cloud firewall and close the old one |
| `sudo donghuang web on`, `off` | Open or close direct browser access (HTTPS, entrance required) |
| `sudo donghuang entrance` | Pick a new entrance |
| `sudo donghuang enable-audit` | Turn on the system's audit records. Installs the audit tools if missing and reloads nginx and PHP once |
| `sudo donghuang update` | Upgrade to the latest release |
| `sudo donghuang logs` | Donghuang's own running log |

On a server without a database or a website, `doctor` may return 1 and still be fine. Read the reason it gives.

## Audit records and disk space

A website that runs a command, writes a script or connects outwards can only be seen through the kernel's audit records.

**Whether they arrive.** From v0.2.6 a new installation installs the audit tools, opens the audit input and reloads nginx and PHP by itself. Upgraded installations, and those installed with `--no-audit`, run `sudo donghuang enable-audit` once. It restarts journald. To go back, run `sudo systemctl disable --now systemd-journald-audit.socket` and restart `systemd-journald`.

**Programs that were already running.** The kernel only records programs started after auditing was turned on. PHP and nginx processes from before need one reload, for example `systemctl reload php-fpm`. `doctor` names them. Donghuang does not restart them for you.

**Disk space.** Audit records are kept in the system journal. On many systems rsyslog copies each of them into `/var/log/messages` and `/var/log/kern` as well, which can add hundreds of megabytes a day. From v0.2.5 on, installing or upgrading adds `/etc/rsyslog.d/10-donghuang.conf`, so that rsyslog no longer copies Donghuang's records. The ones in the journal stay.

The installer does not add this file, and only tells you so, if:

- rsyslog forwards logs to another machine;
- rsyslog already has a rule for audit records;
- the server has audit rules of its own;
- `/etc/rsyslog.conf` was changed and no longer reads `/etc/rsyslog.d`.

If you do not want the file, delete it and run `sudo systemctl restart rsyslog`. Servers with auditd keep another copy in `/var/log/audit/audit.log`, managed by auditd itself. Donghuang does not change `journald.conf`.

Command arguments are written to the log, so keep secrets out of them. [More](../../SECURITY.md#secrets-on-the-command-line-end-up-in-the-logs)

## View and revoke AI grants

Host-wide grants, and grants with root commands, are managed in a root terminal on the server:

```bash
sudo donghuang authorize --show      # what is granted now
sudo donghuang authorize --revoke    # revoke all of it
sudo donghuang authorize --help      # other options
```

To grant something, first create a preview in the console, then run `sudo donghuang authorize --install-preview PREVIEW_ID`. The first run only prints the scope and has no effect. Read it, then run it again with the options it names. Do this yourself. Do not leave it to an AI or a script.

Revoking does not undo what has been done, and it does not turn off emergency stop or automatic blocking.

## Upgrade

Press upgrade under “Version and updates” in the console, or run `sudo donghuang update` on the server.

A backup is made in `/var/backups/donghuang/releases` first. Configuration, token, alerts and past actions are kept. If an AI chat, inspection, scan or repair is running, the upgrade waits for it, and you may close the page. You can cancel until the backup starts. A job that has not started after 24 hours is dropped.

The service restarts for a few seconds. No new IPs are blocked in that time. Existing blocks stay in force.

On a server without internet access, copy the archive there and use the SHA-256 you checked yourself:

```bash
sudo /usr/local/bin/donghuang-update --archive /absolute/path/package.tar.gz --sha256 CHECKED_SHA256
```

If program files are damaged, run the [install script you have checked](../../README.md#install) with `--repair` to reinstall the same version. The token stays the same.

## Roll back

```bash
sudo /usr/local/bin/donghuang-update --rollback
```

This returns to the version before the last upgrade. Do not copy an old archive over the installation: an older version may not be able to read newer data, and this command converts it.

Only Donghuang itself goes back. Actions it has taken and packages you upgraded stay as they are. After going back to v0.2.4, `/etc/rsyslog.d/10-donghuang.conf` stays in place and does no harm.

The result is written to `/var/lib/donghuang-updater/last-upgrade.json`:

| State | Meaning |
| --- | --- |
| `rolled_back` | It worked |
| `installed` with a `rollback_error` | Nothing was rolled back and the program was not touched. The reason is given |
| `rolling_back` | Under way, no result yet |
| `rollback_failed` | Success could not be confirmed. Run `sudo donghuang doctor` to see which version is running. Do not keep retrying |

## Remove

In the directory of the package that matches the running version:

```bash
sudo bash uninstall.sh           # keeps configuration and records
sudo bash uninstall.sh --purge   # deletes them too
```

Before that, check the quarantine for files you want back, and for services that were stopped. Removing Donghuang does not restore them.

## Where things are

| What | Where |
| --- | --- |
| Programs | `/usr/local/bin`, `/usr/local/share/donghuang-host` |
| Configuration | `/etc/donghuang` |
| Data | `/var/lib/donghuang-host` |
| Backups | `/var/backups/donghuang/releases` |

## Too many scan results to save

One scan may save up to 48 or 128 MiB, chosen by memory, and 50,000 entries of each kind. You are told at 90%. Beyond the limit the new result is not saved and the old one stays. The size is shown under Inventory → Vulnerability snapshot size.

With enough memory, add a systemd drop-in for `donghuang-host.service` with `Environment=DONGHUANG_VULN_SNAPSHOT_MIB=192` and restart Donghuang. The program must be allowed at least 768 MiB of memory. Otherwise it uses the next smaller limit.
