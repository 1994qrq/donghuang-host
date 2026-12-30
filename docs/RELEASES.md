**English** · [简体中文](RELEASES.zh-CN.md)　/　[Donghuang](../README.md)

# Release notes

[How to upgrade](../deploy/linux/README.md#upgrade). To check a package yourself, see [checking the signature offline](../deploy/linux/README.md#check-the-signature-offline).

## v0.2.8 · December 30, 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.8) · [Download](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.8)

| Before | Now |
| --- | --- |
| “Check for updates” had to download the whole package from GitHub before it could tell whether a newer version existed, and said only “Checking the release channel and whether the update can run” — no sign it was downloading or how far along it was | While checking it shows that the package is downloading, with the percentage, megabytes done and speed; it also says when the signed manifest has arrived |
| While a check was running the window still showed the previous “No signed package has been downloaded yet. Check for updates.” and the old check time | While checking, the heading reads “Checking for updates” and the old error is hidden; the result shows once the check finishes |

## v0.2.7 · December 30, 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.7) · [Download](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.7)

| Before | Now |
| --- | --- |
| The home timeline showed only the first five pending items, so changes left by installing and upgrading filled it and a scan from outside was pushed under “plus N earlier records” | Attacks and probes from other addresses are listed first in that column, blocked or recorded, with the address and what happened to it; on the timeline outside activity sorts before changes made here |
| The install scripts a package manager writes to `/var/tmp/rpm-tmp.*` were reported as “a script in a temp directory was run” | Recognised as the package's own script, recorded with a note only |
| After a system upgrade, services still running their old file (systemd-journald, plymouthd) were reported as suspicious processes | A deleted executable whose system path now holds a root-owned replacement is not reported; programs in temp directories and deleted files elsewhere still are |

## v0.2.6 · December 30, 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.6) · [Download](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.6)

Works as soon as it is installed; no list of commands to look at the console.

| Before | Now |
| --- | --- |
| After installing you had to run `enable-audit` and reload nginx and PHP yourself before a web shell could be seen | A first installation brings the audit tools, opens the audit input and reloads nginx and PHP once, without stopping the websites |
| The download gave no sign of progress, and started over after a drop | Shows the percentage, megabytes done, speed and time left, and carries on after a dropped connection |
| Installation failed when port 18083 was taken | Picks the next free port |
| The console listened on this machine only, so people without SSH could not get in | New installations open `https://server-ip:port/entrance` in a browser: the HTTPS certificate is made on the server, the entrance is a random path and without it every request is a bare 404; the token is still required. The server's own firewall is opened too. The cloud provider's firewall must allow the port in its own console |
| Too many commands to remember | `donghuang` opens a menu: where to log in and the token, a check, the entrance, the token, the port, browser access, upgrade, logs. Choose 1 when you forget the address or token |
| `doctor` printed a long mix of English field names and sentences | One screen: ✓ for fine, then only what you have to do; the rest is said once as nothing to act on |
| After changing the port you had to rebuild the tunnel and check the firewall | With browser access on, the firewall rule moves too, and it says to allow the new port in the cloud firewall |

Upgraded installations keep the console on this machine. Run `sudo donghuang web on` once to open it in a browser. Uninstalling takes back only what Donghuang opened: the firewall port and the audit input.

Two new outbound requests: `curl https://safe.anyroute.top/cdn-cgi/trace` is used only when the server does not know its own public address, to show the login address (that page returns the visitor's own address to anyone and nothing is sent to it); and showing the address or connecting the audit asks `safe.anyroute.top` once. Install with `--local-only` to avoid both.

Fixed a problem that existed since the open source release: an SSH tunnel on a local port other than 18083 was told Invalid local console host.

### Tested

- All automatic tests pass, including the race detector and the script tests.
- A fresh install on Ubuntu 24.04; an upgrade and then uninstall and reinstall on Alibaba Cloud Linux 3 (BT panel, nginx, PHP 7.4). Browser access, the entrance, changing the entrance and switching browser access on and off were each checked.
- The arm64 package was built and its contents checked, but not started on an arm64 machine.

## v0.2.5 · 28 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.5) · [Downloads](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.5)

Recommended for servers with rsyslog, above all Alibaba Cloud Linux 3 and other RHEL-type systems.

| Before | Now |
| --- | --- |
| rsyslog copied Donghuang's audit records into `/var/log/messages` and `/var/log/kern`, on some servers several hundred megabytes a day. | Installing or upgrading adds an rsyslog rule that stops the copies. The records in the system journal stay. Servers with a changed rsyslog setup or log forwarding are left alone and only told about it. [Details](../deploy/linux/README.md#audit-records-and-disk-space) |
| When a website started a shell, the alert did not show who was visiting. | It lists the IPs that visited the site within seconds of it, each with a block button. Being there at the same moment does not make someone the attacker, so nothing is blocked automatically. |
| For a few minutes after PHP or nginx was reloaded, a website that started a shell or connected outwards was not reported. | It is matched to its website at once and reported. |
| If the AI happened to be inspecting the site when it started a shell, the alert was put down to the AI and lowered. | It is no longer lowered. The same moment does not show who caused it. |
| The preview before turning on automatic blocking left out IPs that asked for attack-only paths, kept looking for secret files or scanned many ports. An IP that did two things was counted twice. | All of them are listed, each IP once, with a note that this is history and that turning blocking on does not block them afterwards. |
| “Inspect outgoing data” in the AI settings only showed the list of what is on the server. | The button now says that it previews this list. |

All documentation has been rewritten and is much shorter.

### Tested

- All automated tests on Linux, including the race detector and the script tests.
- Upgrading from v0.2.4, and removing and reinstalling: Alibaba Cloud Linux 3 (BT panel, WordPress) and Ubuntu 22.04. Rolling back to v0.2.4 and upgrading again: Ubuntu 22.04.
- On Alibaba Cloud Linux 3, 300 commands in a row were all recorded in the system journal, and none of Donghuang's audit records appeared in `/var/log/messages`. A WordPress site was made to start a shell, and the alert listed the IPs visiting at that moment.
- The arm64 package was built and its contents were checked, but it was not started on an arm64 machine. This version has not yet run for a long time on a server with real traffic.

### What it cannot do yet

- nginx, MySQL and Redis built by a panel are named, but their versions cannot be read.
- On Debian and Ubuntu, the running kernel is not compared with advisories.
- Guessing on a website slower than ten times a minute, or spread over many IPs, is not reported. The panel's own sign-in log is not read.
- Changed files are not searched for malicious code.

## v0.2.4 · 24 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.4) · [Downloads](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.4)

Recommended for Alibaba Cloud Linux 3, servers with the BT (Baota) panel, and PHP sites. Earlier versions missed events there and raised the same false alarms again and again.

| Problem in earlier versions | Now |
| --- | --- |
| On Alibaba Cloud Linux 3, one restart could be listed as thousands of tasks. Below 4 GB of memory the result exceeded the save limit and the vulnerability page stayed empty. | One line per package. On the test host, 2,155 fixed advisories among 949 packages were grouped into 342 packages and the page works. |
| The index of Alibaba kernel advisories was close to the read limit. Beyond it, the running kernel could no longer be checked. | The limit is higher. |
| Only the first new listening port was reported. Later ones were lost. | Each change has its own record. A program that cannot be read is not reported as replaced. |
| WordPress and similar sites answer a wrong password with 200, so guessing went unseen. | Guessing is recognised by behaviour: ten or more sign-ins a minute from one source, all answered alike. If the source is then let in, that is a separate high alert. |
| PHP and nginx processes older than the audit switch-on are never recorded by the kernel, yet they were shown as covered. | They are named, with the way to get them recorded. [Details](../deploy/linux/README.md#audit-records-and-disk-space) |
| A script dropped during a plugin installation was one of thousands in a count. | Its path is listed first and it can be quarantined from there. |
| A site that sent one mail was reported for starting a shell. A single name lookup counted as a danger. | Mail sent through the system mail program is only noted. Everyday connections are listed as routine. Unusual ports and the cloud credential address still raise an alert. |
| One outdated package filled dozens of rows. Advisories for PHP 7.4 said that no fix existed. | The list shows one row per update and names the PHP branch that has the fix. |
| nginx and MySQL built by the panel, and programs in containers, were not checked, and the page did not say so. | They are named above the list, with their paths. |
| Posture advice named Debian paths. On panel hosts every site was said to have no log. | Advice names the files and restart command found on the host. Site configuration is read the way the server reads it, and a default site without a log is pointed out. |
| A kernel upgrade only asked for a restart, and the old kernel stayed on the machine | The task says to restart; once the new kernel is running, old kernels that can be removed are listed with how to remove them. |
| After a restart, upgrade or rollback the program reported its own posture requests as someone scanning the site, and backup files left by a rollback as new start-up files | Its own requests and backup files that systemd does not read raise no alert. |
| Rolling back to an older version after a crash could leave it unable to start because of the newer record format | The records not yet written out are merged into the state file before going back. |
| Installing again within a minute of a removal failed with "port in use" | It can be installed again as soon as no program listens on the port. |
| The English console showed alerts, posture and receipts in Chinese. | Everything the host writes has an English reading. The model is asked to answer in the console's language. |

On the same test server, a full scan went from about 7 minutes to two and a half.

Upgrades from v0.2.3 were tested on Alibaba Cloud Linux 3 (BT panel, nginx, MySQL, WordPress), Ubuntu 22.04, Ubuntu 24.04 and Debian 12. Removing and reinstalling was tested on Alibaba Cloud Linux 3, rolling back on Ubuntu.

## v0.2.3 · 23 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.3) · [Downloads](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.3)

Recommended if your sites write PHP cache files or you run Ubuntu 24.04. Earlier versions could write hundreds of gigabytes while recording one cache file that kept changing.

| Problem in earlier versions | Now |
| --- | --- |
| A site that rewrote one cache script every second caused a full state save each time and pushed older evidence out. | Repeats are counted on one alert and sampled at least every ten minutes. In the same ten-minute lab storm, disk writes fell from 309 MiB to 6.2 MiB for file names not seen before, and to 2.6 MiB once the pattern was known. A script with a different name still gets its own evidence. |
| Audit rules were loaded, so auditing was shown as active. On Ubuntu 24.04 the journal does not receive audit records by default, so site script writes went unseen. | `doctor` and the console report delivery separately. `sudo donghuang enable-audit` opens reception after showing its effect. |
| Some advisories from the OSV feed were never read, and query receipts grew with every scan. | Every advisory is read, with one receipt per finding. |
| On Debian, fixed advisories filled the list. A host with 1,205 packages could not finish its scan. | Fixed advisories are grouped by package. The same host finishes in 23 seconds. Its default list went from 1,004 entries to 61, with 15 that need an upgrade or restart first. |
| A replaced library marked every package of a service as needing a restart. | Only the package that owns the old file is marked, with the service to restart. |
| Debian 12 refuses kernel tracepoints, so process starts were not followed. | The agent uses the kernel process connector instead. [Limits](../deploy/linux/README.md#check-first) |
| Below 2 GB of memory, background scans could pause and never resume. Small hosts also scanned more often than large ones. | Both fixed. |
| English text ran into the values next to it, and the recommended action was always Chinese. | Both fixed. Other server messages are still in Chinese. |

Installing, upgrading and rolling back were tested on Ubuntu 24.04, Ubuntu 22.04, Debian 12 and an emulated arm64 Debian 12.

## v0.2.2 · 17 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.2) · [Downloads](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.2)

- A changed website script or an advisory can no longer trigger an AI emergency stop on its own. Two different system audit records are needed, and they are checked again just before stopping.
- The audit rules for outward connections cover IPv4 and IPv6 only, and no longer record traffic between local processes.

Installing, upgrading from v0.2.1, rolling back, and refusing a package with a damaged signature or contents were tested on Ubuntu 24.04.

## v0.2.1 · 17 December 2026

[Source](https://github.com/1994qrq/donghuang-host/tree/v0.2.1) · [Downloads](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.1)

- Host-wide AI grants are narrower: the AI may block an IP for a while and upgrade installed packages, but no longer restart services or stop containers. **Host-wide grants given on v0.2.0 stop working.** If you need one, confirm it again in a root terminal on the server.

## v0.2.0 · 17 December 2026

First public release. [Downloads](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.0)
