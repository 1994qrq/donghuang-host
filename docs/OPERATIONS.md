**English** · [简体中文](OPERATIONS.zh-CN.md)　/　[Donghuang](../README.md)

# Common problems

## The console does not open

| What you see | What to do |
| --- | --- |
| Installed, but the browser cannot connect | The console listens only on the server itself. [Start the SSH tunnel](../README.md#open-the-console) on **your own computer** and leave the window open. There is no need to open a port in the cloud firewall |
| The local port is in use | Close whatever uses `18083` on your computer, most likely a tunnel to another server. To keep it open, run `sudo donghuang port 28083` on the server, replace both `18083` in the tunnel command with `28083` and open `28083` in the browser. Changing only the first one does not work |
| The token is refused | Run `sudo donghuang key` on the server and look again. Make sure you are connected to that server. The demo's token does not work on a real installation |
| Old data, or “connection lost” | Check the SSH window first, then run `sudo donghuang doctor` on the server |

## Attacks on a website do not show up

At the bottom of Settings, check whether that site's access log is being read. Usual reasons:

- The site has no access log. Turn it on in nginx or in your panel.
- Several sites write to one log file, so Donghuang cannot tell them apart. Give each site its own log, or add `server_port` to a JSON log.
- The log is in an unusual place and was not found. Enter it under “Manual log mappings”, but only if the log belongs to a single site.

A newly added site usually appears within a few minutes.

## Shells and scripts from a website do not show up

Both need the system's audit records. Run `sudo donghuang doctor` on the server to see whether they arrive. A new installation opens it by itself. If not, run `sudo donghuang enable-audit`, which also installs the audit tools if they are missing.

The installer reloads nginx and PHP once, so their workers are recorded. PHP and nginx processes that were already running before the audit was opened are not recorded until they are reloaded, for example with `systemctl reload php-fpm`, or from the panel. `doctor` names the ones concerned.

## Blocking

**You blocked yourself.** Sign in from another network, such as a phone hotspot, or through your provider's web terminal, and add your IP to the allowlist. The block is lifted at once. If you do nothing, a first automatic block ends after 10 minutes.

**A blocked address still reaches the site.** Behind a CDN or another reverse proxy the traffic arrives from the proxy, so blocking the visitor's address on the server has no effect. Block it at the CDN.

**The attacker returns from another IP.** Each IP is counted separately and blocked one at a time. Donghuang cannot stop a flood from many addresses.

**Manual blocks stay after automatic response is turned off.** They are separate. Lift them under Protection → Actions.

## Vulnerabilities

**Upgraded, but still listed.** The running program may still be the old one. The entry says which service to restart. After a kernel upgrade, restart the server.

**“No fixed version”.** The distribution has not released a fix yet. Check whether the component can be reached from outside.

**“Not checked”.** The program was not installed by the system's package manager, so Donghuang cannot read its version yet. Look it up in the panel or the image.

**Only part of the scan finished.** Some advisory sources could not be downloaded. The next scan tries again. A vulnerability that is not listed may still exist.

## Disk space

Donghuang keeps its own data in `/var/lib/donghuang-host`. Its audit records go to the system journal. `journalctl --disk-usage` shows how much the journal uses.

On systems with rsyslog, v0.2.4 and earlier could make `/var/log/messages` grow quickly, because rsyslog kept a second copy of the audit records. v0.2.5 stops that. [Details](../deploy/linux/README.md#audit-records-and-disk-space)

## Still stuck

[Open an issue](../CONTRIBUTING.md) with the output of `sudo donghuang doctor --json`. It contains no logs, tokens, accounts or site names, but do look it over before posting.
