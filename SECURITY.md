**English** · [简体中文](SECURITY.zh-CN.md)　/　[Donghuang](README.md)

# Security

## Report a security hole

On GitHub, open **Security → Report a vulnerability**. The report is not public. If that does not work, write to [pinkhani32@gmail.com](mailto:pinkhani32@gmail.com). In the first mail, only say that you have something to report. We then agree on how to send the details.

Please give the version, the CPU architecture, how to trigger it and what it leads to. Keep the details, real passwords, customer data, raw logs and reachable admin addresses out of public issues.

## What each switch does

A new installation only alerts. You turn on everything below yourself, and each switch works on its own.

| Switch | What it does when on | Effect on your services |
| --- | --- | --- |
| Automatic response (Settings → Protection mode) | Blocks IPs that guess SSH passwords. With the second box ticked it also blocks IPs that scan ports or keep probing your sites. No AI needed | A wrongly blocked visitor cannot reach the server for a while. Put your own IP on the allowlist first |
| Sending logs to the AI (AI assistant → Models) | The AI may look at logs, processes, configuration and parts of files, then give an opinion. It changes nothing | None on the server. The text goes to the model provider you entered, at that provider's price |
| Autonomous AI protection, host-wide | With evidence, the AI may block an IP for a while and may upgrade packages that are already installed | A package's own scripts may restart services during an upgrade |
| Autonomous AI protection, per application | The AI may act only on the folders, services and commands you registered | Depends on what you registered |
| AI emergency stop | Stops a service that has been taken over | The service stops. See the conditions below |

For everything else the AI can only make a suggestion, and nothing happens until you confirm it. That covers restarting services, stopping or restoring containers, changing files, quarantining files, ending processes, restricting ports, lifting blocks and ordinary service stops.

**When an emergency stop can happen.** Within half an hour the same service has left two different system audit records: the web service started a shell, and it also wrote a script or connected outwards. The model must also conclude that the service has been taken over. Just before acting, the evidence and the switch are checked again. There are at most 6 stops an hour.

**Pausing autonomous protection does not turn the emergency stop off.** If the AI must never stop a service, check both.

Host-wide grants, and grants with root commands, have to be confirmed by you in a root terminal on the server. The web page cannot do it. Host-wide grants given on v0.2.0 no longer work and have to be confirmed again. [View and revoke grants](deploy/linux/README.md#view-and-revoke-ai-grants)

Background AI work is limited to 300 requests a day, plus 30 kept for high-risk events. Retries count, and the day follows UTC. Your own chats with the AI are not included. This limits the number of requests, not the cost.

## What it can do on the server

The main program runs as the ordinary account `donghuang-host`, with a few privileges: changing firewall rules (`CAP_NET_ADMIN`), reading every file (`CAP_DAC_READ_SEARCH`) and looking at other processes (`CAP_SYS_PTRACE`, `CAP_PERFMON`).

Work that needs root, such as stopping a service or quarantining a file, is done by a separate helper. The helper checks each request again. It does not touch system folders, boot files or protected services. It stops at most 6 services an hour and does at most 30 other actions an hour. Quarantine holds up to 200 files of up to 512 MiB each. A quarantined file can be put back. A process that has been ended cannot.

If Donghuang itself is taken over, the attacker can read sensitive files on the server, change firewall rules and change its alert records. In that case do not rely on the console alone. Compare it with logs kept somewhere else.

The console token is the administrator's key. Do not put it in a URL, and do not give it to anyone, including the author and any AI. On someone else's computer, do not tick “Remember for this tab only”. If it may have leaked, run `sudo donghuang reset-key` on the server to get a new one.

## What it sends over the network

- **Vulnerability checks, on by default.** It downloads advisories from the distributions, CISA, NVD and others, and sends the names and versions of installed packages to OSV. You can turn this off in the scan settings on the vulnerability page.
- **AI, off by default.** Only after you enter a provider and agree does it send log summaries, paths, commands, configuration and parts of files. Secrets and keys that it recognises are removed first. Those it does not recognise are missed.
- **Update checks.** When you press the button, it downloads version information from GitHub.

There are no usage statistics, and none of your data goes to the author.

Text in logs, web pages and files may have been written by an attacker to mislead the AI. If the AI says something has been done, that proves nothing. Look at the record under Protection → Actions.

## Secrets on the command line end up in the logs

To know who ran which command, Donghuang turns on the system's execution audit. The full arguments of a command are written to the system log, **including any password in them**, for example `mysql -pSECRET`, `curl -H "Authorization: ..."` or `VARIABLE=secret command`.

Use the program's own prompt, standard input or a configuration file that only you can read. Clearing the shell history does not help, because the log keeps its copy. The console hides such values, but it cannot change what the system has already written.

If it has already happened, change that password and check whether the logs were forwarded or backed up. On servers with auditd there is another copy in `/var/log/audit/audit.log`.

## How you know a package is genuine

The install command contains the SHA-256 of the install script. The script checks the signature, version and architecture of the package. It refuses anything older than v0.2.0 and all pre-releases. Do not upgrade from a link in an alert, a chat or an unknown page.

You can also [check the signature offline](deploy/linux/README.md#check-the-signature-offline). An old script kept offline cannot know whether the signing key has been replaced since.
