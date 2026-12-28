**English** · [简体中文](ARCHITECTURE.zh-CN.md)　/　[Donghuang](../README.md)

# How it works

This page is for people who want to read the source or know why Donghuang decides the way it does. You do not need it for daily use.

## Parts

Donghuang has three parts, all installed on your server:

- **The main program, `donghuang-host`**, written in Go. It reads logs, decides, blocks IPs and serves the console. It runs as an ordinary account.
- **Several Python helpers** that run as root. They stop services, quarantine files, upgrade packages and update Donghuang itself. Each checks a request again before acting.
- **The console**, a React page built into the main program.

Where the data comes from:

| Source | What it is used for |
| --- | --- |
| SSH sign-ins in the system log | Guessing, and sign-ins that succeed after it |
| Website access logs | Vulnerability scans, probing, guessing on login pages |
| Kernel audit records | A website that runs a command, writes a script or connects outwards |
| Firewall log | Port scans |
| `/proc` and process events | New ports and processes |
| Regular comparison of key files | Changes to start-up entries, scheduled tasks, SSH keys and system accounts |
| Package list and official advisories | Software that needs an upgrade |

## From a log line to a block

The main program keeps reading the logs and counts by source IP and time window. At the threshold it raises an alert. If automatic response is on, the source is a public IP and it is not on the allowlist, it writes an nftables rule with an expiry. The kernel removes the rule when it expires. From the fifth block within seven days there is no expiry, and you lift it yourself.

| What triggers an automatic block | Default |
| --- | --- |
| Failed SSH sign-ins | 8 within 2 minutes |
| Attack requests to a website | 5 within 1 minute |
| Asking for paths that only attackers look for, or repeatedly for secret files, backups and diagnostic pages | Counted over 30 minutes |
| Port scan | 32 different TCP ports |

Asking for many pages that do not exist is recorded but not blocked, because crawlers and dead links do that too. An IP is never blocked automatically only because it was there at the time of an alert.

All of this is based on logs, so it always happens after the request.

## How alerts become one item

Alerts from the same source, about the same site and close in time go into one Inbox item. A file that is rewritten again and again only raises a counter, with a sample kept from time to time. Otherwise a cache file that changes every second would fill the disk.

## When a new site appears

The list of services on the server is refreshed every 3 to 5 minutes, less often with little memory. Changes in a site's configuration are normally read again within about a minute.

The main nginx configuration, separate site files, `include` with absolute paths and links in `sites-enabled` are read. A log path built from variables cannot be read and has to be entered by hand. Donghuang only reads configuration files. It never runs the website's programs.

## Where data is kept

Everything is in `/var/lib/donghuang-host`. There is no external database.

The main state file is normally only appended to, and merged into one complete file from time to time. Scan results with more than 4,096 entries are compressed. Both are checked before and after writing. If a check fails, the old file stays, an error is shown, and an empty result never replaces it.

An older version may not be able to read a newer format. That is why you roll back with `donghuang-update --rollback`: it stops the service and converts the data to something the older version can read, or refuses if it cannot. Do not simply replace the program file.

The empty files `snapshot-codec-gzip`, `state-delta-port-sweeps`, `state-delta-sensor-gzip` and `state-delta-event-batches` in the package tell the updater which formats that version can read.

## API

You can call the API the console uses, with the header `Authorization: Bearer TOKEN`.

To turn on autonomous AI protection through the API, send the `authorization.policy_sha256` returned by `GET /api/v1/autonomy`. It shows that the grant you looked at is the one in force. If it does not match, the request is refused. Pausing does not need it.

In the vulnerability API, `general_coverage_counts` counts general checks, `target_coverage_counts` counts checks of particular programs, and `coverage_counts` is the sum of both.

## Letting the AI open a local web page

This is off by default. If the AI should be able to check what a page really returns, an administrator has to register each request on the server, with a systemd drop-in for `donghuang-host.service`. This example allows a single health check on local port 8080:

```ini
[Service]
Environment='DONGHUANG_ASSISTANT_HTTP_TARGETS=[{"address":"127.0.0.1","port":8080,"scheme":"http","host":"app.example","method":"HEAD","path":"/health","max_count":1}]'
```

Then reload systemd and restart Donghuang. Only `GET` and `HEAD` work. Address, port, host and path must match exactly, the request may be used once by default, and redirects are not followed. Services that listen only on `127.0.0.1` and tunnel entry points cannot be registered. Do not register an address that carries a secret or changes data when visited.
