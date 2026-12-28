**English**　 [简体中文](README.zh-CN.md)　 ·　 [Website](https://safe.anyroute.top/en/)　 [Guide](https://safe.anyroute.top/en/guide/)　 [Release notes](docs/RELEASES.md)　 [Downloads](https://github.com/1994qrq/donghuang-releases/releases/latest)

[![Donghuang · Open source security for Linux servers](docs/brand/cover-en.svg)](https://safe.anyroute.top/en/)

Donghuang is security software for people who run their own Linux server: site owners, small companies, teams without a security person.

It watches sign-ins, ports, processes, website folders and website access logs. When someone guesses SSH passwords, scans your site for holes, or an unknown script turns up in a website folder, it tells you which IP it was, when, and what changed. You can block the address yourself or let it do that for you.

A new installation only alerts. It blocks nobody until you turn that on, and it works without any AI model. The console is in English and Chinese.

![Two SSH alerts in the console](docs/brand/replay-en.png)

*The console with data from the [demo script](scripts/demo.py): nine failed sign-ins from one address, then a successful one with a public key.*

## What it does

- **Notices attacks.** SSH password guessing, port scans, website vulnerability scans, guessing on website login pages.
- **Notices changes on the server.** A website that starts a shell, a new script in a website folder, a new start-up entry, a program that opens a port.
- **Blocks IPs.** By hand, or automatically if you turn it on. The first block lasts 10 minutes. If the address comes back within seven days, the next ones last 1, 6 and 24 hours and end by themselves. From the fifth on, the address stays blocked until you lift it. Addresses on your allowlist are never blocked.
- **Checks for vulnerabilities.** It compares installed packages with your distribution's advisories and tells you which package to upgrade and whether a restart is needed.
- **AI assistant, optional.** Add your own model and ask "any odd sign-ins last night?". It looks at the logs and processes on the server before it answers.

Automatic blocking only ever blocks an address. It never closes your ports.

## Install

Run this in Bash **on the server**. Open a second SSH session first and keep it open, in case something goes wrong.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "516e70ef6de7a8780fb3f90302850f6be106f8a342147d73e95be05dc012b6d8  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

The command checks the SHA-256 of the install script. The script checks the signature of the package and installs the latest stable release.

You need systemd 235 or later, Python 3.10 or later, nftables and root access, on amd64 or arm64. It has been tested on Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Alibaba Cloud Linux 3 (with the BT/Baota panel). Recent Rocky, Alma, RHEL and Anolis are recognised but have not each been tested. CentOS 7 does not work. For a server without internet access, a specific version, or checking the signature yourself, see the [installation guide](deploy/linux/README.md).

## Open the console

The console listens only on the server itself, so you reach it from your computer through SSH.

1. On **your computer**, run this with your own account and server in place of `admin@server.example`. Leave the window open.

   ```bash
   ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
   ```

2. Open `http://127.0.0.1:18083` in the browser on your computer.
3. On the server, run `sudo donghuang key` and paste the token it shows. The token is the administrator's key. Do not send it to anyone.

If you cannot connect, run `sudo donghuang status` on the server to see the service and port, or `sudo donghuang doctor` for a check-up. More in [common problems](docs/OPERATIONS.md).

**Before you turn on automatic blocking**, add your own IP under Protection → IP allowlist.

## Before you rely on it

- **It is not a WAF.** It reads logs. It learns about a request after the website has received it, so it cannot stop the first one, only what follows. You still need updates and backups.
- **No access log, no website alerts.** After installing, look at the bottom of Settings to see which sites' logs are being read.
- **Behind a CDN or another reverse proxy**, the server may only see the proxy's address. Leave automatic blocking for website attacks off in that case.
- **The vulnerability check goes online.** It may send package names and versions to [OSV](https://osv.dev/). The AI features send log excerpts to the model provider you entered, and only after you agree. Secrets are removed first, but some may be missed.
- **AI emergency stop is off by default.** If you turn it on, the AI may stop a service when there is strong evidence that it has been taken over. Leave it off if no service may ever be stopped.

[The security page](SECURITY.md#what-each-switch-does) lists what each switch does and whether it can affect your services.

## Look before you install

The website has a [small demo](https://safe.anyroute.top/en/#player) you can play with. To run the real console on your own Linux machine, get Go 1.26.12 and Python 3.10 or later, download the source and run:

```bash
go mod download
python3 -I -B scripts/demo.py
```

Open `http://127.0.0.1:18883`. The program tells you which temporary file holds the token. `Ctrl+C` ends the demo and removes its files. It installs no system service and contacts no other machine.

## Documentation

- [Install, upgrade, roll back, remove](deploy/linux/README.md)
- [Finding your way around the console](docs/CONSOLE.md)
- [Common problems](docs/OPERATIONS.md)
- [Permissions, data and reporting a vulnerability](SECURITY.md)
- [How it works](docs/ARCHITECTURE.md)
- [Build from source](docs/BUILD.md)
- [Release notes](docs/RELEASES.md)

## About

Written by 七安 (Qi'an). If something breaks or an alert looks wrong, [open an issue](CONTRIBUTING.md) in English or Chinese. Please remove IPs, domains and tokens from logs first. [Report security holes privately](SECURITY.md#report-a-security-hole).

Friends: [LINUX DO](https://linux.do/)

Licensed under [AGPL-3.0-only](LICENSE). [Commercial terms and trademarks](COMMERCIAL-LICENSE.md) · [Third-party components](THIRD_PARTY_NOTICES) · [Logos and images](docs/brand/README.md)
