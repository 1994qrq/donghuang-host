**English**　 [简体中文](README.zh-CN.md)　 ·　 [Website](https://safe.anyroute.top/en/)　 [Guide](https://safe.anyroute.top/en/guide/)　 [Release notes](docs/RELEASES.md)　 [Downloads](https://github.com/1994qrq/donghuang-releases/releases/latest)

[![Donghuang · Open source security for Linux servers](docs/brand/cover-en.svg)](https://safe.anyroute.top/en/)

Donghuang is security software for Linux servers, made to deal with AI attack tools.

Give an AI pentest tool such as ARTEX a web address and it works on its own: it walks directories, looks for APIs, guesses passwords, tries known holes and uploads backdoors, for hours if need be. It is in no hurry. It may send three or four requests a minute, each to a different path, and look much like an ordinary visitor. Counting requests per minute rarely finds it.

Donghuang answers with these:

- **[Attack patterns](#attack-patterns)**: each IP is followed for 30 minutes, so slow probing shows up too.
- **[Decoys](#decoys)**: 40 paths that only attack tools ask for. One request raises an alert and can get the IP blocked.
- **[AI patrol](#ai-patrol)**: the AI looks around the server by itself for holes in the system and in your programs.
- **[The Thirty-Six Stratagems](#the-thirty-six-stratagems)**: what to do about it. Each action is named after one.

A new installation only alerts and blocks nobody. Without an AI model everything except the patrol still works. The console is in English and Chinese.

![Two SSH alerts in the console](docs/brand/replay-en.png)

*The console with data from the [demo script](scripts/demo.py): nine failed sign-ins from one address, then a successful one with a public key.*

## Attack patterns

| What the tool does | How Donghuang notices |
| --- | --- |
| Goes slowly, a different path each time | The requests of each IP are remembered for 30 minutes, across all sites on the server |
| Looks for secret files, backups, API documents | Three different paths of this kind count as a scan |
| Guesses passwords | Counts failed SSH sign-ins. For login pages such as WordPress, which answer a wrong password with a normal page, it checks whether the IP keeps hitting the login page |
| Guesses SSH logins from many IPs at once | Twenty failures from five or more IPs within two minutes raise an alert of their own |
| Scans ports | Counts the ports it touched, from the firewall log |
| Gets in | A site that starts a shell, a new script in a site folder, an outgoing connection, a new port, a new start-up entry, a scan of the internal network |

None of this needs AI, and none of it trusts what browser the visitor claims to be.

One simulated run on a test machine, v0.2.5 with automatic blocking on:

- One request every 15 seconds, a new path each time, posing as Chrome. The 12th request was the third to a sensitive path. The IP was blocked then, 2 minutes and 48 seconds after the start.
- Another IP browsed normally and then asked for one decoy path. When it came back 15 seconds later, it could no longer connect.
- At the same time one IP was reading pages normally and another kept following dead links. Neither was blocked.

## Decoys

Donghuang watches 40 paths such as `/actuator/env`, `/.env.backup`, `/www.zip` and `/shell.php`. People and search engines do not ask for them. The word lists of attack tools contain them all.

No fake files are put on your server. The site answers with its usual 404, so the visitor sees no difference and gets nothing. One request is a high-risk alert, and with automatic blocking on, the IP is blocked at once.

If your site really has a file of that name and serves it, the request does not count as a decoy hit.

## AI patrol

Add your own model first and agree to send it log excerpts. There are two ways to use it:

- **One inspection.** Under Inventory → Posture, press “Start AI inspection”. The AI decides what to look at and in which order, and what it finds decides the next step. It has 18 read-only tools to read files and logs, inspect processes, go through sign-ins, search code, and see ports and firewall rules. One inspection takes up to 24 rounds with up to 8 lookups each. It changes nothing.
- **All the time.** Turn on “Autonomous protection”. Open ports, installed software, known vulnerabilities, scheduled tasks, start-up entries and high-risk alerts then join its queue. It checks every 30 minutes by default, and you can set anything from 5 minutes to a day. A new high-risk alert is looked at sooner.

It looks for two kinds of holes. The first is in the system and its software: installed packages are compared with the official advisories every six hours, and that works without AI. The second is what no list contains, such as a database without a password, backups and source code left in a website folder, or a port that should not be public. Every problem it reports must point to something it really looked up. Otherwise it is dropped.

Autonomous protection may block an IP for a while and upgrade installed packages. That is why you have to confirm it once in a root terminal on the server. A click in the browser is not enough. For restarting a service, changing a file or ending a process it can only make a suggestion, and you confirm it. Stopping a service is a separate switch, off by default.

You can also just ask it “any odd sign-ins last night?”. It looks first and then answers.

## The Thirty-Six Stratagems

Each action is named after one of the Chinese [Thirty-Six Stratagems](https://en.wikipedia.org/wiki/Thirty-Six_Stratagems). Six work today:

| Stratagem | When | What it does | Can it be undone |
| --- | --- | --- | --- |
| 隔岸观火 Watch the fire from across the river | Just installed, and you do not know yet what is normal | Watches and records, does nothing | Nothing to undo |
| 以逸待劳 Rest while the enemy tires | Someone connects too fast | Limits how fast each IP may connect to a port, TCP or UDP | Yes, or it expires |
| 关门捉贼 Shut the door to catch the thief | Someone is attacking | Blocks the IP. What is blocked automatically is listed below | Yes |
| 空城计 The empty fort | A service only for your own people, such as SSH, a panel, an admin site or a database | Lets only the IPs you enter reach the port. Works on any TCP or UDP port open to the outside, but not yet on ports published by Docker | Yes, or it expires |
| 上屋抽梯 Take away the ladder | An unknown file, process or start-up entry on the server | Quarantines the file, ends the process, disables the start-up entry. The AI may only suggest it, you confirm | Files and start-up entries yes, processes no |
| 走为上计 Retreat is the best option | A service has been taken over | Stops that service. SSH, networking, logging and Donghuang itself are never stopped | You can start it again |

![The stratagems in the console](docs/brand/strategies-en.png)

*Protection → Strategies in the console. The two uses of the block are from the simulated attack above.*

What leads to an automatic block:

- **Once automatic blocking is on**: guessing SSH logins, and hammering services with a login such as databases, remote desktop or FTP.
- **If you also tick the second option**: port scans, repeated attacks on a site, hunting for secret files and backups, touching a decoy path.
- **Alert only, you block it yourself**: guessing website logins.

The first block lasts 10 minutes. If the address comes back within seven days, the next ones last 1, 6 and 24 hours and end by themselves. From the fifth on, the address stays blocked until you lift it. Addresses on your allowlist are never blocked. Automatic blocking only ever blocks an address. It never closes your ports.

The other thirty are marked “Planned” in the console and do not work yet. Most of them are about decoys, for example a [fake pass](https://safe.anyroute.top/en/lab/06/) without any rights: whoever uses it gives themselves away.

## Install

Run this in Bash **on the server**. Open a second SSH session first and keep it open, in case something goes wrong.

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "516e70ef6de7a8780fb3f90302850f6be106f8a342147d73e95be05dc012b6d8  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

The command checks the SHA-256 of the install script. The script checks the signature of the package and installs the latest stable release. While downloading it shows the percentage, speed and time left, and carries on after a dropped connection. Missing dependencies, system auditing and the reload of web servers are taken care of by the installer, which then tells you what it did.

You need systemd 235 or later, Python 3.10 or later, nftables and root access, on amd64 or arm64. It has been tested on Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Alibaba Cloud Linux 3 (with the BT/Baota panel). Recent Rocky, Alma, RHEL and Anolis are recognised but have not each been tested. CentOS 7 does not work. For a server without internet access, a specific version, or checking the signature yourself, see the [installation guide](deploy/linux/README.md).

## Open the console

A new installation opens the console in your browser, with no SSH needed. Upgraded installations stay reachable from this machine only until you run `sudo donghuang web on` once.

1. In your cloud provider's web console, open TCP port 18083 for this server in its firewall (security group). Only the provider can do this step.
2. On the server run `sudo donghuang` and choose 1. It shows the address, like `https://your-server-ip:18083/entrance`. The last part is the entrance; without it every page is a bare 404. Run the command again whenever you forget it.
3. Open that address in a browser. The first time the browser warns that the certificate is not trusted: the server made it itself. Choose the advanced option and continue.
4. Enter the token the same command shows. The token is the administrator's key. Do not send it to anyone.

To keep the console on this machine only, run `sudo donghuang web off` and use an SSH tunnel as before:

```bash
ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
```

Then open `http://127.0.0.1:18083`. Installations made with `--local-only` are reached this way too.

If you cannot connect, run `sudo donghuang doctor` on the server for a check-up. More in [common problems](docs/OPERATIONS.md).

**Before you turn on automatic blocking**, add your own IP under Protection → IP allowlist.

## Before you rely on it

- **It is not a WAF.** It reads logs. It learns about a request after the website has received it, so it cannot stop the first one, only what follows. You still need updates and backups.
- **It blocks IPs.** An attacker who switches to another IP has to give themselves away again before that one is blocked.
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
