**English** · [简体中文](CONTRIBUTING.zh-CN.md)　/　[Donghuang](README.md)

# Issues and pull requests

False alarms, missed attacks, failed installs, pages that are hard to follow: open an [issue](https://github.com/1994qrq/donghuang-host/issues) in English or Chinese.

Please include:

- your distribution and CPU architecture, and whether a server panel is installed;
- the Donghuang version and how you installed it;
- what you did, what you expected and what happened instead;
- for an attack that was not reported, the approximate time and your time zone;
- the output of `sudo donghuang doctor --json`. It holds versions, switches and counts. It has no logs, tokens, accounts or site names.

Do not post security holes in an issue. [Report them privately](SECURITY.md#report-a-security-hole).

## Clean a log before you post it

Replace `example\.com` with your domain and the path with your log, then run this on the server:

```bash
sudo tail -n 200 /var/log/nginx/access.log | sed -E \
  -e 's/[A-Za-z0-9.-]*example\.com/SITE/g' \
  -e 's/([0-9]{1,3}\.){3}[0-9]{1,3}/IP/g' \
  -e 's/[0-9a-fA-F:]*::[0-9a-fA-F:]*|([0-9a-fA-F]{1,4}:){5,}[0-9a-fA-F]{1,4}/IP/g' \
  -e 's#(https?://)[^/ "]+#\1SITE#g' \
  -e 's/\?[^ "]*/?.../g' \
  -e 's/[^ "\/]+@[^ "\/]+/MAIL/g' > share.log
```

IPs, domains, mail addresses and URL parameters are replaced in `share.log`. Times, paths and status codes stay, which is enough to look into a problem. Read it once more before posting and delete user names or order numbers left in paths.

Never upload tokens, passwords, configuration files, backups or the `/var/lib/donghuang-host` directory. Cover IPs and domains in screenshots too.

## Send code

Pull requests are welcome. Send typos, documentation and false-alarm fixes straight away. For anything larger, and above all for changes to what gets blocked automatically or what the AI may do by itself, open an issue first so that no work is wasted.

- One change per pull request. Say how it behaved before and how it behaves now.
- Run the tests listed under [Build from source](docs/BUILD.md#tests).
- Use reserved addresses such as `203.0.113.7` and `example.com` in tests and examples, never real ones. Real IPs in test code fail the automatic check.

By opening a pull request you confirm that you wrote the code or have the right to submit it, that it may be published under [AGPL-3.0-only](LICENSE), and that the author may also include it in a [separate written licence](COMMERCIAL-LICENSE.md). You keep your copyright.
