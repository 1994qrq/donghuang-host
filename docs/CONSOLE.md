**English** · [简体中文](CONSOLE.zh-CN.md)　/　[Donghuang](../README.md)

# Finding your way around the console

Three things to do the first time:

1. Add your own IP under Protection → IP allowlist. Until then neither manual nor automatic blocking works, so that you cannot lock yourself out.
2. At the bottom of Settings, under “Actual sensor coverage”, check that the access log of each website is being read.
3. Go back to the Inbox and see what has been reported since the installation.

Then decide whether to turn on automatic response in Settings.

You can switch between English and Chinese on the sign-in page and at the top right. Raw log lines and earlier AI replies are not translated.

## The pages

| Page | What you find there |
| --- | --- |
| Home | Whether anything needs attention, and whether logs are being read |
| Inbox | What is waiting for your decision. Start with Urgent |
| Changes | What changed on the server: files, ports, start-up entries, packages |
| Protection → Actions | Which IPs are blocked now and until when, and past actions |
| Protection → IP allowlist | IPs that are never blocked |
| Protection → Repairs & backups | Repairs suggested by the AI, and the backups made before a change |
| Inventory → Assets | Open ports and the program behind each |
| Inventory → Vulnerabilities | Packages that need an upgrade |
| Inventory → Posture | Weak spots in the configuration, with how to fix them |
| AI assistant → Chat, Models | Ask questions; enter a model provider |
| Expert → Raw alerts, Graph | The original record of every alert. You rarely need it |
| Settings | Automatic response, detection thresholds, log coverage |

## What to look at when an alert arrives

**Someone is guessing SSH passwords.** A server with a public IP sees this almost every day. With automatic response on, the address is blocked. Signing in with keys only is better still.

**Signed in after many failures.** Look at this at once. Check whether it was you or a colleague. If not, someone is in: replace the password and keys of that account, then open Changes to see what happened after the sign-in.

**A website started a shell.** Some website programs and plugins do this in normal use. It can also mean that the site has been broken into. Press “Review and act” to see the command and the script that ran it. The page lists the IPs that were visiting the site at that moment, each with a block button. **Being there at the same moment does not make someone the attacker.** It may be an ordinary visitor, so Donghuang never blocks anyone automatically for that.

**A new script in a website folder.** Usually fine if you have just updated the site or installed a plugin. Compare the time and the file name. If neither fits, quarantine it. A quarantined file can be put back later.

**A new open port.** See which program it is. An address of `127.0.0.1` cannot be reached from outside.

When you are done, archive the item to clear it from the Inbox. If it happens again, it is reported again. Blocked IPs are listed under Protection → Actions.

## Numbers that are easy to misread

- **One item can hold many alerts**, so the Inbox shows far fewer entries than Raw alerts.
- **A packet count of 0 does not mean the block failed.** It stays at 0 if the address never came back.
- **The journald rate covers every log on the server**, not only Donghuang's. Do not add it to the other numbers.
- **Programs marked as not checked above the vulnerability list** are nginx or MySQL built by a server panel, or programs in containers. They are not in the system's package list, so look up their versions in the panel or the image.

For anything else, see [common problems](OPERATIONS.md).
