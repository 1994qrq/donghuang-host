**English** · [简体中文](OPERATIONS.zh-CN.md)　 /　 [Donghuang](../README.md)　 [Console guide](CONSOLE.md)

# Your first shift

Start with an event you can explain, such as the SSH session you just opened. Match the account, time and source before deciding which controls to enable.

## The console will not open

| Symptom | Next step |
| --- | --- |
| Installation finished, but my browser cannot connect | On the server, check the port with `sudo donghuang status`. [Forward it over SSH](../deploy/linux/README.md#first-sign-in) from your computer and leave the terminal open. Keep the console off the public Internet. |
| Local port already in use | Change the first port in the forwarding command to an available one, such as 28083. Use that port in your browser. The second port must match the server’s console port. |
| Token rejected | Verify the destination host first. An installed server uses `sudo donghuang key`. The demo has a temporary token file. Keep the token out of URLs, command arguments and support tickets. |
| Stale snapshot or disconnected | Check the SSH session and run `sudo donghuang doctor` on the server. Treat displayed data as a snapshot until reconnected. Check receipts before retrying an action. |

## Which numbers matter?

**Start with the Inbox.** If seven items contain five pending decisions, three of them urgent, there are five decisions to make. Raw alerts, repeated observations and grouped items use different units.

**Check coverage.** A healthy collector might still miss a site. Check access logging, file permissions, shared logs, rotation times and current lag. A cumulative gap counter does not tell you whether the collector is currently behind.

**Review the outcome.** An alert marked as previously blocked records an earlier action. Look under **Protection → Actions** for the current rule, expiry and counters. An active rule can have zero drops if there has been no new matching traffic.

## Four situations worth a second look

| Record | What it establishes | What to verify |
| --- | --- | --- |
| Same container name after deployment | The instance ID or start time changed | Check deployment approval, timing and action receipts. A matching name is insufficient for a permanent exception. |
| A process refers to a different file after an update | Its executable differs from the current file on disk | Compare process start, package installation and file provenance. Plan any restart in a maintenance window with a second login route. |
| A line above the vulnerability list says that a program was not checked | nginx or MySQL was built by a hosting panel, or the program runs in a container, so it is in no package list | Look up its version in the panel or image and compare it with the vendor's advisories. Absence from the list does not mean absence of vulnerabilities. |
| A web script changed | A file operation was observed. A writer may have been captured. | Compare the directory, extension, writer and release window. A cache-like name does not establish trust. Leave unresolved items open. |

## Vulnerabilities and disk use

- **The feeds are available but the scan is partial.** Check the installed version, running version, package origin and applicability conditions. A distribution backport may keep the upstream version. A missing fix record does not rule out exposure.
- **The compressed file is small but the console warns about capacity.** Compare logical size, stored size, item count and write budget. The expanded result must fit. Preserve the previous snapshot. [Capacity and rollback](../deploy/linux/README.md#snapshot-capacity-and-rollback)
- **Device writes exceed process writes.** The journald figure includes every source on the host. Compare process, log and device counters over the same window without adding them. Include audit rules, databases and application logs in retention planning.

## Before enabling automatic actions

Keep a second login route. Check the management address, blocking rules, model data export, autonomous grants and emergency stop switch separately. If every disruptive action needs human review, also check existing scoped grants, package upgrades and emergency stops. Pausing a feature does not cancel accepted work.

[Review and revoke grants](../deploy/linux/README.md#review-and-revoke-grants) · [Deployment and recovery](../deploy/linux/README.md) · [Get help](../CONTRIBUTING.md)
