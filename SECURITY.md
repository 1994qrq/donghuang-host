**English** · [简体中文](SECURITY.zh-CN.md)　/　[Donghuang](README.md)

# Security policy and operating boundaries

## Report a security issue

If private reporting is enabled, open **Security → Report a vulnerability** in the project repository. Otherwise email the maintainer, **七安**, at [pinkhani32@gmail.com](mailto:pinkhani32@gmail.com) with a **non-sensitive request for contact**. Agree on a way to share details before sending evidence.

Include the version, architecture, configuration and permissions required, expected behavior and observed impact. Keep credentials, customer data, raw logs, backups, and reachable management addresses out of public issues and the initial email.

## Console and host privileges

Use SSH forwarding after verifying the host identity, or a protected management endpoint you control. Loopback binding does not protect a compromised server, browser or administrator device. The bearer token conveys administrator authority. Remembering a session stores the token in that browser tab's session. Never put it in a URL. Support and AI investigations do not need it. If exposed, rotate it from a trusted terminal and review grants and action receipts.

The `donghuang-host` account runs with capabilities including `CAP_NET_ADMIN`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE` and `CAP_PERFMON`. Compromise can expose sensitive files and process information, change network rules, affect evidence and settings, and submit requests to privileged helpers. `ProtectSystem=strict` does not make such a compromise read-only. Treat it as a serious host incident and corroborate findings with evidence from another system.

`service-control.py` checks protected directories, package ownership and protected units. It limits service stops to 6 per hour and other controlled operations to 30 per hour. Quarantine holds at most 200 items, up to 512 MiB per file. System, boot, runtime and log paths have additional protections. A single allowed action can still disrupt service. Restoration must not overwrite a new file. Terminating a process cannot be undone.

## Command lines and storage

Linux execution auditing can record entire command lines in `EXECVE` and `PROCTITLE` records. `donghuang_user_exec` covers sessions marked as root or with `auid >= 1000`, excluding unset IDs. Long-running services can inherit that ID. `donghuang_service_exec` covers selected service identities and root shell executions. The same rule does not necessarily match each child command.

Records can reach the journal, `/var/log/messages`, `/var/log/kern`, `/var/log/audit/audit.log`, forwarding destinations and backups, depending on the kernel, auditd and rsyslog. Console redaction cannot change records already stored by the host.

Use a concealed prompt, standard input or a permission-restricted file supported by the application. Never expand secrets into `curl -H`, a URL, `env NAME=value command`, or child arguments. Quoting a command or clearing shell history is insufficient. If credentials were recorded, plan rotation and check access to logs, forwarding and backups. Avoid disrupting an active observation window inadvertently.

Journald's `SystemMaxUse` limits retention, not daily bytes written. A small limit may shorten the replay window. Choose it based on your own recovery and audit needs. The installer leaves `journald.conf` to you.

## Connectivity and investigations

Online advisory checks are on by default, independently of model configuration. They can refresh feeds and send installed package ecosystems, names and versions to OSV. Review outbound policy before installation. An unavailable source, unverified applicability, incomplete coverage and an empty result are different outcomes.

When permitted, a model may receive redacted service details, log summaries, paths, commands, configuration and file excerpts. Redaction cannot recognize every business secret. Review the provider, retention, costs and data boundaries before granting access. Do not include secrets in prompts. Text from files, pages, command lines and logs can be untrusted. A model proposal neither authorizes an action nor proves it ran.

The optional `http_get` tool is off by default. Only an administrator should register an exact, side-effect-free request after checking upstreams and response sensitivity. A local first hop does not establish a local upstream, and observing TLS does not verify site identity. Inventory, feed updates and provider connections have separate policies. See [the HTTP check boundary](docs/ARCHITECTURE.md#optional-http-checks).

## Response authority

| Control | Allowed scope | Operator responsibility |
| --- | --- | --- |
| Observation | Collect, correlate and report | Blocking is off on a fresh installation. |
| Deterministic blocking | When enabled, apply source rules subject to the allowlist and expiry. No model required. | Verify shared egress, proxies and management access first. |
| Scoped grant | Only registered targets and authorized plans | Review directories, allowed actions and recovery limits. |
| Host-wide autonomy | Evidence-based temporary blocks; constrained plans for upgrades of installed packages | Service restarts, container actions, file rewrites, lifting restrictions, restoration, quarantine, process termination, port restrictions and routine service stops require owner judgment. |
| Emergency stop | Separate switch; requires two distinct local audit events in 30 minutes for the same asset and service (shell execution plus script write or outbound connection), protection checks, quota and model review. Evidence and permission are rechecked before execution | Pausing autonomy does not turn this off. |

Host-wide grants and grants containing root commands require review in a trusted interactive root terminal. v0.2.2 and later require host-wide declaration v3. Earlier host-wide grants stop working until reviewed and reissued from a root terminal. Separately enrolled scoped permissions can remain effective. [Review and revoke](deploy/linux/README.md#review-and-revoke-grants) anything no longer needed. Pausing does not retract accepted work. Package updates, restarts and container stops can interrupt service. Restoring files cannot reverse all database changes or external effects.

The default budget is 300 background model requests per UTC day, plus 30 reserved for high risk. It counts retries, fallback providers and background availability checks. Manual conversations, settings tests and advisory classification are separate. A request quota is not a spending cap.

## Releases and recovery

Refresh the console after upgrading. To enable or resume autonomy through the API, review `authorization.policy_sha256` from `GET /api/v1/autonomy` and pass it as `policy_sha256` alongside the current control revision, confirmation and scope. Stale views, expired grants and mismatched digests are rejected. Pausing remains available without a policy digest.

Verify the installer independently before using it to check the signed manifest, architecture, version, digest and build identity. The stable channel floor is `v0.2.0`; that is not a trusted timestamp or complete replay protection. An offline installer cannot learn of new keys or revocations. Do not upgrade from untrusted attachments or links in alerts or chats.

An unbound build cannot fetch online releases. Local and signed offers are verified separately. An environment variable cannot supply the reviewed repository binding. [Verify releases and prepare backups](deploy/linux/README.md#verify-a-signed-release-offline). Software rollback cannot reverse business effects. If a previous version cannot read the state, preserve the files and receipt instead of forcing a downgrade.
