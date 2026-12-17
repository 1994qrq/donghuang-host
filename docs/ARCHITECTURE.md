**English** · [简体中文](ARCHITECTURE.zh-CN.md)　/　[Donghuang](../README.md)

# From host evidence to a verified response

The agent, local state and console run on the host. A browser reads the console through a controlled connection. Privileged helpers check requests separately. Rules work locally without an AI provider; online advisory queries and model investigations have different data flows. See [data and privileges](../SECURITY.md).

| Stage | Input and result | What to check when evidence is missing |
| --- | --- | --- |
| Observe | Journal, application logs, file watches, kernel events, service and package inventories | Check activity, lag, lost records, ambiguous mapping and the last inventory. Silence does not prove inactivity. |
| Correlate | Associate events by time, observed source, listener, file and process identity | Summaries are not raw events. Missing records cannot establish an HTTP status or business outcome. |
| Decide | Independent rules; optional model explanations or proposals using authorized, redacted evidence | Confirm applicability, running version and target identity. Model claims do not replace evidence. |
| Act | Check preview, allowlist, expiry, grants and quotas; apply a network action or dispatch to a helper | An accepted request may not have succeeded. Inspect the job and current state before retrying. |
| Verify | Check receipt, active rule, drops, service health and follow-up results | No further traffic can mean zero drops. A block does not fix a vulnerable component. |

## Why counters differ

The overview reads a complete, timestamped snapshot. Attention items and sensors can refresh independently. Check the generation time, source state and delay when counts disagree. A web site is marked as monitored only when its log can be associated with it. A configuration file alone does not prove coverage.

Network samples are limited by protocol and source. Suppression counters describe omitted samples; they cannot reconstruct their contents. File monitoring covers listed targets rather than every file on disk. Ordinary cursors and counters may be merged later.

The host state and autonomous investigation state use bounded deltas and checkpoints. Replay validates the target state. If a delta cannot safely represent the change, a full write is used. During a downgrade the updater merges side logs for readers that lack the format, or refuses if lossless conversion cannot be demonstrated. Program rollback does not undo actions already taken on the host.

## When a new site appears

New services must first enter inventory. The scheduler chooses about 180 or 300 seconds between inventories based on resources, plus collection and wait time. Log polling rechecks configuration afterwards. Changes within an existing service usually appear after a site refresh, roughly once a minute. These are scheduling intervals, not detection deadlines. Check the listener, configuration source and log file if a site is missing.

Discovery reads common Nginx `http` blocks, standalone site files, absolute includes and `sites-enabled` links to the same service's `sites-available`. It does not execute the configuration or the site program. Dynamic paths, complex templates, relative includes, shared logs and local overrides may remain unresolved. A recognized `location` override does not count as full site coverage. File, byte and site limits mean that inventory may differ from the complete effective configuration.

## Snapshots and rollback

General checks are separate from target reviews. For compatibility `coverage_counts` is the total. `general_coverage_counts` counts records without target IDs; `target_coverage_counts` counts records with IDs. `target_review_counts` groups each target by one primary review reason. Details preserve additional gaps. Use the same `evidence_version` across pages; refresh if it changes.

Vulnerability data retains the v1 JSON structure. At 4,096 findings or more the publisher streams gzip before atomic replacement. Older plain JSON remains readable. The evidence digest covers expanded JSON bytes; the file channel's `persisted_bytes` counts stored size. The system checks individual records, total expanded size, counts and resource budget separately. Validation failure does not replace prior evidence with an empty result. Compare the last published and last checked times to distinguish an unchanged check, a failed save and an incomplete first scan. See [capacity and recovery](../deploy/linux/README.md#snapshot-capacity-and-rollback).

Each delta is limited to 32 KiB. Ordinary records have a 128-entry and 1 MiB log budget, with additional space reserved for checkpoint replacement. Changed sensor fields and ordinary events from a batch can be compressed, with a 256 KiB per-operation expansion cap. Oversize changes or unprovable recovery fall back to a full save. Compression and fallback counts are neither event counts nor physical disk writes.

`state-delta-port-sweeps`, `state-delta-sensor-gzip` and `state-delta-event-batches` declare separate reader capabilities. When the target lacks a required capability the updater stops the service and uses the installed newer reader to verify and merge the log. Preserve files on corruption, failed record checks or state digest mismatch. Do not swap binaries or delete logs manually.

## Optional HTTP checks

Model access to `http_get` is off by default. If needed, first review the upstream, application side effects, log policy and response sensitivity. An administrator can register an exact request in a root-managed `donghuang-host.service` drop-in. This example authorizes one `HEAD` request to an example front end with a matching, externally visible local listener:

```ini
[Service]
Environment='DONGHUANG_ASSISTANT_HTTP_TARGETS=[{"address":"127.0.0.1","port":8080,"scheme":"http","host":"app.example","method":"HEAD","path":"/health","max_count":1}]'
```

Reload the configuration and restart the service during a maintenance window. The listener must be present in inventory. Loopback-only listeners and recognized FRP endpoints are not eligible. The address is the local first hop. Method (`GET` or `HEAD`), port, host and complete path including query must match. The default is one request, with no automatic scheme change or redirects. A reverse proxy can still forward to a remote upstream. Do not register secrets in paths, ambiguous upstreams or endpoints with side effects. Empty, invalid or unmatched entries do not establish a successful check. This grant does not govern independent inventory or advisory checks.
