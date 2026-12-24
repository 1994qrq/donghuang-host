**English** · [简体中文](CONSOLE.zh-CN.md)　/　[Donghuang](../README.md)

# Console guide

Use this map alongside the [local replay](../README.md#try-it-without-installing) or a [new installation](../deploy/linux/README.md#first-sign-in). Use the language button at sign-in or in the top bar. The console follows your browser language until you choose English or Simplified Chinese. Only the language preference is saved locally by this control. Messages from the host follow the same language, and the model is asked to answer in it. Raw logs, raw JSON and earlier AI replies stay as they were written. The demo and an installed host use different ports, data and administrator tokens.

| On screen | English | First check |
| --- | --- | --- |
| 管理令牌 → 进入控制台 | Admin token → Open console | Use the verified local endpoint. Leave **仅在此标签页会话中记住** unchecked on a shared computer. |
| 离线回放 · 只读 | Offline replay · read-only | This view does not monitor a live machine. |
| 首页 | Home | Check time, coverage gaps, pending decisions and current authority. |
| 待处理 | Inbox | One item may group several alerts. Expand the evidence before deciding. |
| 专业视图 → 原始告警 → 查看 | Expert → Raw alerts → View | Review the reason, account, timeline and missing information. |
| 专业视图 → 关系图 | Expert → Graph | Treat links as correlations, not proof of control. |
| 变更记录 | Changes | Match changes against expected deployments. |
| 资产漏洞 → 资产 / 漏洞 / 体检 | Inventory → Assets / Vulnerabilities / Posture | Verify running versions, source freshness and target coverage. |
| 设置 → 传感器实际采集状态 | Settings → Sensor status | Check active sources, delays and losses. |
| 防护 → IP 白名单 | Protection → IP allowlist | Use the source seen by the host. This does not grant console access. |
| 防护 → 处置 / 修复与备份 | Protection → Actions / Repairs and backups | Check current restrictions, expiry and final receipts. |
| AI 助手 → 对话 / 模型 | AI assistant → Chat / Models | Review allowed data, permissions and request budgets first. |
| 版本与更新 | Version and updates | Verify the source, version and backup before confirming. |

## Work through one decision

1. **Check time and connection.** A replay shows sample data. A past block in a snapshot is not the current firewall state.
2. **Open the Inbox.** Start with Urgent. Priority determines what to look at first. Review the evidence before confirming a compromise or archiving the item.
3. **Check the outcome under Protection.** Check your allowlist and backup login before taking action. Once submitted, verify the receipt and the current rule before retrying.

[Sign-in and common questions](OPERATIONS.md) · [Updates and recovery](../deploy/linux/README.md#upgrade-recover-and-uninstall)

## Read the example

**SSH password guessing** indicates repeated authentication failures. **Successful login after repeated failures** indicates a subsequent success. They may describe the same sequence. The replay uses documentation-only addresses, so the inbox calls it **Simulated attack from test addresses**. A critical raw alert and zero decisions needed are consistent here.

On a real host, check the operator, time zone, authentication method, forwarding and changes after sign-in. A shared address does not identify one person. A new script in a web directory needs its path, writer, fingerprint, deployment time and associated requests checked together.

**Observe** means alerts only. The **Inbox** holds what awaits review. **Blocked** describes a block; check whether it is current, inherited or expired. A missing event may reflect retention, mapping or sampling. **Unverified** does not mean fixed.

## Read the numbers

The resource bar separates process writes, file-channel payloads and failures, network suppression and all-source journald activity. Do not add these to whole-device writes: they overlap. A short-window rate is not a 24-hour measurement. See [snapshot capacity](../deploy/linux/README.md#snapshot-capacity-and-rollback) and [collection timing](ARCHITECTURE.md#when-a-new-site-appears).
