[English](README.md) · **简体中文**　/　[东皇钟](../../README.zh-CN.md)

# Linux 部署与验收

[预检](#安装前) · [本地与签名包](#两种来源) · [验签](#离线核验正式包) · [首次登录](#登入与首次核对) · [授权](#查看与撤销自主授权) · [恢复](#升级恢复与卸载)

推荐使用[已固定安装器摘要的命令](../../README.zh-CN.md#一键安装--linux)。已审阅的 `bootstrap.sh` 绑定 `1994qrq/donghuang-releases`，可用 `sudo bash deploy/linux/bootstrap.sh --check` 只核对稳定版签名。控制台检查更新可暂存包；安装需单独确认。

**选择安装方式。** 新机器优先用上面的一键签名安装。已有安装请用控制台版本菜单，先核对[恢复条件](#升级恢复与卸载)。服务器不能直接下载时，先在可信电脑[离线核验正式包](#离线核验正式包)，再传到目标机。请勿混用不同版本的文件。

[第一次值守与常见问题](../../docs/OPERATIONS.zh-CN.md) · [版本与验证记录](../../docs/RELEASES.zh-CN.md)

## 安装前

在目标机执行 `bash deploy/linux/bootstrap.sh --doctor`，或在已核验的解压目录执行 `bash bootstrap.sh --doctor`。无需 root 或网络。退出码 0 表示基础依赖检查通过，2 表示平台不适用，3 表示需要补依赖。检查不能证明网络规则能装载或所有传感器已就绪。

| 项目 | 预检与现场核对 |
|---|---|
| 系统 | Linux，systemd 为 PID 1，运行中的管理器版本至少 235；需可读 procfs、journal 以及执行 nftables 的主机权限 |
| 发行版 | Ubuntu 22.04 起、Debian 12 起；安装器也识别部分现代 RPM 系。识别不等于完成本版本实机验证。Alibaba Cloud Linux 3 自带 Python 3.6，请并行安装 `python3.11` |
| 架构 | amd64、arm64 可构建。CPU、内核配置和权限会影响进程跟踪。Debian 12 默认拒绝内核跟踪点（`kernel.perf_event_paranoid=3`），此时改用内核进程事件连接器：脚本显示为它的解释器，瞬间结束的进程只计数。没有安装验收的组合请先在隔离机测试 |
| 依赖 | Bash、Python 3.10+、systemd 工具、nftables、用户管理和常规系统工具。审计增强还依赖 auditctl、内核审计和 journal 审计接收 |
| 不适用 | CentOS/RHEL 6、7，Alpine/OpenRC，未提供主机权限和 systemd 的容器。安装新的包管理器不能解决 init 版本问题 |

准备独立的恢复登录通道。检查 `/var/tmp`、`/var/lib`、`/usr/local`、`/var/backups` 所在分区的可用空间和 inode；数据分区不足 2 GB 时建议先评估扩容或留存策略。实际需要的空间取决于包、当前安装、状态、回滚快照和业务增长，不是固定值。

## 两种来源

**自建测试包。** 按 [构建说明](../../docs/BUILD.zh-CN.md#打包) 从干净检出打包。将 `dist/donghuang-host-linux-amd64.tar.gz` 通过可信渠道传到空的私有目录，并把文件摘要与构建端记录独立比对。下例为 x86_64 首次安装，ARM64 请替换架构名。先装齐依赖。不要用解压脚本覆盖正在运行的版本。

```bash
sha256sum donghuang-host-linux-amd64.tar.gz
tar -xzf donghuang-host-linux-amd64.tar.gz
cd donghuang-host-linux-amd64
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
sudo donghuang status
```

**官方签名版本。** 只从已经核对来源、版本及信任公钥的发行说明取得入口。在有匹配的签名稳定版本后，使用 `sudo bash bootstrap.sh --check` 检查通道。此命令需要 root，使用临时目录和互斥锁。确认签名、版本和架构后再通过 `sudo bash bootstrap.sh` 安装或升级。稳定通道不接受预发布标签和低于 v0.2.0 的包。源码可构建不代表同一版本已经公开签发。

`install.sh` 会部署系统服务、特权助手及网络集成。默认观察描述的是处置方式，并不表示安装过程不会更改主机。未绑定下载仓的入口仍支持 `--doctor`，在线检查会在下载前停止。环境变量无法指定下载仓。`--check` 核对的是签名频道，不等于逐文件验签或本机预检。

## 离线核验正式包

在可信的源码检出中运行以下命令。把从同一个正式版本取得的 `CHANNEL`、`CHANNEL.sig` 和 `donghuang-host-linux-amd64.tar.gz` 放在 `downloads/`，把 `v0.2.4` 替换为独立确认的期望版本。ARM64 请使用对应包和 `--arch arm64`。

```bash
python3 -I -B scripts/verify_release.py downloads --version v0.2.4 --arch amd64
```

需要 Python 3.10+ 和可信的系统 OpenSSL。校验器使用本份源码 `deploy/linux/bootstrap.sh` 中的公钥。当前公钥 DER SPKI 的 SHA-256 是 `9d6b42d855aa64bcc61d49c34dbe206ecc425472ceb868b6ac7074c9cd373a95`。请通过独立渠道核实公钥指纹和版本。勿从待核对的安装包里取验签工具或信任密钥。

退出码 0 表示签名、预期版本、包大小、摘要、ELF 架构和逐文件清单匹配。失败时不要安装。离线验签无法获知是否有更新版本、密钥吊销或本机运行条件。安装时仍要核对实际使用的文件与预检结果。自建包和未签发的预览包按源码构建流程核实。

## 登入与首次核对

安装默认监听 `127.0.0.1:18083`。在**自己的管理电脑**上执行以下命令，用实际账号和主机替换示例，核对主机身份并保持终端开启。

```bash
ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
```

在浏览器打开 `http://127.0.0.1:18083`，通过服务器交互终端的 `sudo donghuang key` 查看令牌。不要在不可信主机上记住会话。更改端口后同步更新转发目标。临时演示使用独立端口和令牌文件，请不要混用。

1. 核对 `sudo donghuang status`、首页的采集状态、进程写入和时间。健康接口通过不等于每个站点和漏洞源可用。
2. 在设置中核对每个站点的日志、监听和目录审计。多个端口共用一个日志时不要硬绑单个资产；优先使用带真实 `server_port` 的服务端日志。无法确定来源或完全没有访问记录的入口需要人工核查。
3. 初装默认观察。先核对管理 IP 白名单和第二条登录通道，按需启用规则封禁。AI、自主授权与紧急停服须单独决定。原始日志和命令可能留下凭据，详见 [安全边界](../../SECURITY.zh-CN.md)。

装好后运行 `sudo donghuang doctor`。这是安装后的本机诊断，不同于安装器的 `--doctor`。退出码 0 表示本次检查未见待核对项，1 表示需核对，2 表示核心未就绪或无法完成诊断。没有 Web 或数据库服务的主机也可能返回 1。`sudo donghuang doctor --json` 只输出固定的状态和计数；仍请检查版本、容量和安全配置等信息是否适合对外分享。

## 查看与撤销自主授权

自 v0.2.1 起只接受 v3 整机授权声明。请重新预览，在 root 交互终端确认新版授权后再单独开启。重启服务、停止和恢复容器均不属于整机自主权限。独立的紧急停服和业务范围授权请分别核对。包维护脚本仍可能重启服务。

在服务器本机运行 `sudo donghuang authorize --help` 查看参数，`sudo donghuang authorize --show` 只读查看授权。`available=false` 表示尚无已安装的授权。显示的范围、命令、主机标识和目录仅供本机核对，勿粘贴到公开工单。

需要整机或固定 root 命令授权时，在控制台创建预览。进入服务器可信 root 交互终端，运行 `donghuang authorize --install-preview 预览编号`（替换成这次的编号）。首次不带确认参数会打印完整范围并拒绝写入。核对修订号、命令、恢复限制和失败记录后，按终端提示重复命令并补齐对应确认参数。不要把确认操作交给模型、管道或无人值守脚本。预览过期、已用或目标及账本发生变化时须重新预览。

安装授权后，回到控制台刷新授权，选择范围并单独开启运行。要停止新动作，先暂停自主运行，再按需执行 `sudo donghuang authorize --revoke`。撤销不会撤回已完成的操作，也不会自动关闭规则封禁和独立紧急停服。核对已接收作业的最终回执。

## 审计与日志

在 x86_64 和 arm64 上，助手按实际服务范围装载 IPv4 和 IPv6 `saddr_fam` 规则，双向回读完整后才撤下宽规则。拒绝或回读不符时尝试恢复 `broad_fallback`（可能包含 Unix socket），本次启动不重复试装。内核锁定时只读核对，覆盖不足报错。查看「设置 → 传感器实际采集状态」中的过滤模式和丢失计数。地址族匹配不能补齐按程序路径审计的范围缺口，root 服务启动的其他可执行文件未必受同一连接规则覆盖。

新装默认沿用宿主机的 journal 审计接收状态。关闭、屏蔽或缺失的接收套接字不会因主服务启动被拉起。升级时，旧主服务已依赖且仍在工作的静态审计套接字保留启动依赖。其他由系统启用的接收由系统管理。主服务就绪不能证明审计已经接通，内核读回规则也不能：`doctor` 分别给出 `audit_active`（规则已加载）和 `audit_received`（记录已送达）。Debian 12 和 Ubuntu 22.04 默认接收审计记录，Ubuntu 24.04 和 Alibaba Cloud Linux 3 默认不接收。

Linux 在进程启动时决定能不能记录它，而且只在审计已经打开之后才生效。打开审计之前就在运行的网站服务，规则再完整也记不到，要等它重新加载或重启。`enable-audit`、`doctor` 和传感器页面会列出这些程序。请在方便的时候重新加载，例如 `systemctl reload php-fpm`，宝塔主机可以在软件商店里重载，也可以重启服务器。东皇钟不会替你重启它们。

主机执行审计可能把命令及参数写进 journal、audit 日志或系统转发目的地，不要传入明文秘密。装有 audit 工具的系统可在默认安装时加载东皇钟规则。需要打开接收时运行 `sudo donghuang enable-audit`；用解压的安装包安装时，也可以加 `sudo bash install.sh --enable-journal-audit`。两者都可能重启 journald，请先确认宿主机策略。恢复原状：`sudo systemctl disable --now systemd-journald-audit.socket`，再重启 `systemd-journald`。默认安装不替你改写 `journald.conf`。用 `journalctl --disk-usage` 核对占用。容量上限管理保留量，不能保证降低每日写入。审计、内核和 rsyslog 可能各保留副本。

## 升级、恢复与卸载

配置在 `/etc/donghuang`，私有状态在 `/var/lib/donghuang-host`，工具在 `/usr/local/bin` 和 `/usr/local/share/donghuang-host`。升级先核对当前版本、端口、备份、待定作业和剩余空间。自建包可在本机用下列命令安装，替换路径并从可信记录取得摘要。不要在未核对来源时仅凭文件自己的校验和授予 root 权限。

```bash
sudo /usr/local/bin/donghuang-update --archive /absolute/path/to/package.tar.gz --sha256 VERIFIED_SHA256
```

查看更新回执和就绪结果。上一次成功升级且存在兼容快照时可用 `sudo /usr/local/bin/donghuang-update --rollback`；备份位于 `/var/backups/donghuang/releases`。若状态超出目标版本可读范围或校验失败，不要删除侧日志强行回滚。回滚后核对版本、配置、登录、采集、处置回执与执行器。升级和密钥轮换可能重启服务。

在本机核对 `/var/lib/donghuang-updater/last-upgrade.json` 和 `sudo donghuang doctor`。`installed` 搭配 `rollback_error` 表示回滚在程序替换前被拒绝；`rolling_back` 表示替换阶段尚未确认完成；`rollback_failed` 表示恢复未确认，可能已经换回旧版文件；只有 `rolled_back` 表示人工回滚后的就绪核验已通过。遇到不确定结果先核实运行状态，不要连续重试。

网络初始化单次命令最多等待 20 秒，启动阶段总预算 60 秒；日常命令仍限制 5 秒。超时或权限不足不能证明内核不支持某个特性。网络检查失败时，主进程仍可能在线，请以就绪检查和执行回执为准。

在已验证且与运行程序匹配的解压目录内，`sudo bash uninstall.sh` 默认保留配置和证据。先检查隔离区、被停服务和待定操作，按提示处理。卸载不恢复业务文件、已安装软件版本或外部服务状态。更多管理命令见 [随包指南](CUSTOMER.md)。

## 快照容量与回滚

在「资产漏洞 → 漏洞快照容量」或 `donghuang doctor --json` 里核对 `logical_bytes`（展开后的证据）、`stored_bytes`（文件长度）、写入预算与读取上限。4096 条及以上的扫描结果使用流式 gzip，仍以 `snapshot.json` 原子替换，接口导出普通 v1 JSON。最近核对时间可能晚于已保存证据的时间，未变化的自动扫描不会重复发布。

常规写入按 Go 内存选 48 或 128 MiB。显示的预算是上限，实际写入时还要检查暂存空间。单类最多 50,000 项。达到 90% 会提示，超限、读回异常和存储失败都要保留原证据。128 MiB 以上的保留历史不能直接交给旧读取器。升级前应按展开大小为备份、原子替换和停服转换预留空间。

迁移回执中的 `original_bytes` 和 `original_sha256` 可对照原文件核验。`evidence_sha256` 对应展开后的 JSON，用于跨存储格式核对证据。未压缩的原文件两项摘要相同。

只在已核对目标版本、主机资源和独立恢复方案后，才考虑通过管理员管理的 `donghuang-host.service` drop-in 设置 `Environment=DONGHUANG_VULN_SNAPSHOT_MIB=192`。需至少 768 MiB Go 内存预算，并能为临时写入预留 192 MiB、额外余量 128 MiB 和存储安全余量。若预算不足，按实际资源逐档回退。改动需在维护窗口加载并重启服务。恢复默认值也不会缩小已保存的历史。已超过旧版上限时，不要用回滚替代容量规划。

`snapshot-codec-gzip` 标识漏洞快照读取能力。向缺少该标记的旧版切换时，更新器先检查展开大小、完整性、记录数和临时空间，停服后核对已发布证据，按需恢复为等价的普通 JSON。若目标无法读取，更新器会拒绝切换，需保留现有程序、备份和回执。切换旧版本请用本机 `donghuang-update`，直接覆盖程序或运行旧安装脚本会跳过转换。
