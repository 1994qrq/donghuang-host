[English](#english) · [简体中文](#简体中文)

# Donghuang · 东皇钟

## English

Since v0.2.1, only v3 host-wide declarations are accepted. Review a fresh preview, authorise it at a root terminal and enable it separately. Host-wide autonomy cannot restart services or stop or restore containers. Review emergency stops and scoped grants separately. Package scripts may still restart services.

**Linux host security · Operator guide**

### Fresh installation

Use a trusted SSH terminal. Verify the source, architecture, release and archive digest independently **before** extracting the package. Run the following inside the verified directory on a new target. For upgrades use the installed updater. No compiler is required on the target.

```bash
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
```

Package checksums cover integrity only. The offline, non-root `--doctor` reports distribution, architecture, running systemd, package manager and missing dependencies. Exit `0`: basic requirements met; `2`: incompatible; `3`: missing dependencies. A first install can use `--port 28083`. For a signed stable version, use a separately trusted, bound installer. `sudo bash bootstrap.sh --check` verifies the release channel, not the local prerequisites. Unbound builds cannot query the online channel. An older entry point cannot learn of key revocation offline.

Target x86_64 or ARM64 with systemd 235+ as PID 1, nftables and Python 3.10+. The installer recognizes Ubuntu 22.04/24.04, Debian 12/13, Alibaba Cloud Linux 3 and selected Rocky, Alma, RHEL and Anolis systems with suitable dependencies. Recognition does not establish full advisory coverage or native testing. 32-bit systems, Alpine/OpenRC and ordinary containers are outside scope. **CentOS 7 is unsupported:** its systemd 219 lacks `StateDirectory=`. Changing the package manager will not fix this. On a modern RPM host `dnf` or `yum` is needed only for missing dependencies; availability of `yum` does not imply automated package repair support. The installer does not add repositories or replace system Python.

### First sign-in and protection

Interactive installation can display a complete administrator token. Keep terminal output private. On your workstation open the printed SSH tunnel, substituting your own account and host. For the default port:

```bash
ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
```

Keep the tunnel open. Visit `http://127.0.0.1:18083` on the workstation. Do not expose a new public port or put the token in a URL. Use **管理令牌** (admin token) → **进入控制台** (enter console). Switch between English and Simplified Chinese at sign-in or in the top bar. Server messages, AI replies and evidence may use another language. Check **首页** (home), **设置** (settings and sensors), **资产漏洞 → 资产** (inventory) and **待处理** (inbox). Allow inventory and advisory checks to finish. Incomplete coverage does not establish safety. Online checks can send package names and versions to OSV.

The default is observation; basic detection needs no model. Review provider, data and costs before enabling **AI 助手 → 模型** (models). Deterministic blocking, autonomous response and emergency stops are independent. Pausing autonomy does not disable emergency stops. Host-wide or root-command grants require an interactive root terminal. The agent is non-root but can read sensitive state and manage network rules. Website script writes, commands started by web services and similar checks need the system journal to receive audit records. Ubuntu 24.04 ships with that input closed. `donghuang doctor` and the console say whether records arrive; `sudo donghuang enable-audit` opens the input after explaining the impact, and restarts journald. Audit records may include full arguments, so keep credentials off command lines. Journald rates cover all host sources.

Use **防护 → IP 白名单** (management allowlist) and keep a second login route. Check the IP actually observed by the server. Use an address or canonical CIDR. Review blocks that will be removed before confirming. Allowed sources are exempt from this product's source blocks, inbound source restrictions and rate limits. They do not get console access or exemption from other firewalls or application authentication.

If a target is unknown, check that the access log belongs to one listener before using **手动日志映射** (manual mapping). For a shared log, include the actual server-side `server_port` in JSON. This improves future evidence and cannot reconstruct past requests. Network events do not establish HTTP content; a block does not fix a vulnerable service.

### Administration and recovery

Run `sudo donghuang` for the local menu. Commands that display a token are for a trusted interactive terminal only. Never post the output in an issue or chat.

| Command | Purpose |
| --- | --- |
| `sudo donghuang status` | Running version, address and forwarding command |
| `sudo donghuang doctor` | Local readiness, monitoring scope, permissions and disk counters |
| `sudo donghuang doctor --json` | Fixed fields; review before sharing. Exit `0` clear for this check, `1` review needed, `2` unavailable or incomplete |
| `sudo donghuang authorize --show` | Review root grants locally. See `authorize --help` for management options. |
| `sudo donghuang key` | View the complete administrator token |
| `sudo donghuang reset-key` / `set-key` | Generate a new token or enter one privately (32+ characters); displays the active token |
| `sudo donghuang port 28083` | Check, change and verify the port; restore configuration on failure |
| `sudo donghuang enable-audit` | Let the system journal receive audit records, then confirm that Donghuang gets them. Asks first. The kernel never records programs that were already running when auditing was first switched on; the command names them so you can reload them |
| `sudo donghuang update` | Use the configured signed channel, if available |

Unattended installation does not log the token. Change any `DONGHUANG_HOST_TOKEN` override where it was set. Port and key changes briefly restart the service and may be refused during active observation or response. Update any reverse proxy upstream and host settings yourself.

Programs: `/usr/local/bin`. Helpers: `/usr/local/share/donghuang-host`. Configuration: `/etc/donghuang`. Private state: `/var/lib/donghuang-host`. Backups: `/var/backups/donghuang/releases`. The online installer's initial minimum checks are 192 MiB under `/var/tmp`, 96 MiB under `/usr/local` and 64 MiB under `/var/lib`. Upgrades need additional backup space based on existing data. The program selects memory limits based on the host and needs no container daemon.

In **版本与更新** (version and updates), verify the source and digest. Accepted console jobs wait for active investigations, observations, scans and repairs. You may close the browser. Cancel before backup or authorized observation handover. A job that has not started in 24 hours expires; it is not forced. Local packages can be installed by the trusted administrator with `sudo /usr/local/bin/donghuang-update --archive /absolute/path/to/package.tar.gz --sha256 VERIFIED_SHA256`. Substitute a verified path and digest. Do not overwrite running files.

For an official signed build, a trusted installer with `--repair` can restore damaged same-version files. To restore a compatible previous version, use `sudo /usr/local/bin/donghuang-update --rollback`. Verify readiness and review `/var/lib/donghuang-updater/last-upgrade.json` locally. `installed` with `rollback_error` means refusal before replacement. `rolling_back` is unfinished; `rollback_failed` is unconfirmed. Only `rolled_back` confirms manual recovery. Do not repeatedly retry or delete side logs. In a matching verified directory, `sudo bash uninstall.sh` preserves settings and evidence by default. Neither rollback nor uninstall reverses business actions.

Before downgrading, check expanded and stored sizes, record counts and last successful save. Large snapshots can be compressed in place; normal write budgets are 48 or 128 MiB, up to 50,000 entries per category. At 90%, export evidence and check recovery options. The optional 192 MiB write tier needs at least 768 MiB Go memory budget and sufficient scratch space. An older reader's limits can prevent downgrade. The updater checks limits before stopping, then verifies and converts when required. Never infer encoding from `.json` alone. Normal exports remain plain JSON.

## 简体中文

自 v0.2.1 起只接受 v3 整机授权声明。请重新预览、在 root 交互终端核对并安装后单独开启。整机自主不能重启服务或处置容器；紧急停服和业务范围授权独立。包维护脚本仍可能重启服务。

**Linux 主机安全 · 随包操作指南**

在可信 Linux 服务器的 SSH 终端安装。先从独立可信渠道核对版本、架构和包摘要。下面三步在**已验证、已解压的首次安装包**目录执行；升级已有版本请走更新器。目标机无需编译工具。

```bash
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
```

包内校验和只检查完整性。官方稳定通道需使用独立核对过的安装入口，通过 `sudo bash bootstrap.sh --check` 查询并验签。未绑定下载仓的构建不会查询在线频道。首次安装可加 `--port 28083`。离线保存的旧入口不会自行获得吊销信息。

**先看本机能否安装：** 在已核验的包目录执行 `bash bootstrap.sh --doctor`。诊断本身不联网、不安装、不需要 `sudo`；会显示发行版、CPU、正在运行的 systemd 版本、包管理器以及当前能否满足基础依赖。退出码 0 表示基础条件齐全，2 表示平台不兼容，3 表示仍有依赖要补。`--check` 是检查签名发行版本，不代表本机已通过安装预检。

**CentOS Linux 7 不受支持。** 它通常运行 systemd 219，而主服务使用的 `StateDirectory=` 需要 systemd 235 或更新版本。安装 `dnf`、把 `yum` 链接成 `dnf` 或退出 Conda 都不能解决。建议新建 Rocky Linux 9 或 Ubuntu 24.04 主机，在迁移业务时再安装防护；装在另一台机器不能代替对原主机的保护。在受支持的现代 RPM 系统上，只有缺依赖时才需要 `dnf` 或 `yum`；安装器不会添加软件源或替换系统 Python。使用 `yum` 补依赖不代表可以用它执行自动软件包修复。

**第一次登录。** 安装成功会显示版本、回环地址、SSH 转发命令及完整管理密钥。把转发命令复制到**自己的电脑**运行，用平时 SSH 登录的账号和服务器地址，保持窗口打开；然后在自己电脑的浏览器打开输出的 `http://127.0.0.1:端口`。SSH 加密这段连接，不必开放新的公网端口。已在服务器设置 HTTPS 反代的用户也可以继续使用自己的域名。不要把管理密钥放在 URL 里。

登录后先看首页的采集状态，再到「资产」确认监听服务。默认只观察，不配置模型也能使用基础检测。资产和漏洞结果会在后台逐步出现，覆盖不全不代表安全。需要 AI 时再进入「AI 模型」核对接口、外发和费用。规则封禁、自主处置、紧急停服分别配置。网站脚本写入、网站服务启动命令等检测，需要系统日志接收审计记录；Ubuntu 24.04 默认没有打开。`donghuang doctor` 和控制台会写明有没有收到记录；`sudo donghuang enable-audit` 会先说明影响，再打开接收并重启 journald。执行审计可能记录完整命令参数，请勿把秘密放进命令行。

即使未配置模型，在线漏洞检查也可能向 OSV 提交组件名称和版本。非 root 代理仍可读取敏感状态和管理网络规则。整机授权或包含 root 命令的授权须在 root 交互终端核实，暂停自主运行不会关闭紧急停服。资源栏的 journald 速率包含主机全部日志来源。

**管理 IP 白名单。** 在「防护 → IP 白名单」查看、添加或移除运维来源。单个 IPv4 或 IPv6 可直接填写；整段地址请写规范 CIDR。预览会列出将撤销的已有来源封禁，确认后才保存。名单按服务器看到的来源 IP 匹配，不授予控制台登录权限。请预先准备第二条登录通道。

名单内的来源不会被东皇钟封 IP，也不受东皇钟对入站端口的来源限制和限速。云安全组、其他防火墙和应用鉴权仍独立生效。在「告警与事件」可查看已识别的探测及当时的处置理由；日志未接入、来源映射不明确或积压会影响覆盖。网络连接记录不能替代 HTTP 内容检查，封禁来源也不能替代给服务修复漏洞。核对扫描结果时，请对齐测试时段、服务器实际看到的来源和目标服务，再到漏洞页核对组件版本、适用条件和复扫结果。

如果显示「未能定位目标服务」，先核实这份日志是否只属于一个监听资产。专用日志可在设置的「手动日志映射」指定日志路径和已核实的监听资产 ID；多个端口共用一份访问日志时，不要硬指定其中一个，可让 Web 服务在 JSON 访问日志中记录服务端实际的 `server_port`。这会改善后续记录，不能倒推旧请求。

**日常管理。** 在服务器上运行 `sudo donghuang` 可见编号菜单，也可以直接执行：

| 命令 | 用途 |
|---|---|
| `sudo donghuang doctor` | 安装后的只读诊断：核对核心就绪、监测范围、三个权限开关与磁盘读数 |
| `sudo donghuang authorize --show` | 在本机查看 root 授权；勿把范围、命令和主机信息贴进工单。管理参数见 `sudo donghuang authorize --help` |
| `sudo donghuang doctor --json` | 固定字段的可分享摘要，分享前先核对；不输出原始日志、令牌、账号和站点名。0 表示检查未发现待核对项，1 表示有待核对项，2 表示核心未就绪或诊断无法完成 |
| `sudo donghuang status` | 运行状态、实际版本、地址和 SSH 命令 |
| `sudo donghuang key` | 在交互终端显示完整管理密钥 |
| `sudo donghuang reset-key` | 生成新密钥并显示；验证旧密钥失效 |
| `sudo donghuang set-key` | 隐藏输入自选密钥（至少 32 个字符），再显示已生效的密钥 |
| `sudo donghuang port 28083` | 先检查占用，再修改并验证端口；失败恢复原配置 |
| `sudo donghuang enable-audit` | 让系统日志接收审计记录，并确认东皇钟真的收到；执行前会先询问。审计首次打开之前就在运行的程序，内核不会记录，命令会列出它们，请在方便时重新加载 |
| `sudo donghuang update` | 仅在已绑定签名下载仓时查询并安装稳定版 |

无人值守安装不会把密钥写进安装日志。忘记密钥时登录服务器，运行 `sudo donghuang key` 即可。已有 `DONGHUANG_HOST_TOKEN` 环境覆盖时，查看以运行中服务为准，更换要在原环境配置中完成。改端口或更换密钥会短暂重启主服务；已开启独立观察或正在执行处置时，管理命令会拒绝中断它。若使用反代，改端口还要同步反代的上游和 Host，菜单不会替你改网站配置。

**空间与更新。** 程序与管理命令在 `/usr/local/bin`，助手与版本在 `/usr/local/share/donghuang-host`，配置在 `/etc/donghuang`，主机私有数据在 `/var/lib/donghuang-host`。安装时只下载本机架构并清理临时目录。首次预检至少要求 `/var/tmp` 192 MiB、`/usr/local` 96 MiB、`/var/lib` 64 MiB 可用；升级还要按已有数据大小为备份预留空间。升级保留配置、密钥和处置记录，备份在 `/var/backups/donghuang/releases`。内存限制随主机容量选择，不需要额外的容器守护进程。

从 v0.1.66 的控制台起，打开「版本与更新」，确认后台升级后就可以关闭页面。已有 AI 会话、巡检、扫描和修复会先完成；面板显示等待原因，条件满足后自动备份、安装。排队时可取消，开始备份或结束已授权的观察后不可取消。未勾选提前结束时，会等待连续观察自然结束。预约只适用于确认的版本和安装包，24 小时仍未开始会过期，不会强制安装；结果和备份位置仍在同一面板中。

本地构建可用 `sudo /usr/local/bin/donghuang-update --archive /absolute/path/to/package.tar.gz --sha256 VERIFIED_SHA256`，请填写已核实的绝对路径和独立取得的摘要。签名发行的同版文件损坏可重跑已核验的在线安装器并加 `--repair`；不会重新生成管理员密钥。上一次升级的本机回滚入口为 `sudo /usr/local/bin/donghuang-update --rollback`，回滚后仍检查服务状态。它不等于撤销业务系统上的处置。常规卸载：在解压的已验证发行包中执行 `sudo bash uninstall.sh`，默认保留配置和证据。

回滚中断或就绪未通过时，先用 `sudo donghuang doctor` 核对启动版本、网络与采集状态，再在服务器本机阅读 `/var/lib/donghuang-updater/last-upgrade.json`。`rolling_back` 表示结果尚未确认，`rollback_failed` 表示未能确认恢复，均不要直接重复执行。`installed` 搭配 `rollback_error` 表示在替换程序前拒绝，先处理记录中的问题。不要上传原始回执或删除状态侧日志。

**回退前先看漏洞历史大小。** 用 `donghuang doctor` 或资源栏核对展开大小、文件大小、每类记录数和最新成功保存时间。大批扫描会在原位置压缩，文件大小无法代表展开后的占用。接近 90% 时先导出证据，核对可恢复版本、内存和磁盘。常规写入上限按资源选择 48 或 128 MiB。每类记录最多 50,000 条。超出写入预算时新结果不能发布，旧快照仍须保留。

新版本还支持管理员显式选择 192 MiB 写入预算，需至少 768 MiB Go 内存预算和充足的临时空间。超过旧版条数或展开大小限制会阻止降级。回滚务必通过已安装的 `donghuang-update`，它在停服前检查旧版限制，停服后按需展开、验证并保存旧版可读的副本。不要手工替换二进制、清除证据或单凭 `.json` 后缀判断编码。默认导出仍为普通 JSON。

**适用环境。** x86_64 与 ARM64、systemd、nftables、Python ≥ 3.10。面向 Ubuntu 22.04/24.04、Debian 12/13、Alibaba Cloud Linux 3 及可获得相应依赖的 Rocky/Alma/RHEL/Anolis 等系统。能安装与某发行版所有漏洞数据均已覆盖是两件事；实测平台以发布页逐项列出的记录为准。32 位、Alpine/OpenRC 和普通容器不在支持范围。
