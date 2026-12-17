[English](README.md) · **简体中文**　 /　[免安装体验](#免安装体验) · [部署](deploy/linux/README.zh-CN.md) · [工作原理](docs/ARCHITECTURE.zh-CN.md) · [安全边界](SECURITY.zh-CN.md)

![东皇钟 · Donghuang — Linux 主机安全防护](docs/brand/cover-zh.svg)

**东皇钟**把一台 Linux 服务器上的登录、服务暴露、文件变化和处置记录串在一起。你可以在本机控制台从一条告警追到原始证据，核对哪些地方没采到，再确认防护动作是否真的生效。

初装**默认只观察**。不配置模型也能做基础检测、关联证据和按规则封禁。是否开启封禁、是否允许向模型发送证据、允许它执行哪些操作，由你分别决定。

[官方网站](https://safe.anyroute.top/) · [浏览器回放](https://safe.anyroute.top/#replay) · [安装命令](https://safe.anyroute.top/#install)

## 一键安装 · Linux

**升级到 v0.2.1 前请注意：** 旧整机授权将失效。需要继续使用时，请重新生成预览并在可信 root 终端核对、安装，再单独开启。整机自主只允许有证据的临时来源封禁和受限的已安装软件包升级。重启服务、停止或恢复容器需要逐次确认。独立的紧急停服开关、明确登记的业务范围授权需分别核对。

在目标主机的 Bash 终端执行。安装入口先校验自身下载摘要，再验证签名清单、架构及包内每个文件。需要管理员权限，会安装系统服务、特权助手与网络规则。默认只观察，管理端口仅监听本机。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "2b0ba53a1347861195d62d8923007fd73ee51c0f7a2ae48525f35478476535e6  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

支持 amd64 / arm64。先核对 [系统要求](deploy/linux/README.zh-CN.md) 和 [正式包](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.1)。安装后从控制台版本菜单检查更新，确认后才升级。已有源码安装 `v0.2.0-local.1` 或 `v0.2.1-local.1` 可通过同一命令切换至签名通道。

## 从源码首次安装

适用于具备 systemd 235+、Bash、Git、Go 1.26.12 或更新的稳定版、Python 3.10+ 和 nftables 的 Linux 主机。请准备备用管理通道，先看[平台要求与恢复](deploy/linux/README.zh-CN.md)。也可以在本仓库可信、干净的克隆目录中运行：

```bash
bash scripts/install-from-source.sh
```

建议用普通用户运行，安装阶段需要 sudo。脚本会预检主机、下载并校验 Go 依赖、按本机架构构建，再安装系统服务和网络集成。构建标记为 `v0.2.1-local.1`，不等同于签名正式包。只做离线预检可加 `--doctor`。已有安装请使用更新器。控制台默认只监听 `127.0.0.1:18083`，请通过 SSH 转发访问。

## 免安装体验

在 Linux 的可信源码检出目录中，用**普通用户**运行。需要 Go **1.26.12** 和 Python **3.10+**。第一条命令下载依赖；缓存就绪后，演示在本地构建，只监听回环地址，状态单独放在临时目录中。无需安装系统服务、接入模型或配置防火墙，也不会发起 SSH 登录。

```bash
go mod download
go mod verify
python3 -I -B scripts/demo.py
```

启动成功后，打开 `http://127.0.0.1:18883`。在第二个可信终端读取演示程序提示的临时令牌文件，把令牌填入「管理令牌」，点击「进入控制台」。不要把令牌放进网址。回到原终端按 `Ctrl+C` 结束演示，程序会清理临时状态。

登录页和控制台顶栏可随时切换中文与英文，原始证据、服务端消息和模型回复保留原文。参见[中英菜单对照与首次核对](docs/CONSOLE.zh-CN.md)。如果演示运行在另一台主机上，请按 [SSH 转发步骤](deploy/linux/README.zh-CN.md#登入与首次核对)操作，两端端口均改为 `18883`。

### 沿着一次登录看证据

样例里有九次登录失败，随后同一地址出现一次成功登录，另有一次来自其他地址的正常登录。打开「专业视图 → 原始告警」，点击「查看」，核对账号和时间顺序。登录成功本身不能说明屏幕前是谁。

![离线回放的两条原始告警：连续 SSH 登录失败，以及同一示例来源随后登录成功](docs/brand/replay.png)

*控制台局部截图，来自虚构数据回放。11 条事件产生 2 条告警，「待处理」归成 1 个事项，并识别出这是文档保留地址。演示没有扫描真实主机。*

## 用在真实服务器上

| 从哪里看 | 核对什么 | 动手前再确认 |
| --- | --- | --- |
| 采集状态 | 日志是否在读、延迟、丢失计数和目录监测 | 每个业务站点都能提供对应的证据吗？ |
| 资产漏洞 | 实际监听、运行版本、公告适用条件 | 发行版是否回补过修复，运行中的服务是否仍需重启？ |
| 一条告警 | 账号、进程、路径和时间线 | 是否在维护窗口内，代理后的真实来源能否核实？ |
| 一次处置 | 执行回执、当前规则、有效期和丢包计数 | 业务是否正常？封禁来源不能替代给服务打补丁。 |

在目标机先执行 `bash deploy/linux/bootstrap.sh --doctor`。预检无需 root，不联网，不安装。主机需以 systemd 235+ 作为 PID 1，具备 nftables、Python 3.10+ 和相应的宿主机权限。可构建 `amd64` 与 `arm64`，发行版要求、安装及恢复步骤见 [Linux 部署指南](deploy/linux/README.zh-CN.md)。

正式安装默认只监听 `127.0.0.1:18083`。请用 SSH 转发访问。开启封禁前，先核对管理 IP 白名单并备好第二条登录通道。安装后用 `sudo donghuang doctor` 查看就绪、覆盖和存储状态。没有告警不等于主机安全。

## 权限、数据与成本

- **可见范围。** 默认 Web 检测读取日志，通常在请求到达应用后才看到它。可选 HTTP 模块需要显式接入流量。错误日志仅作关联线索。覆盖取决于内核和配置；不提供邮件鉴伪、浏览器反钓鱼或所有容器流量的覆盖保证。
- **数据去向。** 采集器和控制台在本机运行。在线漏洞检查可向 OSV 提交组件名称和版本。模型调查须另行配置并授权发送脱敏证据，脱敏不能保证识别所有业务秘密。
- **执行权限。** 规则封禁、自主处置和紧急停服分别控制。暂停自主运行不会关闭紧急停服。授权前请读[动作与权限](SECURITY.zh-CN.md#动作与权限)。主服务虽不是 root，仍有较强的主机权限。
- **资源开销。** 后台调查默认每天 300 次模型请求，高风险另有 30 次，按 UTC 日重置。人工对话、设置测试和漏洞分类另计。资源栏分开列出进程写入与 `journald` **全来源**写入。执行审计可能留下完整命令参数。详见[审计与凭据](SECURITY.zh-CN.md#执行审计与凭据)。

## 已知限制与验证范围

- 安装和升级记录来自隔离环境，不代表本版已在生产运行 24 小时。稳定版安装器不接受 RC 标签；不要修改版本文件强行升级。
- 权限边界使用受控模型回复测试，未做真实模型的全面提示注入对抗评估。日志和网页可能误导模型。软件包维护脚本也可能自行重启服务；对可用性敏感的主机请保持人工处置。
- 审计规则在有工具的机器上可能自动装载。未核验内核会走 `broad_fallback`，包含 Unix 套接字，系统日志可能显著增加。启用 `--enable-journal-audit` 前核对磁盘、留存策略与接收状态。
- 发行清单签名覆盖安装包和包内清单，不等同于 Git 提交或标签签名；不提供透明日志或离线吊销查询。[公开检查](https://github.com/1994qrq/donghuang-host/actions/workflows/ci.yml)只运行非特权测试，完整 root 助手测试需隔离 Linux。

## 从源码构建

使用 Linux、Bash、Git、Go 1.26.12 或更新的稳定版、Python 3.10+ 和干净的 Git 检出。race 测试需要 C 编译器。源码带有已生成的控制台，仅重建前端时需要 Node.js。完成 `go mod download` 和 `go mod verify` 后执行：

```bash
go test -race -p 1 -count=1 ./...
python3 -B scripts/notices.py
DONGHUANG_VERSION=v0.2.1-local.1 bash scripts/build-host-linux.sh amd64
DONGHUANG_VERSION=v0.2.1-local.1 bash scripts/build-host-linux.sh arm64
```

`dist/` 中的包是**本地构建**。源码可构建不代表已签发同版本正式包。在线安装器只有在绑定经核实的下载仓后才可用。参见[离线验签与回滚](deploy/linux/README.zh-CN.md#离线核验正式包)和[可复现构建](docs/BUILD.zh-CN.md)。

## 项目与许可

由 **七安** 维护。项目按 [AGPL-3.0-only](LICENSE) 提供，允许在遵守许可的前提下商用。[单独授权与商标说明](COMMERCIAL-LICENSE.md) · [第三方许可](THIRD_PARTY_NOTICES) · [标识与素材](docs/brand/README.zh-CN.md)

[私下报告安全问题](SECURITY.zh-CN.md) · [提问与反馈](CONTRIBUTING.zh-CN.md)
