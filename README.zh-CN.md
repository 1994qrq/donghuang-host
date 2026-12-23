[English](README.md)　 **简体中文**　 ·　 [官网](https://safe.anyroute.top/)　 [安装](#一键安装--linux)　 [使用手册](https://safe.anyroute.top/guide/)　 [更新日志](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.3)

[![东皇钟 · 开源 Linux 主机安全管家](docs/brand/cover-zh.svg)](https://safe.anyroute.top/)

**东皇钟**运行在你自己的 Linux 服务器上。它把登录、端口、进程和文件变化按时间连起来，让你能从一条告警追到证据，也能查到一次封禁是否还生效。

新装默认**只观察**。基础检测和规则封禁都不需要模型。管理页只监听本机，支持中文和英文。

**[试试 SSH 封禁阈值 →](https://safe.anyroute.top/#player)**　[下载签名包](https://github.com/1994qrq/donghuang-releases/releases/tag/v0.2.3)　[先看系统要求](deploy/linux/README.zh-CN.md#安装前)

## 一键安装 · Linux

在**服务器**的 Bash 终端运行。支持 amd64 和 arm64，需要 systemd 235+、Python 3.10+、nftables、curl、sha256sum 和管理员权限。请保留另一条可用的 SSH 连接。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "516e70ef6de7a8780fb3f90302850f6be106f8a342147d73e95be05dc012b6d8  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

命令固定安装脚本的 SHA-256。脚本校验发行签名和对应架构的安装包，再安装系统服务、特权助手和网络规则。它会获取最新签名稳定版。需要固定版本或离线核对时，请看[部署与验签](deploy/linux/README.zh-CN.md)。

**装好后怎么打开？**

1. 在服务器运行 `sudo donghuang status`，确认服务和端口。用 `sudo donghuang doctor` 检查采集范围。
2. 在**自己的电脑**上另开终端。将下方的 `admin@server.example` 换成实际的 SSH 用户和服务器地址，确认主机身份后保持连接。

   ```bash
   ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
   ```

3. 在电脑浏览器打开 `http://127.0.0.1:18083`。在服务器的可信交互终端运行 `sudo donghuang key`，把令牌填进本机控制台。不要把它发给维护者或填进官网。

已有安装请在控制台版本菜单检查更新。**从 v0.2.1 之前升级**时，旧整机授权已失效。先核对[处置权限](SECURITY.zh-CN.md#动作与权限)和[恢复条件](deploy/linux/README.zh-CN.md#升级恢复与卸载)，确有需要再授权。公开安装器不接受 RC 版本。

## 免安装体验

一个账号连续九次认证失败，接着同一地址用公钥登录成功。值班时最值得先核对的，就是这次成功登录。谁持有密钥？当时有维护安排吗？

[![离线回放的两条 SSH 告警，按相同示例地址关联](docs/brand/replay.png)](https://safe.anyroute.top/#player)

*发布版控制台局部截图，数据来自[离线示例](scripts/demo.py)。11 条事件产生 2 条告警，归成 1 个事项。示例使用文档保留地址，没有向服务器发起真实登录。*

<details>
<summary>用本地控制台重放，或从源码首次安装</summary>

在 Linux 上用普通账号进入可信的 Git 检出目录。准备 Go 1.26.12 和 Python 3.10+。依赖下载并校验后，演示在本机运行，不安装系统服务。

```bash
go mod download
go mod verify
python3 -I -B scripts/demo.py
```

打开 `http://127.0.0.1:18883`，在第二个可信终端读取程序提示的临时令牌文件。按 `Ctrl+C` 结束演示并清理临时状态。演示端口和令牌与正式安装不同。

### 从源码首次安装

准备编译环境，用普通账号运行 `bash scripts/install-from-source.sh --doctor`。要安装时再运行 `bash scripts/install-from-source.sh`。最后一步需要 sudo。源码安装生成本地版，详见[构建指南](docs/BUILD.zh-CN.md)。

</details>

## 打开控制台后

| 想知道什么 | 从哪里看 | 先核对 |
| --- | --- | --- |
| 有没有必须马上处理的事 | 待处理 | 看最新时间和相关记录。高风险事项包含在待确认总数内 |
| 哪个服务新开了端口 | 资产漏洞 → 资产 | 监听地址、进程和防火墙。监听不代表公网可达 |
| 网站文件是不是发布时改的 | 变更记录 | 写入进程、文件指纹和发布窗口。未采到写入者时保留疑问 |
| 这台主机是否适用一条漏洞公告 | 资产漏洞 → 漏洞 | 运行版本、发行版回补和适用条件。未核验不算通过 |
| 封禁是否真的生效 | 防护 → 处置 | 执行回执、当前规则、剩余时间和丢包计数 |

**第一次开启封禁前**，请先到「设置」确认网站日志在读，再到「防护 → IP 白名单」核对主机实际看到的管理地址，尤其注意代理和共享出口。[控制台速查](docs/CONSOLE.zh-CN.md) · [常见问题](docs/OPERATIONS.zh-CN.md)

## 运行边界

- **主机与网站。** 默认 Web 检测读取日志，请求可能已经到达应用。可选 HTTP 模块需单独接入。错误日志只作线索。它不替代上游防火墙、补丁或备份。
- **权限。** 规则封禁、模型调查、自主处置和紧急停服分别控制。暂停自主处置不会关闭紧急停服。整机自主修复只允许受限软件包升级，包维护脚本仍可能重启服务。[权限表](SECURITY.zh-CN.md#动作与权限)
- **数据。** 在线漏洞查询可能向 OSV 发送组件名称和版本。模型调查经授权才发送脱敏证据，仍可能遗漏业务秘密。执行审计可能记录完整命令参数。[安全说明](SECURITY.zh-CN.md)
- **资源。** `journald` 显示整台主机所有日志的写入。不要与进程或整盘计数相加。安装成功也不保证所有传感器可用。[日志与容量](deploy/linux/README.zh-CN.md#审计与日志)

## 从源码构建

[复现构建与测试](docs/BUILD.zh-CN.md) · [工作原理](docs/ARCHITECTURE.zh-CN.md) · [版本验证范围](docs/RELEASES.zh-CN.md) · [公开 CI](https://github.com/1994qrq/donghuang-host/actions/workflows/ci.yml)

## 项目

由 **七安** 维护。欢迎用中文或英文[反馈使用问题](CONTRIBUTING.zh-CN.md)。涉及安全或隐私，请[私下联系](SECURITY.zh-CN.md#私下报告安全问题)，不要在公开 Issue 里贴日志或管理令牌。

[AGPL-3.0-only](LICENSE) · [商业授权与商标](COMMERCIAL-LICENSE.md) · [第三方声明](THIRD_PARTY_NOTICES) · [标识与素材](docs/brand/README.zh-CN.md)
