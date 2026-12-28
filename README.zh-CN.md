[English](README.md)　 **简体中文**　 ·　 [官网](https://safe.anyroute.top/)　 [使用手册](https://safe.anyroute.top/guide/)　 [更新日志](docs/RELEASES.zh-CN.md)　 [下载](https://github.com/1994qrq/donghuang-releases/releases/latest)

[![东皇钟 · 开源 Linux 主机安全管家](docs/brand/cover-zh.svg)](https://safe.anyroute.top/)

东皇钟是装在 Linux 服务器上的安全软件，写给自己管服务器的人：个人站长、小公司、没有专职安全人员的团队。

它会一直看着登录、端口、进程、网站目录和网站访问日志。有人在猜 SSH 密码、扫描网站漏洞，或者网站目录里多了一个来路不明的脚本，它会告诉你是哪个 IP、什么时间、动了什么。你可以手动封掉对方，也可以让它自动封。

刚装好时它只提醒，不封任何人。不接 AI 也能正常使用。界面有中文和英文。

![控制台里的两条 SSH 告警](docs/brand/replay.png)

*控制台截图，数据来自[演示脚本](scripts/demo.py)：同一个地址连续九次登录失败，随后用公钥登录成功了一次。*

## 它能做什么

- **发现有人在攻击。** 猜 SSH 密码、扫描端口、扫描网站漏洞、猜网站后台密码。
- **发现服务器被动过。** 网站启动了命令行、网站目录多了脚本、出现新的开机启动项、有程序新开了端口。
- **封 IP。** 手动封，或者打开自动封禁。第一次封 10 分钟，七天内再犯，依次封 1 小时、6 小时、24 小时，到时间自动解封；第五次起一直封着，直到你手动解除。白名单里的 IP 不会被封。
- **查漏洞。** 拿装好的软件包和发行版的安全公告对照，告诉你该升级哪个包，升级后要不要重启。
- **AI 助手，可选。** 填上你自己的模型接口，就可以直接问它“昨晚有没有异常登录”。它会先去查服务器上的日志和进程，再回答你。

自动封禁只封对方的 IP，不会关掉你的端口。

## 安装

在**服务器**上用 Bash 运行。安装前先另开一个 SSH 窗口留着，万一出问题还能进得去。

```bash
(set -eu; f=$(mktemp); trap 'rm -f -- "$f"' EXIT; curl -qfsS --proto '=https' https://safe.anyroute.top/install.sh -o "$f"; echo "516e70ef6de7a8780fb3f90302850f6be106f8a342147d73e95be05dc012b6d8  $f" | sha256sum -c -; if [ "$(id -u)" = 0 ]; then bash "$f"; else sudo bash "$f"; fi)
```

命令会先核对安装脚本的 SHA-256，脚本再核对安装包的签名，然后装上最新的正式版。

需要 systemd 235 以上、Python 3.10 以上、nftables 和 root 权限，支持 amd64 和 arm64。在 Ubuntu 22.04、Ubuntu 24.04、Debian 12 和 Alibaba Cloud Linux 3（含宝塔面板）上测试过。Rocky、Alma、RHEL、Anolis 的较新版本也能识别，但没有逐个测试。CentOS 7 装不了。服务器不能上网、想装指定版本，或者想自己验签，看[安装说明](deploy/linux/README.zh-CN.md)。

## 打开控制台

控制台只在服务器本机监听，外网访问不到，所以要用 SSH 转发到自己电脑上看。

1. 在**自己的电脑**上运行，把 `admin@server.example` 换成你平时登录服务器用的账号和地址。窗口保持打开。

   ```bash
   ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
   ```

2. 用电脑上的浏览器打开 `http://127.0.0.1:18083`。
3. 在服务器上运行 `sudo donghuang key`，把显示的令牌填进去。令牌等于管理员密码，不要发给别人。

连不上时，在服务器上运行 `sudo donghuang status` 看服务和端口，或者运行 `sudo donghuang doctor` 做一次检查。更多情况看[常见问题](docs/OPERATIONS.zh-CN.md)。

**打开自动封禁之前**，先到「防护 → IP 白名单」把自己的 IP 加进去。

## 用之前要知道

- **它不是 WAF。** 它看的是日志。攻击请求到了网站、写进日志之后它才知道，所以挡不住第一次，只能挡住后面的。补丁和备份还是要做。
- **网站没开访问日志，就看不到针对网站的攻击。** 装好后到「设置」最下面，看看每个网站的日志读到了没有。
- **网站前面有 CDN 或另一台反向代理时**，服务器看到的可能是 CDN 的地址。这种情况不要打开针对网站攻击的自动封禁。
- **查漏洞要联网。** 它可能把软件包的名称和版本号发给 [OSV](https://osv.dev/)。AI 功能要你先同意，才会把日志片段发给你填的模型服务商。发之前会去掉敏感信息，但可能有遗漏。
- **AI 紧急停服默认关闭。** 打开后，如果有充分证据说明某个服务已经被攻破，AI 可以把它停掉。不想让服务被停，就别打开。

每个开关管什么、会不会影响业务，写在[安全说明](SECURITY.zh-CN.md#每个开关管什么)里。

## 不安装，先看看

官网有一个[可以动手试的小演示](https://safe.anyroute.top/#player)。想在自己的 Linux 上跑一遍真的控制台，准备好 Go 1.26.12 和 Python 3.10 以上，下载源码后运行：

```bash
go mod download
python3 -I -B scripts/demo.py
```

打开 `http://127.0.0.1:18883`，令牌在程序提示的临时文件里。按 `Ctrl+C` 结束，临时文件会清掉。演示不装系统服务，也不会连接别的机器。

## 文档

- [安装、升级、回滚、卸载](deploy/linux/README.zh-CN.md)
- [控制台怎么看](docs/CONSOLE.zh-CN.md)
- [常见问题](docs/OPERATIONS.zh-CN.md)
- [权限、数据和漏洞报告](SECURITY.zh-CN.md)
- [工作原理](docs/ARCHITECTURE.zh-CN.md)
- [从源码构建](docs/BUILD.zh-CN.md)
- [更新日志](docs/RELEASES.zh-CN.md)

## 其他

作者七安。用着有问题，或者觉得哪里报得不对，欢迎[提 Issue](CONTRIBUTING.zh-CN.md)。贴日志之前请先把 IP、域名和令牌删掉。发现安全漏洞请[私下告诉我](SECURITY.zh-CN.md#报告安全漏洞)。

友情链接：[LINUX DO](https://linux.do/)

代码以 [AGPL-3.0-only](LICENSE) 开源。[商业授权与商标](COMMERCIAL-LICENSE.md) · [第三方组件](THIRD_PARTY_NOTICES) · [图标和图片](docs/brand/README.zh-CN.md)
