[简体中文](#简体中文) · [English](#english)

# 东皇钟 · Donghuang

## 简体中文

这是安装包里自带的说明，只写最常用的。完整的在 [GitHub](https://github.com/1994qrq/donghuang-host/blob/main/deploy/linux/README.zh-CN.md) 和[官网手册](https://safe.anyroute.top/guide/)。

### 安装

安装前先另开一个 SSH 窗口留着。在解压后的目录里运行：

```bash
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
```

第二行只做检查：0 表示可以装，2 表示系统不支持，3 表示缺依赖。想换端口，最后一行加 `--port 28083`。已经装过的服务器不要这样装，看下面的“升级”。

需要 systemd 235 以上、Python 3.10 以上、nftables，支持 x86_64 和 arm64。CentOS 7 的 systemd 太旧，装不了，换包管理器也没用。

### 打开控制台

控制台只在服务器本机监听。在**自己的电脑**上运行下面的命令，换成你平时登录服务器用的账号和地址，窗口保持打开：

```bash
ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
```

用电脑上的浏览器打开 `http://127.0.0.1:18083`，填入管理令牌。令牌在安装结束时显示过，也可以在服务器上运行 `sudo donghuang key` 再看。它等于管理员密码，不要写进网址，也不要发给别人。

右上角可以切换中文和英文。

### 装好之后先做的事

1. 到「防护 → IP 白名单」，把自己的 IP 加进去。
2. 到「设置」最下面，看每个网站的访问日志有没有读到。
3. 新装时只提醒，不封人。想自动封攻击 IP，在「设置」里打开。

网站启动命令、写脚本要靠系统的审计记录才看得到。运行 `sudo donghuang doctor` 看有没有收到，没有就运行 `sudo donghuang enable-audit`。Ubuntu 24.04 和 Alibaba Cloud Linux 3 默认没开。审计记录会写下命令的完整参数，不要把密码写在命令行里。

查漏洞会把软件包的名称和版本号发给 OSV。AI 功能不填模型、不同意发送，就不会用。

### 常用命令

| 命令 | 用途 |
| --- | --- |
| `sudo donghuang` | 打开菜单 |
| `sudo donghuang status` | 版本、端口、SSH 转发命令 |
| `sudo donghuang doctor` | 检查日志、审计、权限和磁盘 |
| `sudo donghuang key` | 显示令牌 |
| `sudo donghuang reset-key`、`set-key` | 换一个新令牌，或者自己设一个（至少 32 个字符） |
| `sudo donghuang port 28083` | 换端口 |
| `sudo donghuang enable-audit` | 打开系统的审计记录，会先询问 |
| `sudo donghuang update` | 升级到最新正式版 |
| `sudo donghuang authorize --show`、`--revoke` | 查看、撤销给 AI 的授权 |

### 升级、回滚、卸载

在控制台的「版本与更新」里升级，或者运行 `sudo donghuang update`。升级前会自动备份，配置、令牌和记录都会保留。

不能上网的服务器：

```bash
sudo /usr/local/bin/donghuang-update --archive /绝对路径/包名.tar.gz --sha256 核对过的SHA256
```

回到上一个版本：`sudo /usr/local/bin/donghuang-update --rollback`。不要用旧的压缩包直接覆盖。结果看 `sudo donghuang doctor`，或者 `/var/lib/donghuang-updater/last-upgrade.json`。显示 `rolling_back` 或 `rollback_failed` 时，先弄清楚现在是什么版本，不要反复重试。

卸载：在和当前版本一致的安装包目录里运行 `sudo bash uninstall.sh`，会保留配置和记录。加 `--purge` 连这些一起删掉。

### 文件位置

程序在 `/usr/local/bin` 和 `/usr/local/share/donghuang-host`，配置在 `/etc/donghuang`，数据在 `/var/lib/donghuang-host`，备份在 `/var/backups/donghuang/releases`。

## English

This is the short guide that comes with the package. The full one is on [GitHub](https://github.com/1994qrq/donghuang-host/blob/main/deploy/linux/README.md) and in the [online guide](https://safe.anyroute.top/en/guide/).

### Install

Open a second SSH session first and keep it open. In the unpacked directory, run:

```bash
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
```

The second line only checks: 0 means you can install, 2 means the system is not supported, 3 means something is missing. Add `--port 28083` to the last line for another port. Do not do this on a server that already has Donghuang. See “Upgrade” below.

You need systemd 235 or later, Python 3.10 or later and nftables, on x86_64 or arm64. CentOS 7 does not work because its systemd is too old, and another package manager does not change that.

### Open the console

The console listens only on the server itself. On **your own computer**, run this with your account and server, and leave the window open:

```bash
ssh -N -L 127.0.0.1:18083:127.0.0.1:18083 admin@server.example
```

Open `http://127.0.0.1:18083` in the browser on your computer and enter the admin token. It was shown at the end of the installation, and `sudo donghuang key` on the server shows it again. It is the administrator's key. Do not put it in a URL or give it to anyone.

You can switch between English and Chinese at the top right.

### First steps

1. Add your own IP under Protection → IP allowlist.
2. At the bottom of Settings, check that the access log of each website is being read.
3. A new installation only alerts and blocks nobody. Turn on automatic blocking in Settings if you want it.

Commands and scripts started by a website can only be seen through the system's audit records. `sudo donghuang doctor` says whether they arrive. If not, run `sudo donghuang enable-audit`. Ubuntu 24.04 and Alibaba Cloud Linux 3 have them switched off by default. Audit records contain the full arguments of commands, so keep secrets off the command line.

The vulnerability check sends package names and versions to OSV. The AI features stay unused until you enter a model and agree to send data.

### Commands

| Command | Purpose |
| --- | --- |
| `sudo donghuang` | Open the menu |
| `sudo donghuang status` | Version, port and the SSH tunnel command |
| `sudo donghuang doctor` | Check logs, audit, permissions and disk |
| `sudo donghuang key` | Show the token |
| `sudo donghuang reset-key`, `set-key` | Get a new token, or choose your own (at least 32 characters) |
| `sudo donghuang port 28083` | Change the port |
| `sudo donghuang enable-audit` | Turn on the system's audit records; asks first |
| `sudo donghuang update` | Upgrade to the latest release |
| `sudo donghuang authorize --show`, `--revoke` | Show or revoke what the AI may do |

### Upgrade, roll back, remove

Upgrade under “Version and updates” in the console, or with `sudo donghuang update`. A backup is made first. Configuration, token and records are kept.

On a server without internet access:

```bash
sudo /usr/local/bin/donghuang-update --archive /absolute/path/package.tar.gz --sha256 CHECKED_SHA256
```

To return to the previous version, run `sudo /usr/local/bin/donghuang-update --rollback`. Do not copy an old archive over the installation. `sudo donghuang doctor` and `/var/lib/donghuang-updater/last-upgrade.json` show the result. If it says `rolling_back` or `rollback_failed`, find out which version is running before you try again.

To remove it, run `sudo bash uninstall.sh` in the directory of the package that matches the running version. Configuration and records are kept. `--purge` deletes them too.

### Where things are

Programs are in `/usr/local/bin` and `/usr/local/share/donghuang-host`, configuration in `/etc/donghuang`, data in `/var/lib/donghuang-host` and backups in `/var/backups/donghuang/releases`.
