[English](README.md) · **简体中文**　/　[东皇钟](../../README.zh-CN.md)

# 安装、升级、回滚、卸载

能上网的新服务器，直接用[首页的一行命令](../../README.zh-CN.md#安装)就行。这一页讲其他情况。

[装之前先检查](#装之前先检查) · [服务器不能上网](#服务器不能上网) · [离线验签](#离线验签) · [常用命令](#常用命令) · [审计记录和磁盘](#审计记录和磁盘) · [AI 授权](#ai-授权怎么查看和撤销) · [升级](#升级) · [回滚](#回滚) · [卸载](#卸载)

## 装之前先检查

在源码目录或解压后的安装包里运行，不需要 root，不联网，也不改任何东西：

```bash
bash deploy/linux/bootstrap.sh --doctor   # 源码目录
bash bootstrap.sh --doctor                # 解压后的安装包
```

退出码 0 表示可以装，2 表示系统不支持，3 表示缺依赖，会写明缺什么。

| 项目 | 要求 |
| --- | --- |
| 系统 | systemd 235 以上。CentOS/RHEL 6 和 7、Alpine 不行，换包管理器也没用，因为 systemd 太旧或者没有 |
| 测试过的发行版 | Ubuntu 22.04、Ubuntu 24.04、Debian 12、Alibaba Cloud Linux 3。Debian 13，以及 Rocky、Alma、RHEL、Anolis 的较新版本能识别，没有逐个测试 |
| CPU | amd64、arm64 |
| 依赖 | Python 3.10 以上、nftables、curl。Alibaba Cloud Linux 3 自带的 Python 太旧，先运行 `sudo dnf install python3.11`，不影响系统自带的 |
| 磁盘 | 第一次安装，`/var/tmp` 至少 192 MiB，`/usr/local` 96 MiB，`/var/lib` 64 MiB。剩余空间不到 2 GB 时，先清理再装 |
| 容器 | 要装在宿主机上，不能装在普通容器里 |

Debian 12 上，系统默认不让普通程序使用内核跟踪点，东皇钟会换一种方式记录进程。区别是：脚本会显示成它的解释器，一闪而过的进程只计数。

安装程序会添加系统服务、几个 root 助手和一张自己的 nftables 表。“只提醒”指的是不封人，不是不改动系统。

## 服务器不能上网

在能上网的电脑上，从[下载页](https://github.com/1994qrq/donghuang-releases/releases/latest)取对应架构的压缩包，先[验签](#离线验签)，再传到服务器上安装：

```bash
tar -xzf donghuang-host-linux-amd64.tar.gz
cd donghuang-host-linux-amd64
sha256sum -c SHA256SUMS
bash bootstrap.sh --doctor
sudo bash install.sh
```

想换端口，最后一行加 `--port 28083`。自己构建的包也这样装。已经装过的服务器不要用这个方法，看[升级](#升级)。

不能上网时，漏洞公告要手动导入，在漏洞页的扫描设置里。

## 离线验签

在源码目录里，把同一个版本的 `CHANNEL`、`CHANNEL.sig` 和压缩包放进 `downloads/`，然后运行：

```bash
python3 -I -B scripts/verify_release.py downloads --version v0.2.5 --arch amd64
```

退出码 0 表示签名、版本、大小、SHA-256 和包里每个文件都对得上。报错就不要装。

验签用的公钥写在源码的 `deploy/linux/bootstrap.sh` 里，它的 SHA-256 是：

```text
9d6b42d855aa64bcc61d49c34dbe206ecc425472ceb868b6ac7074c9cd373a95
```

不要用压缩包里自带的脚本来验证这个压缩包。

## 常用命令

运行 `sudo donghuang` 会出现菜单，也可以直接用：

| 命令 | 用途 |
| --- | --- |
| `sudo donghuang status` | 版本、端口、有没有在运行 |
| `sudo donghuang doctor` | 检查日志、审计、权限和磁盘。退出码 0 没发现问题，1 有要看的地方，2 没有正常运行 |
| `sudo donghuang key` | 显示控制台令牌 |
| `sudo donghuang reset-key` | 换一个新令牌 |
| `sudo donghuang set-key` | 自己设一个令牌，至少 32 个字符 |
| `sudo donghuang port 28083` | 换端口。开着公网访问时记得在安全组里也放行新端口，旧端口关掉 |
| `sudo donghuang web on`、`off` | 打开或关闭浏览器直接访问（HTTPS，要安全入口） |
| `sudo donghuang entrance` | 换安全入口 |
| `sudo donghuang enable-audit` | 打开系统的审计记录；缺审计工具时会先装上，并让 nginx、PHP 重新加载一次 |
| `sudo donghuang update` | 升级到最新正式版 |
| `sudo donghuang logs` | 东皇钟自己的运行日志 |

没有数据库、没有网站的服务器，`doctor` 返回 1 也可能是正常的，看它写的原因。

## 审计记录和磁盘

网站启动命令、写脚本、往外连接，这些要靠内核的审计记录才看得到。

**有没有收到。** 从 v0.2.6 起，新装时安装程序自己装好审计工具、打开审计接收，并让 nginx、PHP 重新加载一次。从旧版本升级的，或安装时加了 `--no-audit` 的，运行一次 `sudo donghuang enable-audit`，它会重启 journald。想改回去：`sudo systemctl disable --now systemd-journald-audit.socket`，再重启 `systemd-journald`。

**已经在运行的程序。** 内核只记录审计打开之后启动的程序。原来就在跑的 PHP、nginx 要重新加载一次，例如 `systemctl reload php-fpm`。`doctor` 会列出是哪几个。东皇钟不会替你重启它们。

**磁盘。** 审计记录写在系统日志里。很多系统上，rsyslog 会把每一条再抄进 `/var/log/messages` 和 `/var/log/kern`，有的服务器一天能多出几百 MB。从 v0.2.5 起，安装和升级时会加一个 `/etc/rsyslog.d/10-donghuang.conf`，让 rsyslog 不再抄东皇钟的记录，系统日志里那一份还在。

有下面任何一种情况时，安装程序不会加这个文件，只会告诉你一声：

- rsyslog 把日志转发到别的机器；
- rsyslog 里已经有处理审计记录的规则；
- 服务器上有别的审计规则；
- `/etc/rsyslog.conf` 被改过，不读取 `/etc/rsyslog.d`。

不想要这个文件，删掉它再运行 `sudo systemctl restart rsyslog`。装了 auditd 的服务器，`/var/log/audit/audit.log` 里另有一份，由 auditd 自己管理。东皇钟不会改 `journald.conf`。

命令行参数会被记进日志，不要把密码写在参数里。[说明](../../SECURITY.zh-CN.md#命令行里的密码会进日志)

## AI 授权怎么查看和撤销

整机授权和带 root 命令的授权，在服务器的 root 终端里操作：

```bash
sudo donghuang authorize --show      # 看现在授权了什么
sudo donghuang authorize --revoke    # 全部撤销
sudo donghuang authorize --help      # 其他参数
```

要授权时，先在控制台里生成预览，再运行 `sudo donghuang authorize --install-preview 预览编号`。第一次运行只会打印授权范围，不会生效。看清楚之后，按它提示的参数再运行一次。这一步要自己来，不要交给 AI 或脚本。

撤销之后，已经做完的操作不会退回，紧急停服和自动封 IP 也不会跟着关。

## 升级

在控制台的「版本与更新」里点升级，或者在服务器上运行 `sudo donghuang update`。

升级前会自动备份到 `/var/backups/donghuang/releases`，配置、令牌、告警和处置记录都会保留。有 AI 对话、巡检、扫描或修复正在进行时，会等它们结束再升级，网页可以关掉。开始备份之前可以取消。24 小时没轮到就作废。

升级时服务会重启几秒，期间不会封新的 IP，已经封的继续有效。

不能上网的服务器，把压缩包传过去，用你自己核对过的 SHA-256：

```bash
sudo /usr/local/bin/donghuang-update --archive /绝对路径/包名.tar.gz --sha256 核对过的SHA256
```

程序文件损坏时，用[已经核对过的安装脚本](../../README.zh-CN.md#安装)加 `--repair` 重装同一版本，令牌不会变。

## 回滚

```bash
sudo /usr/local/bin/donghuang-update --rollback
```

回到上一次升级之前的版本。不要用旧的压缩包直接覆盖，旧版本可能读不了新数据，这条命令会负责转换。

回滚只退回东皇钟自己，不会撤销它做过的处置，也不会退回你升级过的软件包。退回 v0.2.4 时，`/etc/rsyslog.d/10-donghuang.conf` 会留着，不影响使用。

结果写在 `/var/lib/donghuang-updater/last-upgrade.json`：

| 状态 | 意思 |
| --- | --- |
| `rolled_back` | 回滚成功 |
| `installed`，并且有 `rollback_error` | 没有回滚，程序没动，原因写在里面 |
| `rolling_back` | 做到一半，还没有结果 |
| `rollback_failed` | 没能确认成功。先运行 `sudo donghuang doctor` 看现在是什么版本，不要反复重试 |

## 卸载

在和当前版本一致的安装包目录里运行：

```bash
sudo bash uninstall.sh           # 保留配置和记录
sudo bash uninstall.sh --purge   # 连配置和记录一起删掉
```

卸载前先看看隔离区里有没有要恢复的文件、有没有被停掉的服务。卸载不会恢复它们。

## 文件在哪里

| 内容 | 位置 |
| --- | --- |
| 程序 | `/usr/local/bin`、`/usr/local/share/donghuang-host` |
| 配置 | `/etc/donghuang` |
| 数据 | `/var/lib/donghuang-host` |
| 备份 | `/var/backups/donghuang/releases` |

## 漏洞结果太多，提示容量不够

一次扫描的结果最多保存 48 或 128 MiB（按内存大小自动选），每类最多 50,000 条。用到 90% 时会提示；超过了，新结果不保存，旧结果保留。大小在「资产漏洞 → 漏洞快照容量」里看。

内存足够的服务器，可以给 `donghuang-host.service` 加一个 systemd drop-in，写上 `Environment=DONGHUANG_VULN_SNAPSHOT_MIB=192`，然后重启东皇钟。这需要程序能用到 768 MiB 以上的内存。内存不够时，它会自动用回小一档的上限。
