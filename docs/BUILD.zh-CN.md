[English](BUILD.md) · **简体中文**　/　[东皇钟](../README.zh-CN.md)

# 从源码构建

要在 Linux 上构建，需要 Bash、Git、Go（版本看 `go.mod`）和 Python 3.10 以上。跑带 `-race` 的测试还要一个 C 编译器。请用 `git clone` 得到的目录，下载的源码压缩包里没有 Git 信息，构建脚本会拒绝。

## 直接装到这台服务器

用普通账号运行，最后一步会要 sudo：

```bash
bash scripts/install-from-source.sh --doctor   # 只检查环境
bash scripts/install-from-source.sh            # 构建并安装
```

装好的是本地版本，版本号带 `-local.1`。以后可以升级到同版本或更高的正式版。

## 测试

```bash
go mod download
go mod verify
go vet ./...
go test -race ./...
python3 -B scripts/check_host_ui.py
python3 -B scripts/notices.py
```

安装、更新、助手和网络命名空间的测试需要 root，会真的改系统。只在可以随时重装的虚拟机上跑，不要在生产服务器上跑。

## 打包

```bash
DONGHUANG_VERSION=v0.2.6-local.1 bash scripts/build-host-linux.sh amd64
DONGHUANG_VERSION=v0.2.6-local.1 bash scripts/build-host-linux.sh arm64
```

包在 `dist/` 里，没有签名，也不会装到本机。

想确认官方的包就是用公开的源码构建的：检出对应的标签，用同样版本的 Go、Python 和 zlib，把 `DONGHUANG_VERSION` 设成正式版本号，构建后对比 `dist/` 里压缩包的 SHA-256。构建时间默认取提交时间，也可以用 `SOURCE_DATE_EPOCH` 指定。

```bash
go version -m dist/donghuang-host-linux-amd64/donghuang-host
sha256sum dist/donghuang-host-linux-*.tar.gz
```

第一条命令的输出里，`vcs.revision` 应该是你检出的提交，`vcs.modified` 应该是 `false`。

## 改控制台

编译好的控制台就在 `hostweb/dist` 里，不改界面不用管。要改的话，准备 Node.js 22.12 以上：

```bash
cd hostweb/ui
npm ci
npm run build
```

更新了依赖或字体，还要在根目录运行 `python3 -B scripts/notices.py --refresh`，重新生成第三方许可清单。

开发时请用 `main` 分支的依赖版本。v0.2.0 标签里的 Vite 有已知漏洞，不要把它的开发服务器开放到网络上。正式安装里没有 Vite。
