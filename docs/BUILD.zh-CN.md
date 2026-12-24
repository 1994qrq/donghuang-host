[English](BUILD.md) · **简体中文**　/　[东皇钟](../README.zh-CN.md)

# 复现构建并核对产物

使用有 `.git` 的可信、干净检出。单独的源码压缩包不包含构建脚本要求的 Git 修订。准备 `go.mod` 指定的 Go 版本、Linux、Bash、Git、Python 3.10+ 和 race 测试需要的 C 编译器。主机程序使用 `CGO_ENABLED=0` 构建。

```bash
go version
go mod download
go mod verify
go vet ./...
go test -race -p 1 -count=1 ./...
python3 -B scripts/check_host_ui.py
python3 -B scripts/notices.py
```

依赖缓存就绪后，运行 `python3 -I -B scripts/demo.py` 即可离线体验。若已有可信 Linux 构建，附加 `--binary /absolute/path/to/donghuang-host` 可免装 Go。附加 `--port 18884` 可更换回环端口。脚本拒绝 root，使用独立私有目录，不打印令牌本身。正常退出或按 Ctrl+C 会清理目录；异常强制终止后，请先确认演示已停止，并妥善保护可能遗留的临时目录。

## 打包

在干净 Git 工作树的根目录执行。以下命令使用本地版本标记，生成 `dist/` 下的两个压缩包，不会安装到本机，也不会签名。只需一个架构时选对应行。

```bash
DONGHUANG_VERSION=v0.2.4-local.1 bash scripts/build-host-linux.sh amd64
DONGHUANG_VERSION=v0.2.4-local.1 bash scripts/build-host-linux.sh arm64
```

要复现正式包，先核对 [版本和适用范围](RELEASES.zh-CN.md)，检出发布标签对应的准确提交，使用相同工具链，并将 `DONGHUANG_VERSION` 指定为目标正式版。用源码构建出来的文件仍然是本地构建，应独立核对签名归档。

脚本核对前端清单、第三方声明、工具链与 Git 修订。默认使用提交时间；也可用 `SOURCE_DATE_EPOCH`（UTC 秒）同时指定程序和压缩包的构建时间。重建时固定提交、版本号、目标架构、依赖、构建环境、Go、Python、zlib 版本和时间。

```bash
git rev-parse HEAD
git status --porcelain
go version -m dist/donghuang-host-linux-amd64/donghuang-host
sha256sum dist/donghuang-host-linux-*.tar.gz
```

确认工作区干净，ELF 的 `vcs.revision` 与目标提交一致，`vcs.modified=false`。对比两次构建的归档摘要。交叉编译不等于原生运行验收。摘要相同只能证明内容一致。签名发行请按[离线验签步骤](../deploy/linux/README.zh-CN.md#离线核验正式包)核对来源。

开发控制台请使用 `main` 的依赖锁文件（Vite 8.3.7 或更新的已修复版本）。请勿将 v0.2.0 源码标签中的开发服务器暴露到网络。正式安装由 Go 服务提供预编译静态文件，不启动 Vite 开发服务器。

## 控制台和许可清单

仓库追踪 `hostweb/dist` 中已生成的控制台。重新生成时，使用 Node.js 22.12+ 和 npm，在 `hostweb/ui` 下执行 `npm ci`、`npm run build`，核对输出与清单。更新模块或字体后，下载依赖，在根目录执行 `python3 -B scripts/notices.py --refresh`。先审阅差异再打包。前端构建工具不随 Linux 包分发。

需特权的安装器、更新器、助手和命名空间测试仅应在有恢复途径的隔离测试机上运行。不要在生产机运行整套管理测试。
