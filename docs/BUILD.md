**English** · [简体中文](BUILD.zh-CN.md)　/　[Donghuang](../README.md)

# Rebuild and compare

Use a trusted clean Git checkout including `.git`. The source archive alone will not supply the revision required by the packaging script. Use the Go version declared in `go.mod`, Linux, Bash, Git, Python 3.10+ and a C compiler for race tests. The host binary uses `CGO_ENABLED=0`.

```bash
go version
go mod download
go mod verify
go vet ./...
go test -race -p 1 -count=1 ./...
python3 -B scripts/check_host_ui.py
python3 -B scripts/notices.py
```

For an offline demo after caching modules, use `python3 -I -B scripts/demo.py`. To use an existing trusted Linux build without Go, pass `--binary /absolute/path/to/donghuang-host`. `--port 18884` selects another loopback port. The script refuses root, creates a separate private state directory and never prints the token itself. It cleans up on normal exit or Ctrl+C. After abrupt termination, verify that the demo is stopped and protect any remaining temporary directory.

## Package

Run from the root of a clean Git checkout. These commands produce local, unsigned archives under `dist/` and install nothing. Choose one line if you only need one architecture.

```bash
DONGHUANG_VERSION=v0.2.4-local.1 bash scripts/build-host-linux.sh amd64
DONGHUANG_VERSION=v0.2.4-local.1 bash scripts/build-host-linux.sh arm64
```

To compare with an official archive, [check the release](RELEASES.md), check out the exact tagged commit, reproduce its toolchain and set `DONGHUANG_VERSION` to the stable version. Your build remains a local artifact. Verify the signed package separately.

The script checks the UI manifest, third-party notices, toolchain and Git revision. It takes the commit timestamp by default. An explicit `SOURCE_DATE_EPOCH` (UTC seconds) sets the time for both executable and archive. For a second build, hold the commit, version string, target, dependencies, build environment, Go, Python, zlib and epoch constant.

```bash
git rev-parse HEAD
git status --porcelain
go version -m dist/donghuang-host-linux-amd64/donghuang-host
sha256sum dist/donghuang-host-linux-*.tar.gz
```

Confirm that Git status is empty and the ELF metadata reports the intended `vcs.revision` and `vcs.modified=false`. Compare archive digests across builds. Cross-compilation does not establish native acceptance. A matching checksum proves equality, not authorship. Use [release verification](../deploy/linux/README.md#verify-a-signed-release-offline) for signed releases.

For console development, use the current `main` lockfile (Vite 8.3.7 or a newer patched release). Do not expose a development server from the v0.2.0 source tag. The installed Go service serves prebuilt assets without a Vite server.

## Console and license inventory

The prebuilt console is tracked in `hostweb/dist`. To regenerate it, use Node.js 22.12+ and npm, then run `npm ci` and `npm run build` in `hostweb/ui`. Inspect the output and manifests. After changing modules or fonts, download dependencies and run `python3 -B scripts/notices.py --refresh` at the root. Review all differences before packaging. Frontend build tools are not part of the Linux distribution.

Run privileged installer, updater, helper and namespace tests only on a disposable, isolated machine with a way to restore it. Never run the entire administrative test suite on a production host.
