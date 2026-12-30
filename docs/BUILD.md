**English** · [简体中文](BUILD.zh-CN.md)　/　[Donghuang](../README.md)

# Build from source

You need Linux with Bash, Git, Go (see `go.mod` for the version) and Python 3.10 or later. Tests with `-race` also need a C compiler. Use a directory made by `git clone`. A downloaded source archive has no Git information and the build script refuses it.

## Install on this server

Run this as an ordinary user. The last step asks for sudo:

```bash
bash scripts/install-from-source.sh --doctor   # only checks the environment
bash scripts/install-from-source.sh            # builds and installs
```

This installs a local version, marked `-local.1`. You can later upgrade it to an official release of the same or a higher version.

## Tests

```bash
go mod download
go mod verify
go vet ./...
go test -race ./...
python3 -B scripts/check_host_ui.py
python3 -B scripts/notices.py
```

The tests for the installer, updater, helpers and network namespaces need root and really change the system. Run them only in a virtual machine you can throw away, never on a production server.

## Packages

```bash
DONGHUANG_VERSION=v0.2.6-local.1 bash scripts/build-host-linux.sh amd64
DONGHUANG_VERSION=v0.2.6-local.1 bash scripts/build-host-linux.sh arm64
```

The packages are written to `dist/`. They are not signed and nothing is installed.

To check that an official package was built from the public source, check out its tag, use the same versions of Go, Python and zlib, set `DONGHUANG_VERSION` to the release version, build, and compare the SHA-256 of the archives in `dist/`. The build time is the commit time unless you set `SOURCE_DATE_EPOCH`.

```bash
go version -m dist/donghuang-host-linux-amd64/donghuang-host
sha256sum dist/donghuang-host-linux-*.tar.gz
```

In the output of the first command, `vcs.revision` should be the commit you checked out and `vcs.modified` should be `false`.

## Changing the console

The built console is already in `hostweb/dist`, so you can skip this unless you change the interface. You need Node.js 22.12 or later:

```bash
cd hostweb/ui
npm ci
npm run build
```

After changing dependencies or fonts, also run `python3 -B scripts/notices.py --refresh` in the root directory to renew the list of third-party licences.

For development, use the dependency versions on `main`. The Vite version in the v0.2.0 tag has known holes, so do not expose its development server to a network. An installation does not contain Vite.
