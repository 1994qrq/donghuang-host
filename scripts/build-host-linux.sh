#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
target_arch="${1:-amd64}"
if [[ -n $(git status --porcelain --untracked-files=normal) ]]; then
  echo 'Refusing to package a modified checkout. Build the intended commit in a clean clone.' >&2
  exit 1
fi
py=python3; if ! command -v python3 >/dev/null; then py=python; fi
"$py" -B scripts/check_host_ui.py
"$py" -B scripts/notices.py
required_go=$(awk '$1 == "go" {print "go" $2}' go.mod)
actual_go=$(bash scripts/go.sh env GOVERSION)
if [[ -z $required_go || $actual_go != "$required_go" ]]; then
  echo "Release toolchain mismatch. Expected $required_go, got $actual_go." >&2
  exit 1
fi
case "$target_arch" in amd64|arm64) ;; *) echo 'Supported architectures: amd64, arm64' >&2; exit 1;; esac
package_path="dist/donghuang-host-linux-$target_arch"
mkdir -p "$package_path"
release_version="${DONGHUANG_VERSION:-$(git describe --tags --always --dirty)}"
build_revision="$(git rev-parse HEAD)"
# Bind release metadata to the source revision. A release builder may specify
# the source epoch explicitly; normalize both ELF and archive timestamps.
if [[ ! -v SOURCE_DATE_EPOCH ]]; then SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"; fi
export SOURCE_DATE_EPOCH
build_time=$("$py" -I -c 'import datetime,os,re
value=os.environ["SOURCE_DATE_EPOCH"]
if not re.fullmatch("[0-9]{1,10}",value) or int(value)>4294967295:
    raise SystemExit("Invalid SOURCE_DATE_EPOCH")
print(datetime.datetime.fromtimestamp(int(value),datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))')
GOOS=linux GOARCH="$target_arch" CGO_ENABLED=0 bash scripts/go.sh build -buildvcs=true -trimpath -ldflags "-X donghuang/internal/buildinfo.Version=$release_version -X donghuang/internal/buildinfo.Revision=$build_revision -X donghuang/internal/buildinfo.BuiltAt=$build_time" -o "$package_path/donghuang-host" ./cmd/donghuang
build_info=$(bash scripts/go.sh version -m "$package_path/donghuang-host")
if ! grep -Fxq "$(printf '\tbuild\tvcs.revision=%s' "$build_revision")" <<< "$build_info" || ! grep -Fxq $'\tbuild\tvcs.modified=false' <<< "$build_info" || [[ ${build_info%%$'\n'*} != *": $required_go" ]]; then
  echo 'ELF has no matching clean Git revision. Build from a clean clone with a .git directory.' >&2
  exit 1
fi
cp deploy/linux/host.json deploy/linux/donghuang-host.service deploy/linux/99-donghuang-host.rules deploy/linux/install.sh deploy/linux/uninstall.sh deploy/linux/verify-netns.sh deploy/linux/console-admin.py deploy/linux/bootstrap.sh "$package_path/"
cp deploy/linux/CUSTOMER.md "$package_path/README.md"
cp deploy/linux/audit-refresh.py deploy/linux/donghuang-audit-refresh.service deploy/linux/donghuang-audit-refresh.timer "$package_path/"
cp deploy/linux/service-control.py deploy/linux/donghuang-service-control.service deploy/linux/donghuang-service-control.path "$package_path/"
cp deploy/linux/repair-control.py deploy/linux/repair_policy.py deploy/linux/repair_container.py deploy/linux/repair-authorize.py deploy/linux/repair_authority.py deploy/linux/repair_host.py deploy/linux/repair_packages.py deploy/linux/repair_service_autonomy.py deploy/linux/autonomy-check.py deploy/linux/donghuang-repair-control.service "$package_path/"
cp deploy/linux/update.py deploy/linux/deploy-gateway.py "$package_path/"
cp deploy/linux/repair-package-rules.json "$package_path/"
cp deploy/linux/release-store.py deploy/linux/update-control.py deploy/linux/donghuang-update-control.service deploy/linux/donghuang-update-control.timer deploy/linux/donghuang-update-control.path "$package_path/"
cp deploy/linux/resource-profile.py deploy/linux/snapshot-read-limit deploy/linux/snapshot-item-limit deploy/linux/snapshot-codec-gzip deploy/linux/state-codec-gzip deploy/linux/state-delta-port-sweeps deploy/linux/state-delta-sensor-gzip deploy/linux/state-delta-event-batches "$package_path/"
cp deploy/linux/log-routing.py "$package_path/"
cp LICENSE COMMERCIAL-LICENSE.md THIRD_PARTY_NOTICES hostweb/ui/fonts/{LICENSES.md,OFL-Cinzel.txt,OFL-JetBrainsMono.txt,OFL-MaShanZheng.txt,OFL-NotoSerifCJK.txt} "$package_path/"
cp THIRD_PARTY_NOTICES "$package_path/THIRD-PARTY.txt"
printf '%s\n' "$release_version" > "$package_path/VERSION"
chmod 0755 "$package_path/donghuang-host" "$package_path/install.sh" "$package_path/uninstall.sh" "$package_path/verify-netns.sh"
printf '%s\n' "$target_arch" > "$package_path/ARCH"
(cd "$package_path" && sha256sum donghuang-host host.json donghuang-host.service 99-donghuang-host.rules install.sh uninstall.sh verify-netns.sh README.md ARCH VERSION update.py deploy-gateway.py release-store.py update-control.py donghuang-update-control.service donghuang-update-control.timer donghuang-update-control.path audit-refresh.py donghuang-audit-refresh.service donghuang-audit-refresh.timer service-control.py donghuang-service-control.service donghuang-service-control.path repair-control.py repair_policy.py repair_container.py repair-authorize.py repair_authority.py repair_host.py repair_packages.py repair_service_autonomy.py autonomy-check.py donghuang-repair-control.service resource-profile.py > SHA256SUMS)
(cd "$package_path" && sha256sum repair-package-rules.json console-admin.py bootstrap.sh THIRD-PARTY.txt snapshot-read-limit snapshot-item-limit snapshot-codec-gzip state-codec-gzip state-delta-port-sweeps state-delta-sensor-gzip state-delta-event-batches log-routing.py >> SHA256SUMS)
(cd "$package_path" && sha256sum LICENSE COMMERCIAL-LICENSE.md THIRD_PARTY_NOTICES LICENSES.md OFL-Cinzel.txt OFL-JetBrainsMono.txt OFL-MaShanZheng.txt OFL-NotoSerifCJK.txt >> SHA256SUMS)
"$py" -B scripts/package_host.py "$package_path"
sha256sum "$package_path.tar.gz"
