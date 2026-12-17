package inventory

import (
	"os"
	"strings"
)

// A disk replacement is a separate observation, never a running build. It can
// establish the earlier-generation boundary for a future restart without
// claiming the currently running old process loaded it.
func (c *runtimeProbeContext) observeDiskReplacement(pd *processDirectory, fs *os.Root, component, name string, p Process, shared bool) *RuntimeBuild {
	if !p.ExecutionScope.HostDerived() {
		return nil
	}
	f, err := fs.OpenFile(strings.TrimPrefix(name, "/"), inventoryReadFlags, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	host, e := pd.host.Stat(strings.TrimPrefix(name, "/"))
	if e != nil || !sameRuntimeFile(info, host) {
		return nil
	}
	method := "python-py-version-v1"
	if component == "nodejs" {
		method = "node-release-urls-v1"
	}
	probe := c.probeObject(f, info, method, RuntimeProcessKey(p))
	b := probe.build
	b.Method = RuntimeVersionMethod(component) + "+disk-only"
	b.CheckedAt = probe.checked
	b.VersionState = "hint"
	b.ReasonCode, b.Reason = "disk_replacement_waiting_restart", "仅观测磁盘替换版本；旧进程未被视作已加载此版本"
	if probe.failureCode != "" {
		b.VersionState = "unknown"
		b.ReasonCode = probe.failureCode
	} else {
		prefix, header := runtimeHeaderPath(component, name, b.Version, shared)
		meta := readRuntimeHeader(fs, component, prefix, header, c.metadataRead)
		b.MetadataDigest = meta.digest
		if meta.reason == "" && meta.version == b.Version {
			b.VersionState = "corroborated"
		}
		after, e1 := f.Stat()
		disk, e2 := fs.Stat(strings.TrimPrefix(name, "/"))
		if e1 != nil || e2 != nil || !sameRuntimeFile(info, after) || !sameRuntimeFile(info, disk) {
			return nil
		}
		if runtimeLocalTimestampFS(f) {
			c.generationBeforeStart(pd, info, b.SHA256, p.StartTicks)
		}
	}
	b.ID = digest("runtime-disk-build-v1", b.FileIdentity, b.SHA256, b.Version, b.MetadataDigest, b.VersionState, b.ReasonCode)
	return &b
}
