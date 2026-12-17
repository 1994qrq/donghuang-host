package inventory

import "os"

func rpmDistribution(id string) bool {
	switch id {
	case "alinux", "anolis", "rhel", "rocky", "almalinux", "centos", "fedora":
		return true
	}
	return false
}

func packageDBGeneration(root *os.Root, path string, rpm bool) string {
	if rpm {
		return rpmDBIdentity(path)
	}
	info, err := root.Stat("var/lib/dpkg/status")
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	id := runtimeIdentity(info)
	if id == "" {
		return ""
	}
	return digest("dpkg-generation", id)
}
