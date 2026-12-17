package packagerules

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

//go:embed repair-package-rules.json
var raw []byte

var rules struct {
	Version         int    `json:"version"`
	MaxPackages     int    `json:"max_packages"`
	CooldownSeconds int    `json:"cooldown_seconds"`
	Name            string `json:"name"`
	VersionPattern  string `json:"version_pattern"`
	Protected       string `json:"protected"`
}

var namePattern, versionPattern, protectedPattern *regexp.Regexp
var fingerprint string

func init() {
	if err := json.Unmarshal(raw, &rules); err != nil || rules.Version != 1 || rules.MaxPackages <= 0 || rules.CooldownSeconds <= 0 || rules.Name == "" || rules.Protected == "" || rules.VersionPattern == "" {
		panic("invalid embedded package upgrade policy")
	}
	namePattern = regexp.MustCompile("^(?:" + rules.Name + ")$")
	versionPattern = regexp.MustCompile("^(?:" + rules.VersionPattern + ")$")
	protectedPattern = regexp.MustCompile(rules.Protected)
	sum := sha256.Sum256(raw)
	fingerprint = hex.EncodeToString(sum[:])
}

func MaxPackages() int               { return rules.MaxPackages }
func Cooldown() time.Duration        { return time.Duration(rules.CooldownSeconds) * time.Second }
func Digest() string                 { return fingerprint }
func ValidVersion(value string) bool { return versionPattern.MatchString(value) }
func NameIssue(name string) string {
	if !namePattern.MatchString(name) {
		return "软件包名无效，不接受路径、模式或命令选项"
	}
	if protectedPattern.MatchString(strings.ToLower(name)) {
		return "受保护的系统包 " + name + " 不支持自主升级，请安排维护窗口人工升级并复扫"
	}
	return ""
}
