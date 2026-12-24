import { tr } from "./language";

// The agent writes its advice in Chinese from a fixed list (internal/vuln/groups.go, runtime_fix.go).
// TestNextActionsHaveEnglish keeps this table complete.
const english: Record<string, string> = {
  "按此应用环境核对依赖与来源；安装版本判断和运行代码复测分别处理": "Check the dependency and its source in this environment. Assess the installed version and the running code separately.",
  "该安装元数据版本已排除；继续核验运行代码，或由管理员接管尚未确认的运行范围": "The installed version is ruled out. Verify the running code, or track the unconfirmed runtime scope manually.",
  "这是宝塔面板自己的运行环境，随面板升级一起更新；不要在里面单独替换软件包": "This is the BT Panel's own runtime environment. A panel update replaces it. Do not change packages inside it.",
  "这个版本分支没有修复；改用列出的修复版本之一，重启对应实例后复扫": "This release branch gets no fix. Move to one of the fixed versions listed, restart the instance, then rescan.",
  "这个 PHP 分支没有修复；在宝塔软件商店安装列出的新版本，把网站切换过去，再停用旧版本": "This PHP branch gets no fix. Install a listed version from the BT Panel app store, switch the sites to it, then retire the old one.",
  "软件包已卸载，无需处理；移除不计为漏洞修复": "Package removed. No action needed. Removal does not count as a fix.",
  "保留本地移除回执，另行核验救援镜像；移除不计为漏洞修复": "Keep the local removal record and check rescue images separately. Removal does not count as a fix.",
  "保留修复记录，按周期复扫": "Keep the fix record and rescan on schedule.",
  "安装的版本已包含修复，无需升级；按周期复扫": "The installed version contains the fix. No upgrade needed. Rescan on schedule.",
  "发行版评定为没有实际安全影响，无需处理；评定变化后会重新列出": "The distribution sees no practical security impact. No action needed. Listed again if that changes.",
  "核对内核修复版本；在维护窗口升级并重启主机，复扫当前运行内核": "Check the fixed kernel version. Upgrade and reboot in a maintenance window, then rescan the running kernel.",
  "修复内核已安装；核对启动项后安排整机重启，再复扫": "The fixed kernel is installed. Check the boot entry, schedule a reboot, then rescan.",
  "修复内核与默认启动项已核对，安排整机重启后复扫": "The fixed kernel and default boot entry are verified. Schedule a reboot, then rescan.",
  "修复内核已并存安装，无需升级；确认能从新内核启动后移除旧内核包，再复扫": "The fixed kernel is installed beside this one. No upgrade needed. Once the new kernel has booted, remove the old kernel packages, then rescan.",
  "在维护窗口重启关联服务，然后复扫": "Restart the related services in a maintenance window, then rescan.",
  "安装的版本已包含修复，无需升级；补齐运行进程核对后复扫": "The installed version contains the fix. No upgrade needed. Complete the process check, then rescan.",
  "核对每个安装的上游安全版本，更新并重启对应实例后复扫": "Check the upstream fixed version for each installation. Update and restart it, then rescan.",
  "在维护窗口升级内核并重启主机，然后复扫": "Upgrade the kernel and reboot in a maintenance window, then rescan.",
  "升级到发行版修复版本，重启服务并复扫": "Upgrade to the fixed distribution version, restart the service, then rescan.",
  "发行版还没有发布修复；确认影响后，可先限制能访问该端口的来源": "No distribution fix yet. If affected, limit which sources can reach the port.",
  "升级到受支持版本；核对可停用的受影响模块（人工变更）": "Move to a supported release. Check whether the affected module can be disabled (manual change).",
  "核对可停用模块、减少服务暴露，持续关注修复公告": "Check for modules to disable, reduce exposure and watch for a fix.",
  "补充版本或运行条件证据，继续核对发行版状态": "Add version or runtime evidence and keep checking the distribution status.",
};

// Text from another agent version stays as it was written.
export const nextAction = (text = "") => tr(text, english[text] || text);
