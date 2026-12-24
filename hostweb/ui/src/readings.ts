import { actionSentences } from "./action-text";
import { counted } from "./counted";
import { helperSentences } from "./helper-text";
import { kindReadings, matterEndings, matterSentences } from "./matter-text";
import { postureSentences } from "./posture-text";
import { replySentences } from "./reply-text";
import { sourceSentences } from "./source-text";
import { statusSentences } from "./status-text";
import { vulnerabilitySentences } from "./vulnerability-text";

// What the program writes about the host is stored in Chinese. These tables are
// how the English console reads it, and only that console fetches them (see
// record-text.ts). {0}, {1}… stand for values taken from the text. A text that
// matches nothing here is shown as it was written, never hidden and never
// guessed at. record_text_test.go fails when the program gains a sentence that
// has no entry. The table below is for alerts and events.
type Pair = readonly [zh: string, en: string];

const sentences: readonly Pair[] = [
  // Logins
  ["SSH 认证失败", "SSH authentication failed"],
  ["SSH 认证成功；不代表已确认入侵", "SSH authentication succeeded. This is not proof of an intrusion."],
  ["同一网络来源在观察窗口内多次 SSH 认证失败；可能为口令猜测，也可能是运维配置错误", "One source failed SSH authentication repeatedly within the window. It may be password guessing or a misconfigured client."],
  ["连续认证失败后出现成功登录，需要核对账号和后续主机行为；尚不能认定失陷", "A login succeeded after repeated failures. Check the account and what happened next. This is not yet proof of a compromise."],
  ["{0} 个地址在 {1} 秒内一共猜了 {2} 次 SSH 密码，每个地址都没到单独告警的次数", "{0} addresses made {2} SSH password guesses within {1} seconds. None reached the threshold on its own."],
  ["{0} 个地址轮流猜了账号 {1} 的密码 {2} 次，随后一个没有在这里登录过的地址用密码登录成功；需要核对是不是本人", "{0} addresses took turns guessing the password of account {1}, {2} times. An address never seen here then logged in with a password. Check whether it was the owner."],
  ["Linux audit 记录；需结合主机上下文核对", "Linux audit record. Check it against what was happening on the host."],
  ["Linux audit 记录登录成功；不代表已确认入侵", "Linux audit recorded a successful login. This is not proof of an intrusion."],
  ["Linux audit 记录登录失败", "Linux audit recorded a failed login"],
  ["Linux audit 登录记录缺少明确结果，需核对原始审计", "This Linux audit login record has no clear result. Check the original audit log."],
  ["Linux audit 记录进程执行", "Linux audit recorded a process start"],
  ["Linux audit 记录用户命令事件；命令正文未保存", "Linux audit recorded a user command. The command text is not stored."],
  ["sudo 执行了 root 命令；需结合运维上下文核对，不自动判定入侵", "sudo ran a command as root. Check it against planned work. It is not treated as an intrusion by itself."],
  ["{0} 在两分钟内让服务连续拒绝了 {1} 次登录", "{0} had {1} logins in a row refused by the service within two minutes"],
  ["{0} 在被拒 {1} 次之后登录成功了", "{0} logged in after {1} refusals"],
  ["FTP 登录被拒绝", "An FTP login was refused"],
  ["FTP 登录成功", "An FTP login succeeded"],
  ["{0} 登录被拒绝", "{0} refused a login"],
  ["多次失败后出现 SSH 登录成功", "An SSH login succeeded after many failures"],
  ["{0} 登录成功", "{0} accepted a login"],
  // Network
  ["内核记录的入站新连接探测；采样记录不代表全量流量", "New inbound connection recorded by the kernel. Records are sampled and do not show all traffic."],
  ["内核记录的入站 ICMP 探测；源地址可能伪造，采样不代表全量流量", "Inbound ICMP probe recorded by the kernel. The source address may be forged, and records are sampled."],
  ["同一来源短期探测多个主机端口；需排除授权扫描", "One source probed many ports in a short time. Rule out an authorised scan."],
  ["同一来源在 {0} 小时内探测了 {1} 个不同端口；正常访问不会这样做，这是扫描", "One source probed {1} different ports within {0} hours. Normal use does not do this. It is a scan."],
  ["本机向内网机器的管理或数据库端口发起了新连接", "This host opened a new connection to a management or database port on the internal network"],
  ["这台服务器在 10 分钟内连接了内网 {0} 台机器的管理或数据库端口（{1}）", "This server connected to management or database ports on {0} internal machines within 10 minutes ({1})"],
  ["同一来源在 {0} 秒内访问 {1}，内核记录了 {2} 条 TCP 新连接采样；未记录握手或认证结果。", "One source reached {1} within {0} seconds. The kernel sampled {2} new TCP connections. Handshake and login results are not recorded."],
  ["同一来源在 {0} 秒内向 {1} 发起至少 {2} 组不同地址/端口组合的连接尝试；已排除相同组合的重复采样", "One source made at least {2} distinct connection attempts to {1} within {0} seconds. Repeated samples of the same attempt are excluded."],
  ["一个 SSH 登录会话在 {0} 上开了转发端口", "An SSH login session opened a forwarded port on {0}"],
  ["本机的 ssh 客户端在 {0} 上开了转发端口", "An ssh client on this host opened a forwarded port on {0}"],
  ["隧道或内网穿透程序在运行：{0}", "A tunnelling program is running: {0}"],
  // Listeners
  ["{0} 新出现对外监听：{1}", "{0} started listening for outside connections: {1}"],
  ["{0} 的监听范围从「{1}」变成了「{2}」", "{0} widened what it listens on, from {1} to {2}"],
  ["{0} 的监听范围收窄为「{1}」", "{0} narrowed what it listens on to {1}"],
  ["端口 {0} 的监听程序已确认：{1}", "Program listening on port {0} identified: {1}"],
  ["同一个端口换了程序在监听：{0} → {1}", "A different program now listens on the same port: {0} → {1}"],
  // Files and programs
  ["dpkg 事务与当前安装版本、包文件清单一致", "The dpkg transaction matches the installed version and the package file list"],
  ["系统持久化文件新增；需核对是否为授权变更", "A file that runs at startup or on a schedule was added. Check whether the change was authorised."],
  ["系统持久化文件内容改变；需核对发布或运维变更", "A file that runs at startup or on a schedule was changed. Check it against releases and planned work."],
  ["系统持久化文件被移除；需核对是否为授权清理", "A file that runs at startup or on a schedule was removed. Check whether the cleanup was authorised."],
  ["自启动或登录凭据被{0}：{1}（{2}）", "Startup or login file {0}: {1} ({2})"],
  ["维护操作引起的主机变更", "Change made by maintenance on this host"],
  ["进程已执行：{0}", "Process started: {0}"],
  ["{0} 在以机器的速度执行命令", "{0} is running commands at machine speed"],
  ["程序放在临时目录里运行，文件随后被删除；需核对来源", "A program ran from a temporary directory and its file was then deleted. Check where it came from."],
  ["程序放在临时目录里运行；需核对来源", "A program is running from a temporary directory. Check where it came from."],
  ["程序的文件已被删除，但进程仍在运行；系统更新替换文件后会这样，若当时没有更新过系统则需核对来源", "The program file was deleted but the process is still running. A system update does this. If there was no update, check where it came from."],
  ["进程需要核对来源", "Check where this process came from"],
  ["内核审计系统调用元数据", "Kernel audit system call metadata"],
  ["同一程序反复改写或成批生成同一类网站脚本，已改为计数", "One program keeps rewriting or mass-producing the same kind of site script. Further writes are counted instead of listed."],
  ["上传请求与网站脚本写入证据关联", "An upload request matches a site script that was written"],
  ["应用记录了本次上传的工作进程与脚本目标，等待独立内核写入证据", "The application recorded the worker and target script of this upload. Waiting for separate kernel evidence of the write."],
  ["AI 紧急停止了服务 {0}", "AI made an emergency stop of service {0}"],
  // Websites
  ["同一来源在一分钟内收到至少 20 次服务端错误（5xx）；请检查上游服务和容量，不能据此认定攻击", "One source received at least 20 server errors (5xx) within a minute. Check the upstream service and its capacity. This is not proof of an attack."],
  ["同一来源在一分钟内收到至少 20 次认证或权限拒绝（401/403）；需核对凭据和业务调用，尚无独立攻击证据", "One source was refused at least 20 times (401/403) within a minute. Check the credentials and the calling application. There is no separate evidence of an attack."],
  ["同一来源在一分钟内收到至少 20 次客户端请求错误（4xx）；需核对请求及业务状态，不能据此认定扫描", "One source received at least 20 client errors (4xx) within a minute. Check the requests and the application. This is not proof of a scan."],
  ["同一来源在 {0} 分钟内请求了至少 {1} 个不同且没有正常返回的路径", "One source requested at least {1} different paths within {0} minutes and none returned normally."],
  ["同一来源在 {0} 分钟内请求了至少 {1} 个不同且没有正常返回的路径，分布在 {2} 个站点", "One source requested at least {1} different paths across {2} sites within {0} minutes and none returned normally."],
  ["同一来源连续请求了至少 {0} 个不同的配置、备份或诊断路径（共 {1} 次），符合敏感信息扫描特征", "One source requested at least {0} different configuration, backup or diagnostic paths ({1} requests). This matches a scan for sensitive files."],
  ["同一来源在 {0} 分钟内请求了 {1} 次诱饵路径。是否返回敏感内容需结合请求和应用记录核查。", "One source requested decoy paths {1} times within {0} minutes. Check the requests and the application log for what was returned."],
  ["同一来源对 {0} 请求了 {1} 次，状态码始终是 {2}，返回长度只在 {3} 字节之间来回跳 {4} 次；仅记录响应模式，尚无独立攻击证据", "One source requested {0} {1} times. The status was always {2} and the reply length switched between {3} bytes {4} times. The pattern is recorded. There is no separate evidence of an attack."],
  ["接口返回认证或权限拒绝（{0}），响应长度发生变化；需核对凭据与业务调用，不能据此认定攻击", "The endpoint refused access ({0}) and the reply length varied. Check the credentials and the calling application. This is not proof of an attack."],
  ["同一来源一分钟内多次登录失败；像程序在猜密码，不是人输错了几次", "One source failed to log in many times within a minute. This looks like a program guessing passwords, not a person mistyping."],
  ["同一来源一分钟内反复提交登录，网站每次都给出几乎一样的回应；像程序在猜密码，不是人输错了几次", "One source submitted a login over and over within a minute and got almost the same answer each time. This looks like a program guessing passwords, not a person mistyping."],
  ["同一来源连续猜登录密码之后，网站放行了一次；很像密码被猜中，需要马上核对", "After guessing passwords again and again, this source was let through once. A password may have been found. Check this now."],
  ["触发本次汇总的访问日志样本，不代表整个窗口", "Sample log line that triggered this summary. It does not represent the whole window."],
  ["延迟日志包含 Web 探测特征，未参与实时速率判定或自动封禁", "A late log line contains signs of web probing. It was not used for live rate checks or automatic blocks."],
  ["延迟日志里有请求碰了攻击专用路径，未参与实时判定或自动封禁", "A late log line shows a request for a path only attack tools use. It was not used for live checks or automatic blocks."],
  ["有人请求了只有攻击工具才会访问的路径；这是探测意图，不是已得手的证据", "Someone requested a path only attack tools use. It shows intent to probe, not that anything succeeded."],
  ["访问日志出现 Web 探测特征；尚不是漏洞利用成功的证据", "The access log shows signs of web probing. This is not proof that an exploit succeeded."],
  ["错误日志关联线索；来源字段不能用于自动或自主封禁", "Lead from an error log. Its source field is never used for automatic blocks."],
  ["服务访问日志元数据", "Service access log metadata"],
  ["Web 服务访问已登记的依赖目标", "A web service reached one of its registered dependencies"],
  ["存在版本风险的对外监听服务同时出现探测特征", "A service that listens for outside connections has a version risk and is also being probed"],
  ["本机网站复核未完成", "The local site check did not finish"],
  ["本机复核可读取{0}，外部响应未确认", "The local check could read {0}. What outside visitors receive is not confirmed."],
  ["AI 巡检向这个服务发验证请求的同一时刻：{0}", "At the same moment the AI patrol sent this service a test request: {0}"],
  // What was done
  ["观察模式，仅告警", "Observe mode. Alert only."],
  ["离线回放，仅验证检测规则；不执行系统操作", "Offline replay. It only checks detection rules and changes nothing on the system."],
  ["记录证据，管理员核对后处置", "Evidence recorded. An administrator decides what to do."],
  ["主机行为仅告警；需结合授权变更和后续进程活动核对", "Host activity only raises an alert. Check it against authorised changes and later process activity."],
  ["管理白名单或本地保留地址，仅告警", "Allowlisted management source or a reserved local address. Alert only."],
  ["内网/共享中转来源或管理员已确认误报，保留证据，不自动封禁", "Internal or shared relay source, or marked as a false positive by an administrator. Evidence kept, no automatic block."],
  ["内网地址，多半是反向代理、容器网络或运维探针，仅记录不封禁", "Internal address, most likely a reverse proxy, container network or monitoring probe. Recorded, not blocked."],
  ["管理员已把该来源的同类记录标为误报，本次仅记录；如要恢复自动封禁，请重新打开这条规则", "An administrator marked this kind of record from this source as a false positive. Recorded only. Reopen that rule to allow automatic blocks again."],
  ["证据保存后核验现有来源限制，不把历史规则记录当作当前生效证明", "Existing restrictions are checked after the evidence is saved. A past rule record is not proof that a block is active now."],
  ["已核验内核现有来源限制，保留本次证据；未重复提交或延长封禁", "The kernel already restricts this source. Evidence kept. The block was not repeated or extended."],
  ["沿用既有处置创建的来源封禁（已核验内核），保留本次证据；未重复提交或延长封禁", "An earlier action already blocks this source, confirmed in the kernel. Evidence kept. The block was not repeated or extended."],
  ["沿用既有永久来源封禁（已核验内核），保留本次证据；没有新建自动临时封禁", "A permanent block already covers this source, confirmed in the kernel. Evidence kept. No temporary block was added."],
  ["该来源已有限制，本次扫描证据已保留；未重复提交封禁", "This source is already restricted. Evidence of this scan is kept and no second block was submitted."],
  ["该来源在最近一轮里已被多次封禁仍然回来，证据保存后升级为不受期限的封禁；解除后重新计次", "This source kept coming back after several blocks. The next block has no expiry. Releasing it resets the count."],
  ["证据保存后才尝试执行临时封禁", "A temporary block is attempted only after the evidence is saved"],
  ["永久封禁数量已达上限，本次按最高一档临时封禁执行；请到防护页清理不再需要的封禁", "The limit of permanent blocks is reached, so the longest temporary block was used. Remove blocks you no longer need on the Protection page."],
  ["已记录连接频率异常；本次没有触发自动封禁", "Unusual connection rate recorded. It did not trigger an automatic block."],
  ["短时间探测了大量端口，已自动临时封禁；管理来源与内网地址不受影响", "Temporarily blocked for probing many ports in a short time. Management sources and internal addresses are not affected."],
  ["在较长的时间里逐个试了大量端口，已自动临时封禁；内部管理来源与内网地址不受影响", "Temporarily blocked for trying many ports one by one over a longer time. Management sources and internal addresses are not affected."],
  ["探测包不能排除源地址伪造，且样本未达到自动封禁门槛，仅告警", "The source address of these probes may be forged, and the samples are below the blocking threshold. Alert only."],
  ["扫描样本未达到自动封禁门槛，仅告警", "The scan samples are below the blocking threshold. Alert only."],
  ["需要核对成功登录与后续主机行为，不据此自动封禁", "Check the successful login and what happened next. This does not cause an automatic block."],
  ["原临时限制已到期或剩余不足一秒；本次未新建封禁，新的达阈值事件可再次触发处置", "The earlier temporary restriction has expired. No new block was made. Another event over the threshold can trigger one."],
  ["内核未确认来源封禁生效，请检查执行器；历史规则记录不代表当前保护", "The kernel did not confirm that the source is blocked. Check the executor. A past rule record is not current protection."],
  ["nftables 已接受该来源的临时丢弃规则；到期由内核移除", "nftables accepted a temporary drop rule for this source. The kernel removes it when it expires."],
  ["内核原自动封禁规则缺失，已恢复原规则；期限未延长", "The original block rule was missing from the kernel and has been restored. Its expiry was not extended."],
  ["存储或网络执行器不可用，未执行封禁", "Storage or the network executor is unavailable. No block was made."],
  ["内核未确认封禁成功，请检查执行器", "The kernel did not confirm the block. Check the executor."],
  ["一分钟内多次试探网站，已自动临时封禁该来源；到期由内核移除", "Temporarily blocked for probing the site repeatedly within a minute. The kernel removes the block when it expires."],
  ["请求了只有攻击工具才会访问的路径，已自动临时封禁该来源；到期由内核移除", "Temporarily blocked for requesting a path only attack tools use. The kernel removes the block when it expires."],
  ["同一来源在长时间窗口内多次探测敏感路径，已自动临时封禁；到期由内核移除", "Temporarily blocked for probing sensitive paths repeatedly over a long time. The kernel removes the block when it expires."],
  ["日志超出实时检测窗口，仅保留证据；没有据此封禁，也不能追溯当时的白名单。", "The log line arrived too late for live detection. Evidence kept, no block made. The allowlist at that time cannot be traced."],
  ["处理这条日志时，来源命中管理 IP 白名单；保留告警和证据，未封禁该来源。请核对目标服务是否受影响。", "The source was on the management allowlist when this line was processed. Alert and evidence are kept and the source was not blocked. Check whether the target service was affected."],
  ["维护归类由写入者或包记录支持；原始证据保留", "Classified as maintenance based on the writing process or package records. Original evidence kept."],
  ["由 AI 巡检的验证请求引起；原始证据保留", "Caused by a test request from the AI patrol. Original evidence kept."],
  ["来源分散，每个地址都没到自动封禁的次数；关闭 SSH 密码登录可以让这类尝试全部失效", "The sources are spread out and none reached the blocking threshold. Turning off SSH password login defeats all such attempts."],
  ["只记录和提醒，没有拦截这些连接", "Recorded and reported. These connections were not blocked."],
  ["管理员已把该来源标为误报，自动永久封禁随之撤销", "An administrator marked this source as a false positive, so its automatic permanent block was withdrawn"],
  ["按同一直接运行资产关联，不代表探测已命中列出的 CVE；未确认失陷", "Linked because both concern the same running asset. This does not mean the probe hit a listed CVE. No compromise is confirmed."],
  ["关联补证发现新的版本风险；原抑制记录保留，本条需重新核验", "Later evidence found a new version risk. The earlier suppression is kept, but this record needs another check."],
  ["旧版按未经核实的共享出口推断，仅记录而未封禁；这一豁免依据现已撤回。保留历史记录，不据旧事件自动追封；当前限制与白名单请看来源保护", "An older version assumed a shared exit without checking and did not block. That exemption has been withdrawn. The record is kept and old events cause no new block. See source protection for current restrictions and the allowlist."],
  ["来自同一进程内的 HTTP 模块；来源标识已脱敏，不用于直接封禁 IP", "From an HTTP module inside the same process. The source identifier is masked and is never used to block an IP."],
  ["已记录代理端口上的 TCP 新连接采样，需要业务认证日志才能判断是否在猜密码", "New TCP connections to a proxy port were sampled. Only the application's own login log can show whether passwords are being guessed."],
  ["内核记录 ct state new 的入站包，记录数是采样下限；重传也可能被计入，不能当作独立会话或失败登录次数", "The kernel records inbound packets that start a connection. The count is a sampled minimum and may include retransmissions. It is not a number of sessions or failed logins."],
  ["依据内核记录的源地址、源端口、目标地址与目标端口去重；这是连接尝试，不是握手成功数或密码错误数", "Counted by distinct source address, source port, destination address and destination port. These are connection attempts, not completed handshakes or wrong passwords."],
];

// Clauses that are appended to one of the sentences above.
const endings: readonly Pair[] = [
  ["；可能是失效链接、业务调用或路径探测；没有独立攻击证据，不单凭错误路径数量自动封禁", " They may be broken links, application calls or path probing. There is no separate evidence of an attack, and the number of errors alone never causes a block."],
  ["；未取得独立攻击证据，仅记录", " There is no separate evidence of an attack. Recorded only."],
  ["；已触发自动拦截条件，是否执行以处置记录为准；HTTP 状态码不能证明信息泄露", " This meets the condition for an automatic block. The action record shows whether one was made. An HTTP status alone does not prove a leak."],
  ["；已触发自动拦截条件，是否执行以处置记录为准；尚不能认定已进入", " This meets the condition for an automatic block. The action record shows whether one was made. This is not proof that anyone got in."],
  ["；后续规则变更已撤销该临时封禁", " A later rule change withdrew this temporary block."],
  ["；日志时间超出实时检测窗口，仅保留证据", " The log time is outside the live window. Evidence only."],
  ["；近期该路径的写入进程：{0}", " Processes that recently wrote to this path: {0}"],
  ["；远程管理入口出现异常密集连接，疑似自动探测或口令攻击", " Connections to this remote management service are unusually dense. This looks like automated probing or a password attack."],
  ["；未达到高频档，仅告警", " Below the high-rate level. Alert only."],
  ["；协议未确认，仅告警，不据此自动封禁", " The protocol is not confirmed. Alert only, no automatic block."],
  ["；这个服务本来就不该对公网开放的话，关闭对外监听比封来源更彻底", " If this service should not be public, closing the outside listener is more thorough than blocking sources."],
  ["，由账号 {0} 的程序发起", ", started by programs of account {0}"],
  ["：账号 {0}", ": account {0}"],
  ["，来自 {0}", ", from {0}"],
  ["，来自软件包 {0}", ", from the package {0}"],
  ["，不属于任何软件包", ", not from any package"],
  ["，能获得 root 权限", ", can become root"],
  ["，{0} 把 SSH 密钥", ", {0} SSH keys"],
  ["，开机自启", ", starts at boot"],
  ["，正在运行", ", running"],
  ["，现在没有在运行", ", not running now"],
  ["，读不到运行状态", ", state cannot be read"],
  ["，不用密码就能进", ", lets anyone in without a password"],
  ["，要密码", ", asks for a password"],
  ["，TLS", ", TLS"],
  ["，HTTP {0}", ", HTTP {0}"],
];

// Short Chinese values that appear inside the sentences.
const words: readonly Pair[] = [
  ["进程身份未取得的服务", "A service whose process could not be identified"],
  ["端口 {0} 上的服务（进程身份未取得）", "the service on port {0} (process not identified)"],
  ["端口 {0} 上的多个监听（按目标地址匹配）", "several listeners on port {0} (matched by destination address)"],
  ["多个监听共用端口，目标地址缺失；协议与归属待核验", "several listeners sharing a port (destination address missing)"],
  ["多个监听匹配同一目标，协议与进程归属待核验", "several listeners matching the same destination"],
  ["{0}（端口 {1}）", "{0} (port {1})"],
  ["{0} 等 {1} 个地址", "{0} and others, {1} addresses in all"],
  ["账号 {0}", "Account {0}"],
  ["{0} {1} 次", "{0} ×{1}"], ["没有回应 ×{0}", "no answer ×{0}"],
  ["仅本机", "this host only"], ["指定地址", "a specific address"], ["所有网卡", "all interfaces"],
  ["frp 服务端", "frp server"], ["frp 客户端", "frp client"], ["远程桌面", "Remote Desktop"],
  ["邮件服务", "Mail service"], ["文件共享", "File sharing"], ["消息队列", "Message queue"],
  ["改写", "rewritten"], ["新建", "created"], ["删除", "deleted"], ["替换为", "replaced"], ["改变了权限或属主", "changed in permissions or owner"], ["{0} 和 {1}", "{0} and {1}"],
  ["账号数据库：新增或改名一个可登录账号", "account database: adding or renaming an account that can log in"],
  ["口令哈希：改密码或清空口令", "password hashes: changing or clearing a password"],
  ["组数据库：把账号塞进 sudo 或 docker 组", "group database: adding an account to the sudo or docker group"],
  ["组口令", "group passwords"], ["提权规则", "privilege rules"], ["提权规则片段", "privilege rule fragment"],
  ["远程登录策略：它可以放开口令登录或改端口", "remote login policy: it can allow password login or change the port"],
  ["远程登录策略片段", "remote login policy fragment"], ["系统计划任务", "system scheduled tasks"],
  ["计划任务片段", "scheduled task fragment"], ["每日计划任务", "daily scheduled tasks"], ["每小时计划任务", "hourly scheduled tasks"],
  ["每周计划任务", "weekly scheduled tasks"], ["每月计划任务", "monthly scheduled tasks"], ["用户计划任务", "user scheduled tasks"],
  ["免密登录公钥目录", "public keys that allow login without a password"],
  ["密钥登录", "with a key"], ["密码登录", "with a password"], ["已停止", "stopped"], ["数据库导出文件", "database export"],
  ["告警", "Alert"], ["漏洞", "Vulnerability"], ["处置", "Action"], ["误报", "False positive"], ["整台服务器", "The whole server"],
  ["端口 {0}", "port {0}"],
];

const slot = /\{(\d+)\}/g;
const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const fixedParts = (zh: string) => zh.split(/\{\d+\}/);
const fixedLength = ([zh]: Pair) => fixedParts(zh).join("").length;

// Most texts match one rule out of some two thousand, so a rule looks for its
// longest fixed part first and builds its expression when that is there.
class Rule {
  private readonly key: string;
  private readonly order: number[];
  private expression?: RegExp;
  constructor(private readonly zh: string, readonly en: string, private readonly ending = false) {
    this.key = fixedParts(zh).reduce((a, b) => b.length > a.length ? b : a);
    this.order = [...zh.matchAll(slot)].map((m) => Number(m[1]));
  }
  /** The text before an ending, then the values in the order of the Chinese. */
  match(text: string): string[] | null {
    if (!text.includes(this.key)) return null;
    this.expression ??= new RegExp(`^${this.ending ? "(.+)" : ""}${fixedParts(this.zh).map(escaped).join("(.+?)")}$`, "s");
    return text.match(this.expression)?.slice(1) ?? null;
  }
  fill(values: string[]): string {
    const value = (i: number) => values[this.order.indexOf(i)] ?? "";
    return counted(this.en, value).replace(slot, (_, i) => inside(value(Number(i))));
  }
}

const rules = (pairs: readonly Pair[], ending = false) => pairs.map(([zh, en]) => new Rule(zh, en, ending));
const wordRules = rules(words);
const endingRules = rules([...endings, ...matterEndings], true);
const sentenceRules = rules([
  ...sentences, ...matterSentences,
  ...kindReadings.flatMap(([zh, en]): Pair[] => [[zh, en], [`${zh}：{0}`, `${en}: {0}`]]),
  // Most specific first: some of these are little more than two values and a comma.
  ...[...postureSentences, ...statusSentences, ...actionSentences, ...vulnerabilitySentences, ...replySentences, ...sourceSentences, ...helperSentences]
    .sort((a, b) => fixedLength(b) - fixedLength(a)),
]);

const chinese = /\p{Script=Han}/u;
// A list of names or paths holds no Chinese word, only its punctuation.
const listed = (text: string) => text.replaceAll("、", ", ").replaceAll("，", ", ").replaceAll("：", ": ").replaceAll("；", "; ");
const closed = (text: string) => /[.!?…]$/.test(text) ? text : `${text}.`;

function inside(value: string): string {
  if (!chinese.test(value)) return listed(value);
  if (value.includes("、")) {
    const each = value.split("、").map(inside).join(", ");
    if (!chinese.test(each)) return each;
  }
  for (const word of wordRules) {
    const values = word.match(value);
    if (values) return word.fill(values);
  }
  return english(value) ?? value;
}

const known = new Map<string, string | null>();

function english(text: string): string | null {
  let reading = known.get(text);
  if (reading === undefined) {
    reading = chinese.test(text) ? withEnding(text) ?? whole(text) : listed(text);
    // A value that swallowed the next sentence: read them one by one if possible.
    if (reading === null || /[。；]/.test(reading)) reading = inParts(text) ?? labelled(text) ?? heading(text) ?? reading;
    if (known.size >= 4000) known.clear();
    known.set(text, reading);
  }
  return reading;
}

// The last clause comes off first, so that no value swallows a clause that has a
// reading of its own.
function withEnding(text: string): string | null {
  let longest = 0, reading: string | null = null;
  for (const ending of endingRules) {
    const [head, ...values] = ending.match(text) ?? [""];
    if (head.length <= longest) continue;
    const before = english(head);
    if (before === null) continue;
    longest = head.length;
    reading = (ending.en.startsWith(" ") ? closed(before) : before.replace(/\.$/, "")) + ending.fill(values);
  }
  return reading;
}

function whole(text: string): string | null {
  for (const sentence of sentenceRules) {
    const values = sentence.match(text);
    if (values) return sentence.fill(values);
  }
  return null;
}

// Several sentences written one after another: each needs a reading of its own.
function inParts(text: string): string | null {
  for (let i = 1; i < text.length; i++) {
    if (text[i] !== "。" && text[i] !== "；") continue;
    const rest = text.slice(i + 1).trim();
    const first = (rest && text[i] === "。" ? english(text.slice(0, i + 1)) : null) ?? english(text.slice(0, i));
    const second = first !== null && rest ? english(rest) : "";
    if (first !== null && second !== null) return `${closed(first)} ${second}`.trimEnd();
  }
  return null;
}

// "php：…": the name of what the text is about needs no reading.
function labelled(text: string): string | null {
  const [, label, rest] = text.match(/^([^：\p{Script=Han}]+)：(.+)$/su) ?? [];
  const reading = rest ? english(rest) : null;
  return reading === null ? null : `${label}: ${reading}`;
}

// "what · where": names put side by side.
function heading(text: string): string | null {
  if (!text.includes(" · ")) return null;
  const parts = text.split(" · ").map(inside).join(" · ");
  return chinese.test(parts) ? null : parts;
}

/** The English for a text the host wrote, or the text itself. */
export function read(text: string): string {
  if (!chinese.test(text)) return listed(text);
  const reading = english(text.trim());
  if (reading !== null) return reading;
  // Not a sentence, perhaps a name that stands alone.
  const word = inside(text.trim());
  return chinese.test(word) ? text : word;
}
