import { tr, labelsForUI, locale } from "./language";
import { recordText } from "./record-text";
import * as Dialog from "@radix-ui/react-dialog";
import {
  XIcon,
  WarningCircleIcon,
  ArrowRightIcon,
  ShieldCheckIcon,
} from "@phosphor-icons/react";
import type { ReactNode } from "react";
export const severity: Record<string, string> = labelsForUI(() => ({
  info: tr("信息", "Info"),
  low: tr("低风险", "Low"),
  medium: tr("中风险", "Medium"),
  high: tr("高风险", "High"),
  critical: tr("严重", "Critical"),
}));
export const actionNames: Record<string, string> = labelsForUI(() => ({
  resolve_covered: tr("关联处理已覆盖记录", "Resolve covered records"),
  block: tr("封禁来源", "Block source"),
  release: tr("撤销封禁", "Lift block"),
  allowlist: tr("加入白名单", "Add to allowlist"),
  false_positive: tr("标记误报", "Mark false positive"),
  resolve: tr("标记已处理", "Mark resolved"),
  reopen: tr("重新打开", "Reopen"),
  restrict_port: tr("限制端口来源", "Restrict port access"),
  limit_rate: tr("按来源限速", "Rate-limit source"),
  release_port: tr("回滚端口限制", "Remove port restriction"),
  stop_service: tr("停止服务", "Stop service"),
  start_service: tr("启动服务", "Start service"),
  quarantine_file: tr("隔离文件", "Quarantine file"),
  restore_file: tr("恢复隔离的文件", "Restore quarantined file"),
  kill_process: tr("结束进程", "Terminate process"),
  disable_unit: tr("禁用自启项", "Disable startup item"),
  enable_unit: tr("重新启用自启项", "Re-enable startup item"),
  emergency_review: tr("AI 应急判断", "AI emergency review"),
  maintenance_window: tr("开始维护", "Start maintenance"),
  maintenance_window_end: tr("结束维护", "End maintenance"),
  maintenance_approve: tr("登记部署维护", "Register deployment"),
  maintenance_revoke: tr("撤销维护登记", "Revoke maintenance"),
  bulk_resolve: tr("批量标记已处理", "Resolve selected"),
  bulk_false_positive: tr("批量标记误报", "Mark selected as false positives"),
  posture_accept: tr("体检项记为有意", "Accept as intentional"),
  posture_reopen: tr("体检项恢复提醒", "Resume posture reminders"),
  bulk_reopen: tr("批量重新打开", "Reopen selected"),
  suppression_create: tr("创建忽略规则", "Create suppression"),
  suppression_revoke: tr("撤销忽略规则", "Remove suppression"),
}));
export const reviewNames: Record<string, string> = labelsForUI(() => ({
  open: tr("待处理", "Inbox"),
  resolved: tr("已处理", "Resolved"),
  false_positive: tr("误报", "False positive"),
  suppressed: tr("已忽略", "Suppressed"),
}));
// An alert's source is an address, or a marker for something that has none:
// this host itself, or many addresses acting together.
export const isAddress = (s?: string) =>
  !!s &&
  s !== "local" &&
  s !== "multiple" &&
  s !== "-" &&
  !s.startsWith("http:");
export const sourceName = (s?: string) =>
  s === "local" ? tr("本机行为", "Host activity") : s === "multiple" ? tr("多个地址", "Multiple addresses") : s || "—";
export const kindNames: Record<string, string> = labelsForUI(() => ({
  machine_speed: tr("账号在以机器的速度执行命令", "Commands executed at machine speed"),
  ssh_spray: tr("很多地址在同时猜 SSH 密码", "Distributed SSH password guessing"),
  ssh_success_after_spray: tr("轮流猜密码后有人登录成功", "Successful login after distributed attempts"),
  lateral_scan: tr("这台服务器在连接内网多台机器", "Connections to multiple internal hosts"),
  outbound_probe: tr("连接了内网机器的管理端口", "Connection to an internal management port"),
  tunnel_tool: tr("隧道程序在运行", "Tunnel process running"),
  ssh_forward: tr("SSH 开了转发端口", "SSH forwarding listener"),
  ssh_failure: tr("SSH 密码输错", "Failed SSH authentication"),
  ssh_success: tr("SSH 登录成功", "Successful SSH login"),
  ssh_bruteforce: tr("有人在猜 SSH 密码", "SSH password guessing"),
  port_scan: tr("有人在扫描端口", "Port scan"),
  network_probe: tr("网络试探", "Network probe"),
  suspicious_process: tr("运行中的程序需要核对来源", "Verify the running program’s origin"),
  persistence_new: tr("新增了开机自启项", "Startup item added"),
  persistence_changed: tr("自启项或登录密钥被修改", "Startup item or login key modified"),
  persistence_removed: tr("开机自启项被删除", "Startup item removed"),
  sudo: tr("使用了管理员权限", "Administrative privileges used"),
  audit_login: tr("登录记录", "Login record"),
  audit_login_unknown: tr("登录记录待核对", "Login awaiting review"),
  audit_exec: tr("程序运行记录", "Process execution"),
  ssh_success_after_failures: tr("多次输错后登录成功", "Successful login after repeated failures"),
  maintenance_change: tr("系统维护操作", "System maintenance"),
  package_transaction: tr("软件安装或升级", "Software installation or upgrade"),
  web_probe: tr("有人在试探网站", "Web probing"),
  web_error_burst: tr("网站错误突然增多", "Web errors spiked"),
  web_blind_probe: tr("响应长度模式（历史记录）", "Response size pattern (historical)"),
  web_response_pattern: tr("响应长度反复变化", "Fluctuating response sizes"),
  web_login_failure: tr("有人连续猜登录密码", "Repeated login attempts"),
  web_login_after_failures: tr("连续猜网站密码之后被放行", "Let in after repeated web login guesses"),
  web_access: tr("网站访问", "Web traffic"),
  web_shell: tr("网站程序启动了命令行", "Shell launched by web application"),
  assistant_check: tr("AI 巡检期间启动过命令行（旧记录）", "Shell started during an AI review (old record)"),
  web_mail: tr("网站寄出了邮件", "Mail sent by a web application"),
  web_script_write: tr("网站脚本或权限发生变化", "Web script or permission changed"),
  web_script_rewrite: tr("网站程序反复改写同类脚本", "Web application keeps rewriting similar scripts"),
  web_error_hint: tr("错误日志线索（不能认定来源）", "Error log clue (source unverified)"),
  web_recon: tr("多次网站请求需要核对", "Review repeated web requests"),
  web_honeypot: tr("访问了诱饵路径", "Decoy path visited"),
  web_upload_script: tr("上传请求关联到脚本写入", "Script write linked to upload"),
  web_exposure_local: tr("本机可读，外部响应未确认", "Locally readable, external response unverified"),
  web_egress: tr("网站程序主动连接外部", "Outbound connection from web application"),
  temporary_script: tr("临时目录里的脚本被运行", "Script run from temporary directory"),
  audit_record: tr("系统审计记录", "System audit record"),
  audit_path: tr("关键文件被改动", "Critical file changed"),
  service_stopped: tr("AI 紧急停止了服务", "Emergency service stop by AI"),
  service_connect: tr("同一来源反复连接服务", "Repeated connections to a service"),
  service_auth_failure: tr("服务登录被拒绝", "Service login refused"),
  service_auth_success: tr("服务登录成功", "Service login succeeded"),
  service_auth_attack: tr("有人在猜服务的登录密码", "Service login guessing"),
  service_login_after_failures: tr("服务多次拒绝后登录成功", "Service login succeeded after refusals"),
  file_integrity: tr("启动或登录相关文件被改动", "Startup or login file changed"),
  process_exec: tr("程序运行记录", "Process execution"),
  exposure_new: tr("出现新的对外监听", "New listener open to other machines"),
  exposure_widened: tr("监听范围变大", "Listener opened to more networks"),
  exposure_narrowed: tr("监听范围收窄", "Listener narrowed"),
  exposure_identified: tr("监听程序已确认", "Listening program identified"),
  exposure_program_changed: tr("端口换了程序在监听", "Port taken over by another program"),
}));
export const time = (s?: string, seconds = true) =>
  !s || s.startsWith("0001")
    ? "—"
    : new Date(s).toLocaleString(locale(), {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: seconds ? "2-digit" : undefined,
        hour12: false,
      });
// For lists, where the second says nothing and the width is short.
export const shortTime = (s?: string) => time(s, false);
export function Pill({
  level,
  children,
}: {
  level?: string;
  children?: ReactNode;
}) {
  return (
    <span className={`pill ${level || "info"}`}>
      <span className="pill-dot" />
      {children || severity[level || "info"] || level}
    </span>
  );
}
export function ErrorBox({ message }: { message: string }) {
  return message ? (
    <div className="error-box" role="alert">
      <WarningCircleIcon size={20} />
      <span>{recordText(message)}</span>
    </div>
  ) : null;
}
export function Empty({
  title,
  detail,
  children,
}: {
  title: string;
  detail: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <ShieldCheckIcon size={34} weight="duotone" />
      <h3>{title}</h3>
      <p>{detail}</p>
      {children}
    </div>
  );
}
export function Panel({
  title,
  action,
  children,
  className = "",
}: {
  title?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {title && (
        <header className="panel-head">
          <h2>{title}</h2>
          {action}
        </header>
      )}
      {children}
    </section>
  );
}
export function PageTitle({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle: string;
  children?: ReactNode;
}) {
  return (
    <div className="page-title">
      <div>
        <h1>{title}</h1>
        <p>{subtitle}</p>
      </div>
      {children}
    </div>
  );
}
export function Pager({
  page,
  total,
  limit = 25,
  onPage,
}: {
  page: number;
  total: number;
  limit?: number;
  onPage: (n: number) => void;
}) {
  return (
    <div className="pager">
      <span>
        {tr("共 ", "Total ")}{tr("{0} 条 · 第 ", "{0} records · Page ", total.toLocaleString())}{page} /{" "}
        {Math.max(1, Math.ceil(total / limit))}{tr(" 页", " ")}
      </span>
      <div>
        <button
          className="btn subtle"
          disabled={page <= 1}
          onClick={() => onPage(page - 1)}
        >
          {tr("上一页", "Previous")}
        </button>
        <button
          className="btn subtle"
          disabled={page * limit >= total}
          onClick={() => onPage(page + 1)}
        >
          {tr("下一页", "Next")}
        </button>
      </div>
    </div>
  );
}
export function Modal({
  open,
  onOpenChange,
  title,
  description,
  children,
  drawer = false,
  wide = false,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  children: ReactNode;
  drawer?: boolean;
  wide?: boolean;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content
          className={drawer ? "drawer" : wide ? "dialog wide" : "dialog"}
        >
          <div className="dialog-head">
            <div>
              <Dialog.Title>{title}</Dialog.Title>
              <Dialog.Description>{description}</Dialog.Description>
            </div>
            <Dialog.Close className="icon-btn" aria-label={tr("关闭", "Close")}>
              <XIcon size={22} />
            </Dialog.Close>
          </div>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
export function LinkButton({
  children,
  onClick,
}: {
  children: ReactNode;
  onClick: () => void;
}) {
  return (
    <button className="link-btn" onClick={onClick}>
      {children}
      <ArrowRightIcon size={16} />
    </button>
  );
}
export function Countdown({ expires, now }: { expires: string; now: number }) {
  const seconds = Math.max(
    0,
    Math.ceil((new Date(expires).getTime() - now) / 1000),
  );
  return (
    <span className="mono">
      {seconds ? tr("{0}分 {1}秒", "{0}m {1}s", Math.floor(seconds / 60), seconds % 60) : tr("已到期", "Expired")}
    </span>
  );
}
