import * as Dialog from "@radix-ui/react-dialog";
import {
  XIcon,
  WarningCircleIcon,
  ArrowRightIcon,
  ShieldCheckIcon,
} from "@phosphor-icons/react";
import type { ReactNode } from "react";
export const severity: Record<string, string> = {
  info: "信息",
  low: "低风险",
  medium: "中风险",
  high: "高风险",
  critical: "严重",
};
export const actionNames: Record<string, string> = {
  resolve_covered: "关联处理已覆盖记录",
  block: "封禁来源",
  release: "撤销封禁",
  allowlist: "加入白名单",
  false_positive: "标记误报",
  resolve: "标记已处理",
  reopen: "重新打开",
  restrict_port: "限制端口来源",
  limit_rate: "按来源限速",
  release_port: "回滚端口限制",
  stop_service: "停止服务",
  start_service: "启动服务",
  quarantine_file: "隔离文件",
  restore_file: "恢复隔离的文件",
  kill_process: "结束进程",
  disable_unit: "禁用自启项",
  enable_unit: "重新启用自启项",
  emergency_review: "AI 应急判断",
  maintenance_window: "开始维护",
  maintenance_window_end: "结束维护",
  maintenance_approve: "登记部署维护",
  maintenance_revoke: "撤销维护登记",
  bulk_resolve: "批量标记已处理",
  bulk_false_positive: "批量标记误报",
  posture_accept: "体检项记为有意",
  posture_reopen: "体检项恢复提醒",
  bulk_reopen: "批量重新打开",
  suppression_create: "创建忽略规则",
  suppression_revoke: "撤销忽略规则",
};
export const reviewNames: Record<string, string> = {
  open: "待处理",
  resolved: "已处理",
  false_positive: "误报",
  suppressed: "已忽略",
};
// An alert's source is an address, or a marker for something that has none:
// this host itself, or many addresses acting together.
export const isAddress = (s?: string) =>
  !!s &&
  s !== "local" &&
  s !== "multiple" &&
  s !== "-" &&
  !s.startsWith("http:");
export const sourceName = (s?: string) =>
  s === "local" ? "本机行为" : s === "multiple" ? "多个地址" : s || "—";
export const kindNames: Record<string, string> = {
  machine_speed: "账号在以机器的速度执行命令",
  ssh_spray: "很多地址在同时猜 SSH 密码",
  ssh_success_after_spray: "轮流猜密码后有人登录成功",
  lateral_scan: "这台服务器在连接内网多台机器",
  outbound_probe: "连接了内网机器的管理端口",
  tunnel_tool: "隧道程序在运行",
  ssh_forward: "SSH 开了转发端口",
  ssh_failure: "SSH 密码输错",
  ssh_success: "SSH 登录成功",
  ssh_bruteforce: "有人在猜 SSH 密码",
  port_scan: "有人在扫描端口",
  network_probe: "网络试探",
  suspicious_process: "运行中的程序需要核对来源",
  persistence_new: "新增了开机自启项",
  persistence_changed: "自启项或登录密钥被修改",
  persistence_removed: "开机自启项被删除",
  sudo: "使用了管理员权限",
  audit_login: "登录记录",
  audit_login_unknown: "登录记录待核对",
  audit_exec: "程序运行记录",
  ssh_success_after_failures: "多次输错后登录成功",
  maintenance_change: "系统维护操作",
  package_transaction: "软件安装或升级",
  web_probe: "有人在试探网站",
  web_error_burst: "网站错误突然增多",
  web_blind_probe: "响应长度模式（历史记录）",
  web_response_pattern: "响应长度反复变化",
  web_login_failure: "有人连续猜登录密码",
  web_access: "网站访问",
  web_shell: "网站程序启动了命令行",
  assistant_check: "AI 巡检验证时触发",
  web_script_write: "网站脚本或权限发生变化",
  web_error_hint: "错误日志线索（不能认定来源）",
  web_recon: "多次网站请求需要核对",
  web_honeypot: "访问了诱饵路径",
  web_upload_script: "上传请求关联到脚本写入",
  web_exposure_local: "本机可读，外部响应未确认",
  web_egress: "网站程序主动连接外部",
  temporary_script: "临时目录里的脚本被运行",
  audit_record: "系统审计记录",
  audit_path: "关键文件被改动",
  service_stopped: "AI 紧急停止了服务",
};
export const time = (s?: string) =>
  !s || s.startsWith("0001")
    ? "—"
    : new Date(s).toLocaleString("zh-CN", {
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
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
      <span>{message}</span>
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
        共 {total.toLocaleString()} 条 · 第 {page} /{" "}
        {Math.max(1, Math.ceil(total / limit))} 页
      </span>
      <div>
        <button
          className="btn subtle"
          disabled={page <= 1}
          onClick={() => onPage(page - 1)}
        >
          上一页
        </button>
        <button
          className="btn subtle"
          disabled={page * limit >= total}
          onClick={() => onPage(page + 1)}
        >
          下一页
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
            <Dialog.Close className="icon-btn" aria-label="关闭">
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
      {seconds ? `${Math.floor(seconds / 60)}分 ${seconds % 60}秒` : "已到期"}
    </span>
  );
}
