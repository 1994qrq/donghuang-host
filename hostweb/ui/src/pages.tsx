import { tr, labelsForUI } from "./language";
import { ArrowRightIcon, InfoIcon, WarningCircleIcon } from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, PageTitle, Panel, time } from "./components";

const supported = labelsForUI(() => ([
  tr("登录行为、监听变化、启动项与关键文件监控", "Logins, listeners, startup and critical files"),
  tr("网站访问日志、内核审计和进程证据关联", "Correlation of web logs, kernel audit and process evidence"),
  tr("主机资产、运行组件与漏洞公告适用性核对", "Assets, running components and advisory applicability"),
  tr("来源限制、处置回执及有恢复条件的修复工作流", "Source restrictions, receipts and conditional repair recovery"),
]));
const limits = labelsForUI(() => ([
  tr("具体可见范围取决于日志、权限、内核和保留期限。", "Coverage depends on logs, privileges, kernel and retention."),
  tr("流量采样有限，未记录的事件无法补作完整审计。", "Sampling is limited. Missing events cannot be reconstructed."),
  tr("默认 Web 日志观察不代表在应用前阻断请求。", "Default web log observation does not block requests before the application."),
  tr("程序无法据此证明业务授权、登录者身份或主机未被入侵。", "Evidence cannot establish authorisation, login identity or absence of compromise."),
]));

export function AboutPage({ api }: { api: API }) {
  const { data, error, retry } = useResource<{ current: string; revision: string; built_at: string; arch: string; installed?: string }>(api,"/api/v1/updates");
  return <>
    <PageTitle title={tr("关于东皇钟", "About Donghuang")} subtitle={tr("Linux 主机防护 · 规则检测、证据核对与授权处置", "Linux host protection · Detection, evidence review and authorised response")} />
    <div className="cols row">
      <Panel title={tr("当前版本", "Current version")}>
        <div className="panel-body form-stack">
          <ErrorBox message={error} />
          {error && <button className="btn subtle" onClick={retry}>{tr("重新读取版本", "Refresh version")}</button>}
          <p><strong>{data?.current || tr("版本待核实", "Version unconfirmed")}</strong> · {data?.arch || tr("架构待核实", "Architecture unconfirmed")}{tr(" · 构建于 ", " · Built ")}{time(data?.built_at)}</p>
          <p>{tr("源码修订：", "Source revision: ")}<code className="build-revision">{data?.revision || tr("未提供", "Unavailable")}</code></p>
          {data?.installed && data.current !== data.installed && <p role="status">{tr("磁盘版本为 ", "On disk: ")}{data.installed}{tr("，和运行版本不同。请查看版本与更新回执。", ". Running version differs. Check update receipts.")}</p>}
          <p>{tr("项目代码按 AGPL-3.0-only 提供。发行或修改后提供网络服务时，请向用户提供与此修订匹配的对应源码。第三方组件适用各自的许可。", "Licensed under AGPL-3.0-only. Provide corresponding source for this revision when distributing or hosting a modified version for network users. Third-party components retain their licences.")}</p>
          <div className="button-row"><a className="link-btn" href="/LICENSE.txt" target="_blank" rel="noreferrer">{tr("AGPL v3 原文", "AGPL v3 text")}</a><a className="link-btn" href="/THIRD_PARTY_NOTICES.txt" target="_blank" rel="noreferrer">{tr("第三方声明与字体许可", "Third-party and font licences")}</a></div>
        </div>
      </Panel>
      <div className="settings-grid">
        <Panel title={tr("支持的能力", "Capabilities")}>
          <ul className="about-list">{supported.map(item => <li key={item}><InfoIcon/>{item}</li>)}</ul>
          <div className="panel-body"><a className="btn subtle" href="#settings/sensors">{tr("核对本机实际采集 ", "Check actual coverage ")}<ArrowRightIcon/></a></div>
        </Panel>
        <Panel title={tr("覆盖边界", "Coverage limits")}>
          <ul className="about-list">{limits.map(item => <li key={item}><WarningCircleIcon/>{item}</li>)}</ul>
        </Panel>
      </div>
      <Panel title={tr("问题诊断", "Diagnostics")} className="spaced">
        <div className="panel-body">
          <p>{tr("在服务器终端运行 ", "In a server terminal run ")}<code>sudo donghuang doctor</code>{tr("。需要反馈时，用 ", ". To report a problem, use ")}<code>sudo donghuang doctor --json</code>{tr(" 获取固定字段的诊断摘要，分享前自行核对。排障不需要提供管理密钥、原始日志和完整配置。", " for a limited diagnostic summary. Review before sharing. Omit admin keys, raw logs and full settings.")}</p>
        </div>
      </Panel>
    </div>
  </>;
}
