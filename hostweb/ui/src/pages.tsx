import { ArrowRightIcon, InfoIcon, WarningCircleIcon } from "@phosphor-icons/react";
import type { API } from "./api";
import { useResource } from "./api";
import { ErrorBox, PageTitle, Panel, time } from "./components";

const supported = [
  "登录行为、监听变化、启动项与关键文件监控",
  "网站访问日志、内核审计和进程证据关联",
  "主机资产、运行组件与漏洞公告适用性核对",
  "来源限制、处置回执及有恢复条件的修复工作流",
];
const limits = [
  "具体可见范围取决于日志、权限、内核和保留期限。",
  "流量采样有限，未记录的事件无法补作完整审计。",
  "默认 Web 日志观察不代表在应用前阻断请求。",
  "程序无法据此证明业务授权、登录者身份或主机未被入侵。",
];

export function AboutPage({ api }: { api: API }) {
  const { data, error, retry } = useResource<{ current: string; revision: string; built_at: string; arch: string; installed?: string }>(api,"/api/v1/updates");
  return <>
    <PageTitle title="关于东皇钟" subtitle="Linux 主机防护 · 规则检测、证据核对与授权处置" />
    <div className="cols row">
      <Panel title="当前版本">
        <div className="panel-body form-stack">
          <ErrorBox message={error} />
          {error && <button className="btn subtle" onClick={retry}>重新读取版本</button>}
          <p><strong>{data?.current || "版本待核实"}</strong> · {data?.arch || "架构待核实"} · 构建于 {time(data?.built_at)}</p>
          <p>源码修订：<code className="build-revision">{data?.revision || "未提供"}</code></p>
          {data?.installed && data.current !== data.installed && <p role="status">磁盘版本为 {data.installed}，和运行版本不同。请查看版本与更新回执。</p>}
          <p>项目代码按 AGPL-3.0-only 提供。发行或修改后提供网络服务时，请向用户提供与此修订匹配的对应源码。第三方组件适用各自的许可。</p>
          <div className="button-row"><a className="link-btn" href="/LICENSE.txt" target="_blank" rel="noreferrer">AGPL v3 原文</a><a className="link-btn" href="/THIRD_PARTY_NOTICES.txt" target="_blank" rel="noreferrer">第三方声明与字体许可</a></div>
        </div>
      </Panel>
      <div className="settings-grid">
        <Panel title="支持的能力">
          <ul className="about-list">{supported.map(item => <li key={item}><InfoIcon/>{item}</li>)}</ul>
          <div className="panel-body"><a className="btn subtle" href="#settings/sensors">核对本机实际采集 <ArrowRightIcon/></a></div>
        </Panel>
        <Panel title="覆盖边界">
          <ul className="about-list">{limits.map(item => <li key={item}><WarningCircleIcon/>{item}</li>)}</ul>
        </Panel>
      </div>
      <Panel title="问题诊断" className="spaced">
        <div className="panel-body">
          <p>在服务器终端运行 <code>sudo donghuang doctor</code>。需要反馈时，用 <code>sudo donghuang doctor --json</code> 获取固定字段的诊断摘要，分享前自行核对。排障不需要提供管理密钥、原始日志和完整配置。</p>
        </div>
      </Panel>
    </div>
  </>;
}
