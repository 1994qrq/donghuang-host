import { tr } from "./language";
import { useState } from "react";

const invisible = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const reveal = (line: string) => Array.from(line, character =>
  invisible.test(character) ? `[U+${character.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}]` : character,
).join("");

export function SuggestedCommands({ lines }: { lines: string[] }) {
  const [review, setReview] = useState<string>();
  const [status, setStatus] = useState("");
  return <section className="chat-commands" aria-label={tr("核对 AI 建议命令", "Review AI command")}>
    <strong>{tr("AI 建议 · 尚未执行", "AI suggestion · Not executed")}</strong>
    <p>{tr("命令可能受网页或日志内容影响。请先核对目标、权限和恢复方法；复制不会经过修复执行器预检。", "Web or log content may influence commands. Verify target, privileges and recovery. Copying bypasses repair preflight.")}</p>
    {lines.map((line, index) => {
      const identity = `${index}:${line}`;
      const unsafe = invisible.test(line);
      return <div key={identity}>
        <pre dir="ltr">{reveal(line)}</pre>
        {unsafe ? <p role="status">{tr("含换行、隐藏或方向控制字符，已标出并禁用复制。请重新核对建议。", "Newlines, hidden or direction controls highlighted. Copy disabled. Review the suggestion.")}</p> : review === identity ? <>
          <button type="button" className="btn subtle" onClick={async () => {
            setReview(undefined);
            try {
              await navigator.clipboard.writeText(line);
              setStatus(tr("已复制第 {0} 条，未执行", "Copied command {0} without executing", index+1));
            } catch { setStatus(tr("浏览器无法复制，请核对浏览器剪贴板权限。", "Copy unavailable. Check browser permissions.")); }
          }}>{tr("确认复制这一条", "Confirm copy")}</button>{" "}
          <button type="button" className="btn ghost" onClick={()=>setReview(undefined)}>{tr("取消", "Cancel")}</button>
        </> : <button type="button" className="link-btn" onClick={()=>{ setStatus(""); setReview(identity); }}>{tr("核对并复制第 ", "Review and copy #")}{index+1}{tr(" 条", " records")}</button>}
      </div>;
    })}
    <small role="status">{status}</small>
  </section>;
}
