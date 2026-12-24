import { useSyncExternalStore } from "react";
import { counted } from "./counted";

type Language = "zh-CN" | "en";
const key = "donghuang.language";
function initial(): Language {
  try {
    const saved = localStorage.getItem(key);
    if (saved === "zh-CN" || saved === "en") return saved;
  } catch { /* Private browsing may deny storage. */ }
  return navigator.language?.toLowerCase().startsWith("zh") ? "zh-CN" : "en";
}

let language = initial();
const listeners = new Set<() => void>();
export const locale = () => language;
export function tr(zh: string, en: string, ...values: unknown[]): string {
  if (!values.length) return language === "en" ? en : zh;
  const template = language === "en" ? counted(en, (slot) => values[slot]) : zh;
  // Interpolate once. Never interpret braces or markup in a supplied value.
  return template.replace(/\{(\d+)\}/g, (_, i) => String(values[Number(i)] ?? ""));
}
function syncDocument() {
  document.documentElement.lang = language;
  document.title = tr("东皇钟 · 主机防护", "Donghuang · Host protection");
}
syncDocument();

// Only for static module-level label tables. Rebuild on language changes and
// switch the visible table before notifying React. No host data is stored here.
const tables: Array<() => void> = [];
export function labelsForUI<T extends object>(build: () => T): T {
  const table = build();
  tables.push(() => Object.assign(table, build()));
  return table;
}

// What only the English console needs is fetched before it is drawn. If that
// fails, the page still opens and shows those texts as they were written.
const needs: Array<() => Promise<unknown>> = [];
export function englishNeeds(load: () => Promise<unknown>) { needs.push(load); }
const ready = (next: Language) => Promise.allSettled(next === "en" ? needs.map(load => load()) : []);
export const languageReady = () => ready(language);

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => { listeners.delete(fn); };
}
export const useLanguage = () => useSyncExternalStore(subscribe, locale);
async function toggle() {
  const next = language === "en" ? "zh-CN" : "en";
  await ready(next);
  language = next;
  try { localStorage.setItem(key, language); } catch { /* In memory only. */ }
  syncDocument();
  tables.forEach(update => update());
  listeners.forEach(notify => notify());
}
export function LanguageSwitch() {
  const english = useLanguage() === "en";
  return <button type="button" className="language-switch" onClick={toggle}
    lang={english ? "zh-CN" : "en"} aria-label={english ? "切换至简体中文" : "Switch to English"}>
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
      <circle cx="12" cy="12" r="9.5"/><ellipse cx="12" cy="12" rx="4.2" ry="9.5"/><path d="M3 12h18"/>
    </svg>{english ? "中文" : "EN"}
  </button>;
}
