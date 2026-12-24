import { englishNeeds, locale } from "./language";

let read: ((text: string) => string) | undefined;
englishNeeds(() => import("./readings").then((module) => { read = module.read; }));

/** A text the host wrote, in the language of the console. */
export function recordText(text: string | undefined): string {
  return text && read && locale() === "en" ? read(text) : text || "";
}
