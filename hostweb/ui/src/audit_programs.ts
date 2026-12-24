import { tr } from "./language";

export type UnrecordedProgram = {program:string; processes:number; pids?:number[]; site?:boolean};
// Programs the kernel does not record because they are older than its first
// recording, as one line: "php-fpm (5), node (2)".
export function programList(rows: UnrecordedProgram[]) {
  return rows.map((r) => `${r.program} (${r.processes})`).join(tr("、", ", "));
}
