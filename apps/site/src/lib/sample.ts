import { readFileSync } from "node:fs";
import { resolve } from "node:path";

/** The sample report, read from examples/report while the site is built. So the page always shows what the scanner really wrote. */
const folder = resolve(process.cwd(), "../../examples/report");
const read = (name: string): string => readFileSync(resolve(folder, name), "utf8");
const json = <T>(name: string): T => JSON.parse(read(name)) as T;

export const severities = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof severities)[number];

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  validation: string;
  cwe: string;
  owasp: string[];
  file: string;
  line: number;
  code: string;
  observed: string;
  exploitation: string;
  impact: string;
  benign: string;
  investigate: string;
}

interface Path {
  id: string;
  title: string;
  findings: string[];
  privilege: string;
  impact: string;
  assumptions: string[];
}

interface Area {
  kind: string;
  name: string;
  status: string;
  explanation: string;
}

interface Facts {
  seconds: number;
  auditor_version: string;
  started_at: string;
  ruleset_rules: number;
  target_unchanged: boolean;
  sandbox: { level: string };
}

export interface Step {
  title: string;
  level: string;
  severity: string;
  place: string;
  why: string;
  todo: string[];
  check: string;
}

export const findings = json<{ findings: Finding[] }>("findings.json").findings;
export const paths = json<{ attack_paths: Path[] }>("security-graph.json").attack_paths;
export const areas = json<Area[]>("coverage.json").filter(({ kind }) => kind === "domain");
export const facts = json<Facts>("scan-metadata.json");
export const isStrong = ({ validation }: Finding): boolean => validation !== "Potential vulnerability";

/** Markdown signs that the report escapes, and the few marks it uses. */
const plain = (text: string): string => text.replace(/\\(.)/g, "$1").replaceAll("&#58;", ":").replaceAll("**", "").trim();
const pick = (part: string, pattern: RegExp): string => plain(pattern.exec(part)?.[1] ?? "");

export const steps: Step[] = read("FIX-FIRST.md")
  .split(/^## \d+\. /m)
  .slice(1)
  .map((part) => {
    const level = pick(part, /\n\n(.+), \d+ places?\n/);
    const step = {
      title: pick(part, /^(.+)\n/),
      level,
      severity: level.split(",")[0]?.toLowerCase() ?? "",
      place: pick(part, /^- `(.+?)`/m),
      why: pick(part, /\*\*Why it matters\.\*\* (.+)\n/),
      todo: [...part.matchAll(/^\d+\. (.+)$/gm)].map((row) => plain(row[1] ?? "")),
      check: pick(part, /\*\*How to check it\.\*\* (.+)\n/),
    };
    if (!step.level || !step.place || !step.why || !step.todo.length) throw new Error(`FIX-FIRST.md has a new form: ${step.title}`);
    return step;
  });
