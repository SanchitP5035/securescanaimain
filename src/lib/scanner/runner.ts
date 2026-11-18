import { useSyncExternalStore } from "react";
import { generateDemoAlerts } from "./demo";
import { overallRisk, processAlerts } from "./risk";
import type { RawAlert, Scan, ScanMode } from "./types";
import { getSettings, saveScan } from "../store";
import { zapAlerts, zapStart, zapStartActive, zapStatus } from "./zap.functions";

export type Phase = "idle" | "running" | "done" | "error";

export interface JobState {
  phase: Phase;
  mode: ScanMode;
  target: string;
  progress: number;
  stage: string;
  log: { at: string; text: string }[];
  error?: string;
  scanId?: string;
}

const IDLE: JobState = { phase: "idle", mode: "demo", target: "", progress: 0, stage: "", log: [] };
let state: JobState = IDLE;
const listeners = new Set<() => void>();

function set(patch: Partial<JobState>, logLine?: string) {
  state = {
    ...state,
    ...patch,
    log: logLine ? [...state.log, { at: new Date().toISOString(), text: logLine }] : state.log,
  };
  for (const l of listeners) l();
}

export function useScanJob(): JobState {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
    () => IDLE,
  );
}

export function resetJob() {
  if (state.phase !== "running") set({ ...IDLE, log: [] });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export const DEMO_STAGES = [
  { label: "Resolving target & checking authorisation", to: 8 },
  { label: "Spidering site structure", to: 30 },
  { label: "Passive analysis of responses & headers", to: 52 },
  { label: "Active checks: XSS, SQL injection, CSRF", to: 80 },
  { label: "Removing duplicate findings", to: 90 },
  { label: "Scoring risk (severity x exploitability x exposure)", to: 100 },
];

async function runDemo(): Promise<RawAlert[]> {
  let p = 0;
  for (const s of DEMO_STAGES) {
    set({ stage: s.label }, `[demo] ${s.label}`);
    while (p < s.to) {
      p += 2;
      set({ progress: Math.min(p, s.to) });
      await sleep(70);
    }
  }
  return generateDemoAlerts(state.target);
}

async function poll(
  conn: { zapUrl: string; apiKey: string },
  phase: "spider" | "ascan" | "passive",
  id: string,
  from: number,
  to: number,
) {
  for (;;) {
    const r = await zapStatus({ data: { ...conn, phase, id } });
    set({ progress: Math.round(from + ((to - from) * r.progress) / 100) });
    if (r.done) return;
    await sleep(2000);
  }
}

async function runZap(active: boolean): Promise<RawAlert[]> {
  const s = getSettings();
  const conn = { zapUrl: s.zapUrl.trim(), apiKey: s.zapApiKey };
  set({ stage: "Starting ZAP spider", progress: 2 }, `[zap] Connecting to ${conn.zapUrl}`);
  const { spiderId } = await zapStart({ data: { ...conn, target: state.target, active } });
  set({ stage: "ZAP spider crawling" }, `[zap] Spider started (id ${spiderId})`);
  await poll(conn, "spider", spiderId, 2, active ? 35 : 70);
  set({ stage: "Waiting for passive scan" }, "[zap] Spider complete, passive scan running");
  await poll(conn, "passive", "0", active ? 35 : 70, active ? 45 : 88);
  if (active) {
    const { scanId } = await zapStartActive({ data: { ...conn, target: state.target } });
    set({ stage: "ZAP active scan (XSS, SQLi, …)" }, `[zap] Active scan started (id ${scanId})`);
    await poll(conn, "ascan", scanId, 45, 88);
  }
  set({ stage: "Fetching ZAP alerts", progress: 90 }, "[zap] Fetching alerts");
  const alerts = await zapAlerts({ data: { ...conn, target: state.target } });
  set({ stage: "Removing duplicates & scoring risk", progress: 96 }, `[zap] ${alerts.length} raw alerts received`);
  return alerts;
}

export async function startScan(target: string, mode: ScanMode, active: boolean) {
  if (state.phase === "running") return;
  const startedAt = new Date();
  state = { ...IDLE, phase: "running", mode, target, log: [] };
  set({}, `Scan started for ${target} in ${mode === "demo" ? "DEMO" : "OWASP ZAP"} mode`);
  try {
    const raw = mode === "demo" ? await runDemo() : await runZap(active);
    const { findings, rawCount, duplicatesRemoved } = processAlerts(raw);
    const completedAt = new Date();
    const scan: Scan = {
      id: `scn_${startedAt.getTime().toString(36)}`,
      targetUrl: target,
      mode,
      activeScan: mode === "demo" ? true : active,
      startedAt: startedAt.toISOString(),
      completedAt: completedAt.toISOString(),
      durationMs: completedAt.getTime() - startedAt.getTime(),
      rawAlertCount: rawCount,
      duplicatesRemoved,
      findings,
      overallRisk: overallRisk(findings),
    };
    saveScan(scan);
    set(
      { phase: "done", progress: 100, stage: "Complete", scanId: scan.id },
      `${rawCount} raw alerts → ${findings.length} unique findings (${duplicatesRemoved} duplicates removed)`,
    );
  } catch (e) {
    set({ phase: "error", error: e instanceof Error ? e.message : "Scan failed" }, "Scan failed");
  }
}

/** Builds clearly-labelled demo scans for the history view. */
export function buildSampleScans(): Scan[] {
  const targets = [
    { url: "http://testphp.vulnweb.com", daysAgo: 9, keep: 0.55 },
    { url: "https://demo.testfire.net", daysAgo: 5, keep: 0.8 },
    { url: "https://juice-shop.example.edu", daysAgo: 2, keep: 1 },
  ];
  return targets.map(({ url, daysAgo, keep }, i) => {
    const all = generateDemoAlerts(url);
    const raw = all.filter((_, idx) => (idx * 7 + i) % 10 < keep * 10);
    const { findings, rawCount, duplicatesRemoved } = processAlerts(raw);
    const start = new Date(Date.now() - daysAgo * 86400000);
    const dur = 45000 + i * 12000;
    return {
      id: `scn_sample_${i}`,
      targetUrl: url,
      mode: "demo" as const,
      activeScan: true,
      startedAt: start.toISOString(),
      completedAt: new Date(start.getTime() + dur).toISOString(),
      durationMs: dur,
      rawAlertCount: rawCount,
      duplicatesRemoved,
      findings,
      overallRisk: overallRisk(findings),
    };
  });
}
