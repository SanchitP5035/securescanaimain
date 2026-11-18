import type { Confidence, Finding, Instance, RawAlert, RiskFactors, Severity } from "./types";

/** Weights used to combine factors into a 0–100 risk score. */
export const RISK_WEIGHTS = { severity: 0.5, exploitability: 0.3, exposure: 0.2 } as const;

/** Score thresholds (inclusive lower bounds) for each category. */
export const SEVERITY_THRESHOLDS: { min: number; severity: Severity }[] = [
  { min: 85, severity: "Critical" },
  { min: 65, severity: "High" },
  { min: 40, severity: "Medium" },
  { min: 0, severity: "Low" },
];

export function severityFromScore(score: number): Severity {
  for (const t of SEVERITY_THRESHOLDS) if (score >= t.min) return t.severity;
  return "Low";
}

export function computeRiskScore(f: RiskFactors): number {
  const raw =
    f.severity * RISK_WEIGHTS.severity +
    f.exploitability * RISK_WEIGHTS.exploitability +
    f.exposure * RISK_WEIGHTS.exposure;
  return Math.round(Math.min(10, Math.max(0, raw)) * 10);
}

type Profile = { category: string; severity: number; exploitability: number; siteWide: boolean };

/** Known vulnerability classes keyed by ZAP plugin id, with sensible base factors. */
const PROFILES: Record<string, Profile> = {
  "40018": { category: "SQL Injection", severity: 9.6, exploitability: 8.5, siteWide: false },
  "40019": { category: "SQL Injection", severity: 9.6, exploitability: 7.5, siteWide: false },
  "40012": { category: "Cross-Site Scripting (XSS)", severity: 8.2, exploitability: 8.5, siteWide: false },
  "40014": { category: "Cross-Site Scripting (XSS)", severity: 9.0, exploitability: 8.0, siteWide: false },
  "40026": { category: "Cross-Site Scripting (XSS)", severity: 7.8, exploitability: 7.0, siteWide: false },
  "90020": { category: "Command Injection", severity: 9.8, exploitability: 8.0, siteWide: false },
  "6": { category: "Path Traversal", severity: 8.6, exploitability: 7.5, siteWide: false },
  "10202": { category: "CSRF", severity: 6.5, exploitability: 6.0, siteWide: false },
  "10038": { category: "Missing Security Headers", severity: 5.5, exploitability: 4.5, siteWide: true },
  "10020": { category: "Missing Security Headers", severity: 5.0, exploitability: 5.0, siteWide: true },
  "10035": { category: "Missing Security Headers", severity: 4.8, exploitability: 4.0, siteWide: true },
  "10021": { category: "Missing Security Headers", severity: 3.5, exploitability: 3.0, siteWide: true },
  "10063": { category: "Missing Security Headers", severity: 3.0, exploitability: 2.5, siteWide: true },
  "10010": { category: "Insecure Cookies", severity: 5.0, exploitability: 5.0, siteWide: true },
  "10011": { category: "Insecure Cookies", severity: 4.5, exploitability: 4.0, siteWide: true },
  "10054": { category: "Insecure Cookies", severity: 4.0, exploitability: 3.5, siteWide: true },
  "10036": { category: "Information Disclosure", severity: 3.0, exploitability: 3.0, siteWide: true },
  "10037": { category: "Information Disclosure", severity: 3.0, exploitability: 3.0, siteWide: true },
  "10096": { category: "Information Disclosure", severity: 2.0, exploitability: 2.0, siteWide: false },
  "90022": { category: "Information Disclosure", severity: 5.5, exploitability: 5.0, siteWide: false },
  "10098": { category: "CORS Misconfiguration", severity: 6.0, exploitability: 5.5, siteWide: true },
  "10017": { category: "Outdated Components", severity: 5.0, exploitability: 4.0, siteWide: false },
  "10003": { category: "Outdated Components", severity: 7.5, exploitability: 6.0, siteWide: false },
  "10105": { category: "Authentication", severity: 6.5, exploitability: 5.5, siteWide: false },
  "10040": { category: "Transport Security", severity: 5.5, exploitability: 4.5, siteWide: true },
};

const RISK_BASE: Record<RawAlert["scannerRisk"], number> = {
  High: 8.5,
  Medium: 6,
  Low: 3.5,
  Informational: 1.5,
};

const CONFIDENCE_ADJ: Record<Confidence, number> = { High: 1, Medium: 0, Low: -1.5 };

export function profileFor(alert: Pick<RawAlert, "pluginId" | "scannerRisk" | "name">): Profile {
  const known = PROFILES[alert.pluginId];
  if (known) return known;
  const n = alert.name.toLowerCase();
  const siteWide = /header|cookie|csp|hsts|x-frame|server leaks|x-powered/.test(n);
  let category = "Other";
  if (n.includes("sql")) category = "SQL Injection";
  else if (n.includes("cross site scripting") || n.includes("xss")) category = "Cross-Site Scripting (XSS)";
  else if (n.includes("header") || n.includes("csp") || n.includes("x-frame")) category = "Missing Security Headers";
  else if (n.includes("cookie")) category = "Insecure Cookies";
  else if (n.includes("disclosure") || n.includes("leak")) category = "Information Disclosure";
  const base = RISK_BASE[alert.scannerRisk];
  return { category, severity: base, exploitability: Math.max(1, base - 1), siteWide };
}

const SENSITIVE_PATH = /(login|signin|auth|admin|account|checkout|payment|api|user|password|reset|upload)/i;

/** Exposure: sensitive endpoints, user-controllable params and breadth of impact raise it. */
export function computeExposure(instances: Instance[], siteWide: boolean): number {
  let e = 4;
  if (instances.some((i) => SENSITIVE_PATH.test(i.url))) e += 2.5;
  if (instances.some((i) => i.param)) e += 1;
  if (instances.some((i) => i.method === "POST")) e += 0.5;
  if (siteWide) e += 1.5;
  e += Math.min(2, Math.log2(instances.length || 1) * 0.7);
  return Math.round(Math.min(10, e) * 10) / 10;
}

function normalizeUrl(url: string): { origin: string; path: string } {
  try {
    const u = new URL(url);
    const path = u.pathname.replace(/\/+$/, "").toLowerCase() || "/";
    return { origin: `${u.protocol}//${u.host.toLowerCase()}`, path };
  } catch {
    return { origin: url.toLowerCase(), path: "/" };
  }
}

/**
 * Key used for duplicate removal. Site-wide issues (headers, cookies, disclosure) collapse per
 * origin; injection-style issues collapse per path + parameter, ignoring query strings.
 */
export function dedupeKey(alert: RawAlert): string {
  const prof = profileFor(alert);
  const { origin, path } = normalizeUrl(alert.url);
  const id = alert.pluginId || alert.name.toLowerCase();
  if (prof.siteWide) return `${id}|${origin}`;
  return `${id}|${origin}${path}|${alert.method.toUpperCase()}|${alert.param.toLowerCase()}`;
}

function hashId(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(36);
}

export interface DedupeResult {
  findings: Finding[];
  rawCount: number;
  duplicatesRemoved: number;
}

/** Merge duplicate alerts, compute risk factors/score/category, and sort by risk. */
export function processAlerts(alerts: RawAlert[]): DedupeResult {
  const groups = new Map<string, RawAlert[]>();
  for (const a of alerts) {
    const k = dedupeKey(a);
    const g = groups.get(k);
    if (g) g.push(a);
    else groups.set(k, [a]);
  }

  const findings: Finding[] = [];
  for (const [key, group] of groups) {
    const first = group[0]!;
    const prof = profileFor(first);
    const seen = new Set<string>();
    const instances: Instance[] = [];
    for (const a of group) {
      const ik = `${a.method}|${a.url}|${a.param}`;
      if (seen.has(ik)) continue;
      seen.add(ik);
      instances.push({ url: a.url, method: a.method, param: a.param, evidence: a.evidence, attack: a.attack });
    }
    const bestConfidence = group.reduce<Confidence>(
      (best, a) => (CONFIDENCE_ADJ[a.confidence] > CONFIDENCE_ADJ[best] ? a.confidence : best),
      first.confidence,
    );
    const factors: RiskFactors = {
      severity: prof.severity,
      exploitability: Math.round(Math.min(10, Math.max(0, prof.exploitability + CONFIDENCE_ADJ[bestConfidence])) * 10) / 10,
      exposure: computeExposure(instances, prof.siteWide),
    };
    const riskScore = computeRiskScore(factors);
    findings.push({
      id: hashId(key),
      pluginId: first.pluginId,
      title: first.name,
      category: prof.category,
      scannerRisk: first.scannerRisk,
      confidence: bestConfidence,
      cweId: first.cweId,
      wascId: first.wascId,
      description: first.description,
      solution: first.solution,
      reference: first.reference,
      instances,
      occurrences: group.length,
      factors,
      riskScore,
      severity: severityFromScore(riskScore),
    });
  }
  findings.sort((a, b) => b.riskScore - a.riskScore);
  return { findings, rawCount: alerts.length, duplicatesRemoved: alerts.length - findings.length };
}

/** Overall site risk 0–100: dominated by the worst finding, nudged by volume. */
export function overallRisk(findings: Finding[]): number {
  if (findings.length === 0) return 0;
  const top = findings.reduce((m, f) => Math.max(m, f.riskScore), 0);
  const avg = findings.reduce((s, f) => s + f.riskScore, 0) / findings.length;
  return Math.round(Math.min(100, top * 0.7 + avg * 0.3));
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const c: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of findings) c[f.severity]++;
  return c;
}
