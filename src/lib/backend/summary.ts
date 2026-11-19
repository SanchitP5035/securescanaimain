import type { RawAlert } from "../scanner/types";

export type ZapRiskCounts = Record<"High" | "Medium" | "Low" | "Informational", number>;

export interface ZapSummary {
  /** Real alerts returned by the backend (only those for the scanned target's site). */
  alerts: RawAlert[];
  /** Alerts the backend returned for other sites, left out of this scan. */
  otherSiteAlerts: number;
  /** Risk counts reported by the backend, if it sent any. */
  counts: ZapRiskCounts | null;
  /** True when the backend sent an alert list (even an empty one). */
  hasAlertList: boolean;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" ? String(v) : "");

function findAlertList(body: unknown): unknown[] | null {
  if (Array.isArray(body)) return body;
  if (!isObj(body)) return null;
  for (const k of ["alerts", "results", "findings", "items"]) {
    if (Array.isArray(body[k])) return body[k] as unknown[];
  }
  for (const k of ["summary", "data", "zap", "result"]) {
    const nested = findAlertList(body[k]);
    if (nested) return nested;
  }
  return null;
}

function findCounts(body: unknown, depth = 0): ZapRiskCounts | null {
  if (!isObj(body) || depth > 3) return null;
  const pick = (o: Obj) => {
    const get = (k: string) => {
      const v = o[k] ?? o[k.toLowerCase()];
      return typeof v === "number" ? v : typeof v === "string" && /^\d+$/.test(v) ? Number(v) : null;
    };
    const c = { High: get("High"), Medium: get("Medium"), Low: get("Low"), Informational: get("Informational") ?? get("Info") };
    if (c.High === null && c.Medium === null && c.Low === null) return null;
    return { High: c.High ?? 0, Medium: c.Medium ?? 0, Low: c.Low ?? 0, Informational: c.Informational ?? 0 };
  };
  const direct = pick(body);
  if (direct) return direct;
  for (const k of ["alertsSummary", "summary", "counts", "risk", "riskCounts", "zap", "data"]) {
    const c = findCounts(body[k], depth + 1);
    if (c) return c;
  }
  return null;
}

const risk = (c: string): RawAlert["scannerRisk"] => {
  const v = c.toLowerCase();
  return v.startsWith("high") ? "High" : v.startsWith("med") ? "Medium" : v.startsWith("low") ? "Low" : "Informational";
};
const conf = (c: string): RawAlert["confidence"] => {
  const v = c.toLowerCase();
  return v.startsWith("high") || v === "confirmed" ? "High" : v.startsWith("med") ? "Medium" : "Low";
};

function sameSite(alertUrl: string, target: string): boolean {
  try {
    return new URL(alertUrl).host === new URL(target).host;
  } catch {
    return true;
  }
}

/** Maps the Flask /zap/summary JSON to real ZAP alerts. Never invents data. */
export function parseZapSummary(body: unknown, target: string): ZapSummary {
  const list = findAlertList(body);
  const all: RawAlert[] = (list ?? []).filter(isObj).map((a) => ({
    pluginId: str(a["pluginId"] ?? a["pluginid"] ?? a["alertRef"]),
    name: str(a["alert"] ?? a["name"] ?? a["title"]) || "Unnamed ZAP alert",
    scannerRisk: risk(str(a["risk"] ?? a["riskdesc"] ?? a["severity"])),
    confidence: conf(str(a["confidence"])),
    url: str(a["url"] ?? a["uri"]) || target,
    method: str(a["method"]) || "GET",
    param: str(a["param"]),
    evidence: str(a["evidence"]),
    attack: str(a["attack"]),
    description: str(a["description"] ?? a["desc"]),
    solution: str(a["solution"]),
    reference: str(a["reference"]),
    cweId: str(a["cweid"] ?? a["cweId"]),
    wascId: str(a["wascid"] ?? a["wascId"]),
  }));
  const alerts = all.filter((a) => sameSite(a.url, target));
  return {
    alerts,
    otherSiteAlerts: all.length - alerts.length,
    counts: findCounts(body),
    hasAlertList: list !== null,
  };
}
