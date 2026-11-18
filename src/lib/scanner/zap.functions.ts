import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import type { RawAlert } from "./types";

/**
 * OWASP ZAP integration via the ZAP REST API (https://www.zaproxy.org/docs/api/).
 * The server calls ZAP, so ZAP must be reachable from the internet (e.g. a hosted ZAP daemon
 * or an ngrok/cloudflared tunnel to a local instance started with `zap.sh -daemon -config api.key=...`).
 */
const conn = z.object({
  zapUrl: z.string().url().max(300),
  apiKey: z.string().max(200).default(""),
});

function assertPublicHttp(raw: string, label: string) {
  const u = new URL(raw);
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error(`${label} must be http(s)`);
  const h = u.hostname.toLowerCase();
  const isPrivate =
    h === "localhost" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    /^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
    h === "[::1]";
  if (isPrivate) {
    throw new Error(
      `${label} points to a private address (${h}). The scan runs from the cloud, so ZAP must be reachable via a public URL or tunnel.`,
    );
  }
}

async function zapCall(c: z.infer<typeof conn>, path: string, params: Record<string, string> = {}) {
  assertPublicHttp(c.zapUrl, "ZAP URL");
  const url = new URL(path, c.zapUrl.endsWith("/") ? c.zapUrl : c.zapUrl + "/");
  for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (c.apiKey) headers["X-ZAP-API-Key"] = c.apiKey;
  let res: Response;
  try {
    res = await fetch(url.toString(), { headers, redirect: "manual", signal: AbortSignal.timeout(20000) });
  } catch (e) {
    throw new Error(`Could not reach ZAP at ${c.zapUrl}: ${e instanceof Error ? e.message : "network error"}`);
  }
  if (res.status >= 300 && res.status < 400) throw new Error("ZAP responded with a redirect; check the ZAP URL");
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) throw new Error(`ZAP error: ${String(body["message"] ?? body["code"] ?? res.status)}`);
  return body;
}

export const zapTestConnection = createServerFn({ method: "POST" })
  .inputValidator((d) => conn.parse(d))
  .handler(async ({ data }) => {
    const v = await zapCall(data, "JSON/core/view/version/");
    return { ok: true as const, version: String(v["version"] ?? "unknown") };
  });

const startInput = conn.extend({
  target: z.string().url().max(500),
  active: z.boolean(),
});

export const zapStart = createServerFn({ method: "POST" })
  .inputValidator((d) => startInput.parse(d))
  .handler(async ({ data }) => {
    assertPublicHttp(data.target, "Target URL");
    // Passive scanning runs automatically on traffic ZAP sees while spidering.
    const r = await zapCall(data, "JSON/spider/action/scan/", {
      url: data.target,
      recurse: "true",
      maxChildren: "40",
    });
    return { spiderId: String(r["scan"] ?? "0") };
  });

const statusInput = conn.extend({
  phase: z.enum(["spider", "ascan", "passive"]),
  id: z.string().max(20),
});

export const zapStatus = createServerFn({ method: "POST" })
  .inputValidator((d) => statusInput.parse(d))
  .handler(async ({ data }) => {
    if (data.phase === "passive") {
      const r = await zapCall(data, "JSON/pscan/view/recordsToScan/");
      return { done: Number(r["recordsToScan"] ?? 0) === 0, progress: 100 };
    }
    const path =
      data.phase === "spider" ? "JSON/spider/view/status/" : "JSON/ascan/view/status/";
    const r = await zapCall(data, path, { scanId: data.id });
    const progress = Number(r["status"] ?? 0);
    return { done: progress >= 100, progress };
  });

const ascanInput = conn.extend({ target: z.string().url().max(500) });

export const zapStartActive = createServerFn({ method: "POST" })
  .inputValidator((d) => ascanInput.parse(d))
  .handler(async ({ data }) => {
    assertPublicHttp(data.target, "Target URL");
    const r = await zapCall(data, "JSON/ascan/action/scan/", { url: data.target, recurse: "true" });
    return { scanId: String(r["scan"] ?? "0") };
  });

const alertsInput = conn.extend({ target: z.string().url().max(500) });

type ZapAlert = Record<string, string>;

export const zapAlerts = createServerFn({ method: "POST" })
  .inputValidator((d) => alertsInput.parse(d))
  .handler(async ({ data }): Promise<RawAlert[]> => {
    const r = await zapCall(data, "JSON/core/view/alerts/", {
      baseurl: data.target,
      start: "0",
      count: "5000",
    });
    const alerts = (r["alerts"] as ZapAlert[] | undefined) ?? [];
    const conf = (c: string | undefined): RawAlert["confidence"] =>
      c === "High" || c === "Medium" ? c : "Low";
    const risk = (c: string | undefined): RawAlert["scannerRisk"] =>
      c === "High" || c === "Medium" || c === "Low" ? c : "Informational";
    return alerts.map((a) => ({
      pluginId: a["pluginId"] ?? "",
      name: a["alert"] ?? a["name"] ?? "Unknown alert",
      scannerRisk: risk(a["risk"]),
      confidence: conf(a["confidence"]),
      url: a["url"] ?? data.target,
      method: a["method"] ?? "GET",
      param: a["param"] ?? "",
      evidence: a["evidence"] ?? "",
      attack: a["attack"] ?? "",
      description: a["description"] ?? "",
      solution: a["solution"] ?? "",
      reference: a["reference"] ?? "",
      cweId: a["cweid"] ?? "",
      wascId: a["wascid"] ?? "",
    }));
  });
