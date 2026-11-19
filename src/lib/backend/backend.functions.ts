import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import {
  BACKEND_ENDPOINTS,
  BACKEND_TIMEOUT_MS,
  type BackendHealth,
  describeScanError,
  parseHealthBody,
  resolveBackendUrl,
  validateBackendUrl,
} from "./config";
import { parseZapSummary, type ZapSummary } from "./summary";

/**
 * Health check for the Flask backend. Runs on the server so the browser is not blocked by CORS.
 */
export const checkBackendHealth = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ baseUrl: z.string().max(300).optional() }).parse(d ?? {}))
  .handler(async ({ data }): Promise<BackendHealth> => {
    const baseUrl = resolveBackendUrl(data.baseUrl);
    const checkedAt = new Date().toISOString();
    const invalid = validateBackendUrl(baseUrl);
    if (invalid) return { state: "offline", baseUrl, zapVersion: null, latencyMs: null, message: invalid, checkedAt };

    const started = Date.now();
    try {
      const res = await fetch(baseUrl + BACKEND_ENDPOINTS.health, {
        method: "GET",
        headers: { Accept: "application/json" },
        redirect: "manual",
        signal: AbortSignal.timeout(BACKEND_TIMEOUT_MS),
      });
      const latencyMs = Date.now() - started;
      if (res.status >= 300 && res.status < 400) {
        return { state: "offline", baseUrl, zapVersion: null, latencyMs, message: "Backend responded with a redirect. Check the backend URL.", checkedAt };
      }
      if (!res.ok) {
        return { state: "offline", baseUrl, zapVersion: null, latencyMs, message: `Backend responded with HTTP ${res.status}.`, checkedAt };
      }
      const body: unknown = await res.json().catch(() => null);
      if (body === null) {
        return { state: "offline", baseUrl, zapVersion: null, latencyMs, message: "Backend did not return valid JSON from /health.", checkedAt };
      }
      return { ...parseHealthBody(body), baseUrl, latencyMs, checkedAt };
    } catch (e) {
      console.error("Backend health check failed", e);
      const timedOut = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
      return {
        state: "offline",
        baseUrl,
        zapVersion: null,
        latencyMs: null,
        message: timedOut
          ? "Backend did not respond in time. Is the Flask app and Cloudflare Tunnel running?"
          : "Could not reach the backend. Is the Flask app and Cloudflare Tunnel running?",
        checkedAt,
      };
    }
  });

/** Optional shared key for the Flask backend, read server-side only (never sent to the browser). */
function backendHeaders(): Record<string, string> {
  const h: Record<string, string> = { Accept: "application/json" };
  const key = process.env["BACKEND_API_KEY"];
  if (key) h["X-API-Key"] = key;
  return h;
}

function checkedBase(raw: string | undefined): string {
  const baseUrl = resolveBackendUrl(raw);
  const invalid = validateBackendUrl(baseUrl);
  if (invalid) throw new Error(invalid);
  return baseUrl;
}

async function call(url: string, init: RequestInit, timeoutMs: number) {
  try {
    const res = await fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
    const body: unknown = await res.json().catch(() => null);
    return { res, body };
  } catch (e) {
    console.error("Backend request failed", url, e);
    throw new Error("Could not reach the Flask backend. Is the Flask app and Cloudflare Tunnel running?");
  }
}

const startInput = z.object({
  baseUrl: z.string().max(300).optional(),
  target: z.string().url().max(500).refine((u) => /^https?:\/\//i.test(u), "Target must be http(s)"),
  authorized: z.literal(true),
});

/** POST /scan on the Flask backend. Requires the user's explicit authorisation confirmation. */
export const backendStartScan = createServerFn({ method: "POST" })
  .inputValidator((d) => startInput.parse(d))
  .handler(async ({ data }) => {
    const baseUrl = checkedBase(data.baseUrl);
    const { res, body } = await call(
      baseUrl + BACKEND_ENDPOINTS.scan,
      {
        method: "POST",
        headers: { ...backendHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ url: data.target, authorized: true }),
      },
      30_000,
    );
    if (res.status >= 300 && res.status < 400) throw new Error("Backend responded with a redirect. Check the backend URL.");
    if (!res.ok) throw new Error(describeScanError(res.status, body));
    const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
    const scan = b["scan"];
    const scanId =
      scan && typeof scan === "object"
        ? String((scan as Record<string, unknown>)["scan"] ?? "")
        : scan !== undefined
          ? String(scan)
          : "";
    return {
      message: typeof b["message"] === "string" ? b["message"] : "Scan started",
      zapScanId: scanId || "unknown",
    };
  });

/** GET /zap/summary on the Flask backend, parsed into real ZAP alerts for the target. */
export const backendZapSummary = createServerFn({ method: "POST" })
  .inputValidator((d) =>
    z.object({ baseUrl: z.string().max(300).optional(), target: z.string().url().max(500) }).parse(d),
  )
  .handler(async ({ data }): Promise<ZapSummary> => {
    const baseUrl = checkedBase(data.baseUrl);
    const { res, body } = await call(baseUrl + BACKEND_ENDPOINTS.zapSummary, { method: "GET", headers: backendHeaders() }, 30_000);
    if (!res.ok) throw new Error(describeScanError(res.status, body));
    if (body === null) throw new Error("Backend did not return valid JSON from /zap/summary.");
    const parsed = parseZapSummary(body, data.target);
    return { ...parsed, alerts: parsed.alerts.slice(0, 5000) };
  });
