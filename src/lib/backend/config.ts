/**
 * Centralised configuration for the SecureScan Flask backend (which talks to OWASP ZAP).
 * Contains no secrets — only the public base URL and endpoint paths.
 *
 * Only the paths listed in BACKEND_ENDPOINTS are ever requested.
 * /scan is called only with `authorized: true` after the user ticks the authorisation box.
 */
export const DEFAULT_BACKEND_URL = "https://reporters-strap-application-peaceful.trycloudflare.com";

export const BACKEND_ENDPOINTS = {
  health: "/health",
  scan: "/scan",
  zapSummary: "/zap/summary",
} as const;

export const BACKEND_TIMEOUT_MS = 10_000;

export type BackendState = "connected" | "zap_unavailable" | "offline";

export interface BackendHealth {
  state: BackendState;
  baseUrl: string;
  zapVersion: string | null;
  latencyMs: number | null;
  message: string;
  checkedAt: string;
}

/** Picks the user's Settings override when present, otherwise the default URL. Strips trailing slashes. */
export function resolveBackendUrl(override?: string | null): string {
  const v = (override ?? "").trim() || DEFAULT_BACKEND_URL;
  return v.replace(/\/+$/, "");
}

/** Returns an error message when the URL is not a public http(s) address, otherwise null. */
export function validateBackendUrl(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "Backend URL must be a full URL, e.g. https://your-tunnel.trycloudflare.com";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Backend URL must start with http:// or https://";
  const h = u.hostname.toLowerCase();
  const isPrivate =
    h === "localhost" ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    /^(127\.|10\.|192\.168\.|169\.254\.|0\.)/.test(h) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
    h === "[::1]";
  if (isPrivate) {
    return "Backend URL points to a private address. The check runs from the cloud, so use your public tunnel URL.";
  }
  return null;
}

/** Interprets the JSON body returned by GET /health. */
export function parseHealthBody(body: unknown): { state: BackendState; zapVersion: string | null; message: string } {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const zap = (b["zap"] && typeof b["zap"] === "object" ? b["zap"] : {}) as Record<string, unknown>;
  const version = typeof zap["version"] === "string" && zap["version"] ? (zap["version"] as string) : null;
  if (b["status"] === "connected" && version) {
    return { state: "connected", zapVersion: version, message: `Backend connected · OWASP ZAP ${version}` };
  }
  return {
    state: "zap_unavailable",
    zapVersion: version,
    message: "Backend is reachable but did not report a connected OWASP ZAP instance.",
  };
}

/** Friendly message for an error response from POST /scan (status codes documented by the Flask backend). */
export function describeScanError(status: number, body: unknown): string {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const detail = [b["error"], b["message"], b["detail"]].find((v) => typeof v === "string" && v) as string | undefined;
  const base: Record<number, string> = {
    400: "Backend rejected the target: invalid URL.",
    403: "Backend refused the scan: authorisation required.",
    500: "Backend error: the ZAP API key is not configured on the Flask server.",
    502: "Backend could not talk to OWASP ZAP (ZAP request failed). Is ZAP running?",
  };
  const msg = base[status] ?? `Backend responded with HTTP ${status}.`;
  return detail && !msg.includes(detail) ? `${msg} (${detail})` : msg;
}
