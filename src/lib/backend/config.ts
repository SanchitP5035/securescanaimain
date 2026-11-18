/**
 * Centralised configuration for the SecureScan Flask backend (which talks to OWASP ZAP).
 * Contains no secrets — only the public base URL and endpoint paths.
 *
 * NOTE: the backend's /scan endpoint is intentionally NOT listed here. It must not be called
 * until authentication and authorised-target restrictions are implemented on the backend.
 */
export const DEFAULT_BACKEND_URL = "https://nirvana-evolution-kissing-gis.trycloudflare.com";

export const BACKEND_ENDPOINTS = {
  health: "/health",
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
