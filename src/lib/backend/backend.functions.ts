import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import {
  BACKEND_ENDPOINTS,
  BACKEND_TIMEOUT_MS,
  type BackendHealth,
  parseHealthBody,
  resolveBackendUrl,
  validateBackendUrl,
} from "./config";

/**
 * Health check for the Flask backend. Runs on the server so the browser is not blocked by CORS,
 * and only ever requests the fixed GET /health path.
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
