import { describe, expect, it } from "vitest";
import { DEFAULT_BACKEND_URL, parseHealthBody, resolveBackendUrl, validateBackendUrl } from "./config";

describe("backend config", () => {
  it("uses the default URL when no override is set", () => {
    expect(resolveBackendUrl("")).toBe(DEFAULT_BACKEND_URL);
    expect(resolveBackendUrl(undefined)).toBe(DEFAULT_BACKEND_URL);
  });

  it("uses the Settings override and strips trailing slashes", () => {
    expect(resolveBackendUrl(" https://new-tunnel.trycloudflare.com/ ")).toBe("https://new-tunnel.trycloudflare.com");
  });

  it("rejects private backend addresses", () => {
    expect(validateBackendUrl("http://localhost:5000")).not.toBeNull();
    expect(validateBackendUrl("http://192.168.1.5:5000")).not.toBeNull();
    expect(validateBackendUrl(DEFAULT_BACKEND_URL)).toBeNull();
  });

  it("reports connected for the backend's healthy /health response", () => {
    const r = parseHealthBody({ status: "connected", zap: { version: "2.17.0" } });
    expect(r.state).toBe("connected");
    expect(r.zapVersion).toBe("2.17.0");
  });

  it("does not report connected when ZAP is not connected", () => {
    expect(parseHealthBody({ status: "error", zap: {} }).state).toBe("zap_unavailable");
    expect(parseHealthBody({ status: "connected" }).state).toBe("zap_unavailable");
  });
});
