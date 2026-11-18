import { describe, expect, it } from "vitest";
import { computeRiskScore, processAlerts, severityFromScore } from "./risk";
import { generateDemoAlerts } from "./demo";
import { validateTarget } from "./validate";
import type { RawAlert } from "./types";

const alert = (over: Partial<RawAlert>): RawAlert => ({
  pluginId: "40012", name: "Cross Site Scripting (Reflected)", scannerRisk: "High", confidence: "Medium",
  url: "https://site.test/search?q=1", method: "GET", param: "q", evidence: "", attack: "",
  description: "", solution: "", reference: "", cweId: "79", wascId: "8", ...over,
});

describe("risk categories", () => {
  it("maps score thresholds to Critical/High/Medium/Low", () => {
    expect(severityFromScore(85)).toBe("Critical");
    expect(severityFromScore(84)).toBe("High");
    expect(severityFromScore(65)).toBe("High");
    expect(severityFromScore(64)).toBe("Medium");
    expect(severityFromScore(40)).toBe("Medium");
    expect(severityFromScore(39)).toBe("Low");
  });

  it("weights severity 50%, exploitability 30%, exposure 20%", () => {
    expect(computeRiskScore({ severity: 10, exploitability: 0, exposure: 0 })).toBe(50);
    expect(computeRiskScore({ severity: 0, exploitability: 10, exposure: 0 })).toBe(30);
    expect(computeRiskScore({ severity: 0, exploitability: 0, exposure: 10 })).toBe(20);
  });
});

describe("duplicate removal", () => {
  it("merges the same injection issue on the same path+param, ignoring query values", () => {
    const r = processAlerts([
      alert({ url: "https://site.test/search?q=1" }),
      alert({ url: "https://site.test/search?q=2" }),
      alert({ url: "https://site.test/search/?q=3" }),
    ]);
    expect(r.findings).toHaveLength(1);
    expect(r.duplicatesRemoved).toBe(2);
    expect(r.findings[0]!.occurrences).toBe(3);
  });

  it("keeps different parameters as separate findings", () => {
    const r = processAlerts([alert({ param: "q" }), alert({ param: "name" })]);
    expect(r.findings).toHaveLength(2);
  });

  it("collapses a missing header across pages into one site-wide finding", () => {
    const hdr = { pluginId: "10038", name: "CSP Header Not Set", scannerRisk: "Medium" as const, param: "" };
    const r = processAlerts([
      alert({ ...hdr, url: "https://site.test/" }),
      alert({ ...hdr, url: "https://site.test/login" }),
      alert({ ...hdr, url: "https://site.test/about" }),
    ]);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]!.instances).toHaveLength(3);
  });

  it("demo data contains duplicates and ranks SQL injection as Critical", () => {
    const r = processAlerts(generateDemoAlerts("https://example.edu"));
    expect(r.duplicatesRemoved).toBeGreaterThan(0);
    expect(r.findings[0]!.category).toBe("SQL Injection");
    expect(r.findings[0]!.severity).toBe("Critical");
  });
});

describe("target validation", () => {
  it("accepts http(s) URLs and rejects others", () => {
    expect(validateTarget("https://example.com")).toBeNull();
    expect(validateTarget("example.com")).not.toBeNull();
    expect(validateTarget("ftp://example.com")).not.toBeNull();
    expect(validateTarget("")).not.toBeNull();
  });
});
