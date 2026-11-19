import { describe, expect, it } from "vitest";
import { parseZapSummary } from "./summary";
import { describeScanError } from "./config";

describe("parseZapSummary", () => {
  it("maps ZAP alerts and keeps only the scanned site", () => {
    const r = parseZapSummary(
      {
        alerts: [
          { alert: "Cross Site Scripting (Reflected)", risk: "High", confidence: "Medium", url: "http://127.0.0.1:3000/search?q=x", pluginId: "40012", cweid: "79" },
          { alert: "Missing Anti-clickjacking Header", risk: "Medium", url: "http://127.0.0.1:3000/" },
          { alert: "Other site alert", risk: "Low", url: "https://other.example.com/" },
        ],
      },
      "http://127.0.0.1:3000",
    );
    expect(r.alerts).toHaveLength(2);
    expect(r.alerts[0]?.scannerRisk).toBe("High");
    expect(r.alerts[0]?.cweId).toBe("79");
    expect(r.otherSiteAlerts).toBe(1);
    expect(r.hasAlertList).toBe(true);
  });

  it("reads count-only summaries without inventing alerts", () => {
    const r = parseZapSummary({ alertsSummary: { High: 1, Medium: 2, Low: 3, Informational: 4 } }, "http://a.example.com");
    expect(r.alerts).toHaveLength(0);
    expect(r.hasAlertList).toBe(false);
    expect(r.counts).toEqual({ High: 1, Medium: 2, Low: 3, Informational: 4 });
  });
});

describe("describeScanError", () => {
  it("explains a 403 as missing authorisation", () => {
    expect(describeScanError(403, {})).toMatch(/authorisation required/);
  });
  it("explains a 500 as missing ZAP API key", () => {
    expect(describeScanError(500, { error: "ZAP API key not configured" })).toMatch(/API key/);
  });
});
