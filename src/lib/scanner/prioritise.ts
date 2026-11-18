import { toast } from "sonner";
import { updateScan } from "@/lib/store";
import { ruleBasedAnalysis } from "./ai";
import { prioritizeFindings } from "./ai.functions";
import type { Scan } from "./types";

const SENSITIVE = /(login|signin|auth|admin|account|checkout|payment|api|user|password|reset|upload)/i;

export async function runPrioritisation(scan: Scan) {
  try {
    const ai = await prioritizeFindings({
      data: {
        target: scan.targetUrl,
        mode: scan.mode,
        findings: scan.findings.slice(0, 60).map((f) => ({
          id: f.id,
          title: f.title,
          category: f.category,
          severity: f.severity,
          riskScore: f.riskScore,
          confidence: f.confidence,
          instanceCount: f.instances.length,
          sensitiveEndpoints: f.instances.map((i) => i.url).filter((u) => SENSITIVE.test(u)).slice(0, 5),
          factors: f.factors,
        })),
      },
    });
    updateScan(scan.id, { ai });
    toast.success("AI prioritisation complete");
  } catch (e) {
    updateScan(scan.id, {
      ai: ruleBasedAnalysis(scan.findings, "AI service unavailable — showing rule-based prioritisation."),
    });
    toast.warning("AI unavailable", {
      description: e instanceof Error ? e.message : "Used rule-based prioritisation instead.",
    });
  }
}

