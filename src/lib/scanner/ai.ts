import type { AiAnalysis, Finding } from "./types";

/** Deterministic fallback used when the AI service is unavailable. Clearly labelled as rule-based. */
export function ruleBasedAnalysis(findings: Finding[], note?: string): AiAnalysis {
  const ranked = [...findings].sort((a, b) => b.riskScore - a.riskScore).slice(0, 8);
  const crit = findings.filter((f) => f.severity === "Critical").length;
  const high = findings.filter((f) => f.severity === "High").length;
  return {
    source: "rule",
    model: "rule-based prioritiser",
    generatedAt: new Date().toISOString(),
    summary:
      findings.length === 0
        ? "No vulnerabilities were found."
        : `${findings.length} unique findings: ${crit} critical and ${high} high. Fix injection and XSS issues first because they combine high impact with easy exploitation, then apply the site-wide header and cookie hardening.`,
    priorities: ranked.map((f, i) => ({
      findingId: f.id,
      rank: i + 1,
      rationale: `Risk score ${f.riskScore}/100 (impact ${f.factors.severity}, exploitability ${f.factors.exploitability}, exposure ${f.factors.exposure}).`,
      action: f.solution,
      effort: f.category === "Missing Security Headers" || f.category === "Insecure Cookies" ? "Low" : "Medium",
    })),
    ...(note ? { note } : {}),
  };
}
