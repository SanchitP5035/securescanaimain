export type Severity = "Critical" | "High" | "Medium" | "Low";
export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low"];

export type ScanMode = "demo" | "zap";
export type Confidence = "High" | "Medium" | "Low";

/** A single alert as produced by a scanner (ZAP or the demo engine), before de-duplication. */
export interface RawAlert {
  pluginId: string;
  name: string;
  /** Scanner-reported risk: ZAP uses High/Medium/Low/Informational. */
  scannerRisk: "High" | "Medium" | "Low" | "Informational";
  confidence: Confidence;
  url: string;
  method: string;
  param: string;
  evidence: string;
  attack: string;
  description: string;
  solution: string;
  reference: string;
  cweId: string;
  wascId: string;
}

export interface Instance {
  url: string;
  method: string;
  param: string;
  evidence: string;
  attack: string;
}

export interface RiskFactors {
  /** 0–10 impact if exploited */
  severity: number;
  /** 0–10 ease of exploitation */
  exploitability: number;
  /** 0–10 how exposed the affected surface is */
  exposure: number;
}

export interface Finding {
  id: string;
  pluginId: string;
  title: string;
  category: string;
  scannerRisk: RawAlert["scannerRisk"];
  confidence: Confidence;
  cweId: string;
  wascId: string;
  description: string;
  solution: string;
  reference: string;
  /** Unique affected locations merged into this finding */
  instances: Instance[];
  /** How many raw alerts were merged into this finding */
  occurrences: number;
  factors: RiskFactors;
  /** 0–100 */
  riskScore: number;
  severity: Severity;
}

export interface AiPriority {
  findingId: string;
  rank: number;
  rationale: string;
  action: string;
  effort: "Low" | "Medium" | "High";
}

export interface AiAnalysis {
  source: "ai" | "rule";
  model: string;
  generatedAt: string;
  summary: string;
  priorities: AiPriority[];
  note?: string;
}

export interface Scan {
  id: string;
  targetUrl: string;
  mode: ScanMode;
  activeScan: boolean;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  rawAlertCount: number;
  duplicatesRemoved: number;
  findings: Finding[];
  overallRisk: number;
  ai?: AiAnalysis;
}

export interface AppSettings {
  /** Optional override for the Flask backend base URL; empty uses DEFAULT_BACKEND_URL. */
  backendUrl: string;
  zapUrl: string;
  zapApiKey: string;
  organization: string;
  analyst: string;
  defaultMode: ScanMode;
}
