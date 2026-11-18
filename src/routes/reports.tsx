import { useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { Download, Loader2, Sparkles, FileText } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DemoNotice,
  EmptyState,
  ModeBadge,
  PageHeader,
  Panel,
  RiskGauge,
  SEV_TEXT,
  SeverityBadge,
} from "@/components/app/bits";
import { ScanPicker, validateScanSearch } from "@/components/app/scan-picker";
import { useScan, useScans, useSettings } from "@/lib/store";
import { countBySeverity } from "@/lib/scanner/risk";
import { runPrioritisation } from "@/lib/scanner/prioritise";
import { SEVERITIES } from "@/lib/scanner/types";

export const Route = createFileRoute("/reports")({
  validateSearch: validateScanSearch,
  head: () => ({
    meta: [
      { title: "Security Reports · SecureScan AI" },
      { name: "description", content: "Detailed security reports for each scan with PDF download." },
      { property: "og:title", content: "Security Reports · SecureScan AI" },
      { property: "og:description", content: "Detailed vulnerability reports with PDF download." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Reports,
});

function Reports() {
  const { scan: scanId } = Route.useSearch();
  const scans = useScans();
  const scan = useScan(scanId);
  const settings = useSettings();
  const [pdfBusy, setPdfBusy] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);

  if (!scan) {
    return (
      <>
        <PageHeader title="Security Reports" />
        <EmptyState title="No reports yet" text="Each completed scan produces a downloadable security report." />
      </>
    );
  }
  const counts = countBySeverity(scan.findings);

  const download = async () => {
    setPdfBusy(true);
    try {
      const { downloadScanReport } = await import("@/lib/report-pdf");
      await downloadScanReport(scan, settings);
      toast.success("PDF report downloaded");
    } catch (e) {
      toast.error("Could not create PDF", { description: e instanceof Error ? e.message : undefined });
    } finally {
      setPdfBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Security Reports"
        description="Preview the report for a scan and download it as a PDF."
        actions={
          <>
            <ScanPicker scans={scans} current={scan} to="/reports" />
            <Button variant="hero" onClick={download} disabled={pdfBusy}>
              {pdfBusy ? <Loader2 className="animate-spin" /> : <Download />} Download PDF
            </Button>
          </>
        }
      />
      {scan.mode === "demo" && <DemoNotice className="mb-4" />}

      <Panel className="overflow-hidden">
        <div className="relative border-b bg-grid p-6">
          <div className="flex flex-wrap items-start justify-between gap-6">
            <div>
              <div className="flex items-center gap-2 text-xs uppercase tracking-wider text-muted-foreground">
                <FileText className="size-4 text-primary" /> Vulnerability assessment report
              </div>
              <h2 className="mt-2 break-words text-xl font-bold sm:text-2xl">{scan.targetUrl}</h2>
              <div className="mt-2 flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                <ModeBadge mode={scan.mode} />
                {new Date(scan.startedAt).toLocaleString()} · {Math.round(scan.durationMs / 1000)} s · {settings.organization}
              </div>
            </div>
            <RiskGauge score={scan.overallRisk} size={130} />
          </div>
        </div>
        <CardContent className="space-y-8 p-6">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {SEVERITIES.map((s) => (
              <div key={s} className="rounded-lg border bg-background/40 p-4">
                <div className="text-xs uppercase tracking-wider text-muted-foreground">{s}</div>
                <div className={`font-display text-3xl font-bold ${SEV_TEXT[s]}`}>{counts[s]}</div>
              </div>
            ))}
          </div>
          <p className="text-sm text-muted-foreground">
            Scan engine: {scan.mode === "demo" ? "Demo mode (simulated sample data)" : `OWASP ZAP (${scan.activeScan ? "spider, passive and active scan" : "spider and passive scan"})`}.{" "}
            {scan.rawAlertCount} raw alerts were consolidated into {scan.findings.length} unique findings ({scan.duplicatesRemoved} duplicates removed).
          </p>

          <section>
            <div className="mb-3 flex items-center justify-between gap-3">
              <h3 className="text-lg font-semibold">Executive summary</h3>
              {!scan.ai && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={aiBusy}
                  onClick={async () => {
                    setAiBusy(true);
                    await runPrioritisation(scan);
                    setAiBusy(false);
                  }}
                >
                  {aiBusy ? <Loader2 className="animate-spin" /> : <Sparkles />} Add AI prioritisation
                </Button>
              )}
            </div>
            {scan.ai ? (
              <div className="rounded-lg border border-primary/30 bg-primary/5 p-4 text-sm leading-relaxed">
                <div className="mb-2 text-xs text-primary">
                  {scan.ai.source === "ai" ? `AI generated · ${scan.ai.model}` : "Rule-based prioritisation"}
                </div>
                {scan.ai.summary}
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">Run AI prioritisation to include an executive summary and remediation plan in the report.</p>
            )}
          </section>

          <section>
            <h3 className="mb-3 text-lg font-semibold">Findings</h3>
            <div className="space-y-3">
              {scan.findings.map((f) => (
                <div key={f.id} className="rounded-lg border bg-background/40 p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-semibold">{f.title}</span>
                    <span className="ml-auto font-mono text-xs text-muted-foreground">
                      Risk {f.riskScore} · {f.instances.length} location{f.instances.length === 1 ? "" : "s"}
                      {f.cweId && f.cweId !== "-1" ? ` · CWE-${f.cweId}` : ""}
                    </span>
                  </div>
                  <p className="mt-2 text-sm text-muted-foreground">{f.description}</p>
                  <p className="mt-2 text-sm">
                    <span className="font-medium text-primary">Fix: </span>
                    {f.solution}
                  </p>
                </div>
              ))}
            </div>
          </section>
        </CardContent>
      </Panel>
    </>
  );
}
