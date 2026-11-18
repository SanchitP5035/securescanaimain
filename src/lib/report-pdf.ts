import type { AppSettings, Scan, Severity } from "./scanner/types";
import { countBySeverity } from "./scanner/risk";

type RGB = [number, number, number];
const NAVY: RGB = [14, 24, 48];
const BLUE: RGB = [37, 140, 255];
const SEV: Record<Severity, RGB> = {
  Critical: [220, 38, 72],
  High: [245, 130, 32],
  Medium: [234, 179, 8],
  Low: [56, 152, 220],
};

export async function downloadScanReport(scan: Scan, settings: AppSettings) {
  const { jsPDF } = await import("jspdf");
  const { default: autoTable } = await import("jspdf-autotable");
  const doc = new jsPDF({ unit: "pt", format: "a4" });
  const W = doc.internal.pageSize.getWidth();
  const M = 40;

  // Header band
  doc.setFillColor(...NAVY);
  doc.rect(0, 0, W, 110, "F");
  doc.setTextColor(255, 255, 255);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(22);
  doc.text("SecureScan AI", M, 48);
  doc.setFont("helvetica", "normal");
  doc.setFontSize(11);
  doc.text("Web Application Vulnerability Assessment Report", M, 68);
  doc.setFontSize(9);
  doc.text(`${settings.organization}${settings.analyst ? " · Analyst: " + settings.analyst : ""}`, M, 88);
  doc.text(`Generated ${new Date().toLocaleString()}`, W - M, 88, { align: "right" });

  let y = 135;
  if (scan.mode === "demo") {
    doc.setFillColor(254, 243, 199);
    doc.setDrawColor(234, 179, 8);
    doc.roundedRect(M, y - 16, W - 2 * M, 34, 4, 4, "FD");
    doc.setTextColor(120, 53, 15);
    doc.setFont("helvetica", "bold");
    doc.setFontSize(10);
    doc.text("DEMO SCAN — sample findings for demonstration only. The target was NOT actually scanned.", M + 10, y + 4);
    y += 36;
  }

  doc.setTextColor(20, 20, 30);
  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  doc.text("Scan overview", M, y);
  y += 8;
  const counts = countBySeverity(scan.findings);
  autoTable(doc, {
    startY: y,
    theme: "plain",
    styles: { fontSize: 10, cellPadding: 4 },
    columnStyles: { 0: { fontStyle: "bold", cellWidth: 150 } },
    body: [
      ["Target", scan.targetUrl],
      ["Scan engine", scan.mode === "demo" ? "Demo mode (simulated)" : `OWASP ZAP (${scan.activeScan ? "spider + passive + active" : "spider + passive"})`],
      ["Started", new Date(scan.startedAt).toLocaleString()],
      ["Duration", `${Math.round(scan.durationMs / 1000)} s`],
      ["Raw alerts -> unique findings", `${scan.rawAlertCount} -> ${scan.findings.length} (${scan.duplicatesRemoved} duplicates removed)`],
      ["Overall risk score", `${scan.overallRisk} / 100`],
      ["Critical / High / Medium / Low", `${counts.Critical} / ${counts.High} / ${counts.Medium} / ${counts.Low}`],
    ],
  });
  y = lastY(doc) + 22;

  if (scan.ai) {
    doc.setFont("helvetica", "bold");
    doc.setFontSize(13);
    doc.text(scan.ai.source === "ai" ? "AI prioritisation summary" : "Prioritisation summary (rule-based)", M, y);
    y += 16;
    doc.setFont("helvetica", "normal");
    doc.setFontSize(10);
    const lines = doc.splitTextToSize(scan.ai.summary, W - 2 * M);
    doc.text(lines, M, y);
    y += lines.length * 13 + 8;
    const byId = new Map(scan.findings.map((f) => [f.id, f]));
    autoTable(doc, {
      startY: y,
      head: [["#", "Finding", "Why it matters", "Recommended action", "Effort"]],
      headStyles: { fillColor: BLUE },
      styles: { fontSize: 8.5, cellPadding: 4, valign: "top" },
      columnStyles: { 0: { cellWidth: 20 }, 1: { cellWidth: 110 }, 4: { cellWidth: 45 } },
      body: scan.ai.priorities.map((p) => [
        String(p.rank),
        byId.get(p.findingId)?.title ?? p.findingId,
        p.rationale,
        p.action,
        p.effort,
      ]),
    });
    y = lastY(doc) + 22;
  }

  doc.setFont("helvetica", "bold");
  doc.setFontSize(13);
  if (y > 740) {
    doc.addPage();
    y = 50;
  }
  doc.text("Findings by risk", M, y);
  autoTable(doc, {
    startY: y + 8,
    head: [["Severity", "Score", "Finding", "Category", "Instances", "CWE"]],
    headStyles: { fillColor: NAVY },
    styles: { fontSize: 8.5, cellPadding: 4 },
    body: scan.findings.map((f) => [f.severity, String(f.riskScore), f.title, f.category, String(f.instances.length), f.cweId ? `CWE-${f.cweId}` : "—"]),
    didParseCell: (d) => {
      if (d.section === "body" && d.column.index === 0) {
        const sev = d.cell.raw as Severity;
        d.cell.styles.textColor = SEV[sev] ?? [0, 0, 0];
        d.cell.styles.fontStyle = "bold";
      }
    },
  });

  // Detailed findings
  doc.addPage();
  y = 50;
  doc.setFont("helvetica", "bold");
  doc.setFontSize(15);
  doc.setTextColor(20, 20, 30);
  doc.text("Detailed findings", M, y);
  y += 20;
  for (const f of scan.findings) {
    doc.setFont("helvetica", "normal");
    doc.setFontSize(9);
    const desc = doc.splitTextToSize(f.description || "—", W - 2 * M);
    const sol = doc.splitTextToSize(f.solution || "—", W - 2 * M);
    const urls = f.instances.slice(0, 5).map((i) => `${i.method} ${i.url}${i.param ? `  [param: ${i.param}]` : ""}`);
    if (f.instances.length > 5) urls.push(`... and ${f.instances.length - 5} more`);
    const need = 60 + (desc.length + sol.length + urls.length) * 12;
    if (y + need > 800) {
      doc.addPage();
      y = 50;
    }
    doc.setFillColor(...SEV[f.severity]);
    doc.rect(M, y - 10, 4, 14, "F");
    doc.setFont("helvetica", "bold");
    doc.setFontSize(11);
    doc.text(`${f.title}`, M + 10, y);
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8.5);
    doc.setTextColor(90, 90, 110);
    doc.text(
      `${f.severity} · Risk ${f.riskScore}/100 · Impact ${f.factors.severity} · Exploitability ${f.factors.exploitability} · Exposure ${f.factors.exposure} · Confidence ${f.confidence}${f.cweId ? " · CWE-" + f.cweId : ""}`,
      M + 10,
      y + 13,
    );
    y += 30;
    doc.setTextColor(30, 30, 40);
    doc.setFontSize(9);
    doc.setFont("helvetica", "normal");
    doc.text(desc, M, y);
    y += desc.length * 12 + 4;
    doc.setFont("helvetica", "bold");
    doc.text("Remediation", M, y);
    doc.setFont("helvetica", "normal");
    y += 12;
    doc.text(sol, M, y);
    y += sol.length * 12 + 4;
    doc.setFont("helvetica", "bold");
    doc.text(`Affected (${f.instances.length})`, M, y);
    doc.setFont("courier", "normal");
    doc.setFontSize(8);
    y += 12;
    for (const u of urls) {
      doc.text(doc.splitTextToSize(u, W - 2 * M)[0] as string, M, y);
      y += 11;
    }
    doc.setFont("helvetica", "normal");
    y += 16;
  }

  const pages = doc.getNumberOfPages();
  for (let i = 1; i <= pages; i++) {
    doc.setPage(i);
    doc.setFontSize(8);
    doc.setTextColor(140, 140, 150);
    doc.text(
      `SecureScan AI · ${scan.mode === "demo" ? "DEMO REPORT" : "OWASP ZAP REPORT"} · Page ${i} of ${pages}`,
      W / 2,
      doc.internal.pageSize.getHeight() - 20,
      { align: "center" },
    );
  }

  const host = (() => {
    try {
      return new URL(scan.targetUrl).hostname;
    } catch {
      return "target";
    }
  })();
  doc.save(`securescan-${scan.mode}-${host}-${scan.startedAt.slice(0, 10)}.pdf`);
}

function lastY(doc: unknown): number {
  return (doc as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 100;
}
