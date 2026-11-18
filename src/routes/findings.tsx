import { useMemo, useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { Search } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DemoNotice, EmptyState, ModeBadge, PageHeader, Panel, SeverityBadge, hostOf } from "@/components/app/bits";
import { ScanPicker, validateScanSearch } from "@/components/app/scan-picker";
import { FindingSheet } from "@/components/app/finding-sheet";
import { useScan, useScans } from "@/lib/store";
import { SEVERITIES, type Finding } from "@/lib/scanner/types";

export const Route = createFileRoute("/findings")({
  validateSearch: validateScanSearch,
  head: () => ({
    meta: [
      { title: "Vulnerability Findings · SecureScan AI" },
      { name: "description", content: "Detailed, de-duplicated vulnerability findings with risk scores and remediation." },
      { property: "og:title", content: "Vulnerability Findings · SecureScan AI" },
      { property: "og:description", content: "Detailed, de-duplicated vulnerability findings with remediation." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Findings,
});

function Findings() {
  const { scan: scanId } = Route.useSearch();
  const scans = useScans();
  const scan = useScan(scanId);
  const [q, setQ] = useState("");
  const [sev, setSev] = useState("all");
  const [cat, setCat] = useState("all");
  const [open, setOpen] = useState<Finding | null>(null);

  const categories = useMemo(() => [...new Set(scan?.findings.map((f) => f.category) ?? [])].sort(), [scan]);
  const rows = useMemo(
    () =>
      (scan?.findings ?? []).filter(
        (f) =>
          (sev === "all" || f.severity === sev) &&
          (cat === "all" || f.category === cat) &&
          (q === "" || `${f.title} ${f.category} ${f.instances.map((i) => i.url).join(" ")}`.toLowerCase().includes(q.toLowerCase())),
      ),
    [scan, q, sev, cat],
  );

  return (
    <>
      <PageHeader
        title="Vulnerability Findings"
        description="Unique issues after duplicate removal, ranked by risk score. Select a row for full details."
        actions={<ScanPicker scans={scans} current={scan} to="/findings" />}
      />
      {!scan ? (
        <EmptyState title="No findings yet" text="Run a scan to see detected vulnerabilities here." />
      ) : (
        <>
          {scan.mode === "demo" && <DemoNotice className="mb-4" />}
          <Panel className="p-4">
            <div className="mb-4 flex flex-wrap items-center gap-3">
              <div className="relative min-w-[220px] flex-1">
                <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input placeholder="Search findings or URLs" value={q} onChange={(e) => setQ(e.target.value)} className="bg-background/60 pl-9" />
              </div>
              <Select value={sev} onValueChange={setSev}>
                <SelectTrigger className="w-40 bg-background/60" aria-label="Filter by severity">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All severities</SelectItem>
                  {SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {s}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select value={cat} onValueChange={setCat}>
                <SelectTrigger className="w-56 bg-background/60" aria-label="Filter by category">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All categories</SelectItem>
                  {categories.map((c) => (
                    <SelectItem key={c} value={c}>
                      {c}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <div className="ml-auto flex items-center gap-2 text-xs text-muted-foreground">
                <ModeBadge mode={scan.mode} /> {hostOf(scan.targetUrl)} · {rows.length} of {scan.findings.length}
              </div>
            </div>
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow className="bg-muted/40">
                    <TableHead className="w-24">Severity</TableHead>
                    <TableHead className="w-16">Score</TableHead>
                    <TableHead>Finding</TableHead>
                    <TableHead>Category</TableHead>
                    <TableHead className="text-right">Locations</TableHead>
                    <TableHead className="text-right">Merged</TableHead>
                    <TableHead>CWE</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((f) => (
                    <TableRow key={f.id} className="cursor-pointer" onClick={() => setOpen(f)}>
                      <TableCell>
                        <SeverityBadge severity={f.severity} />
                      </TableCell>
                      <TableCell className="font-mono font-semibold">{f.riskScore}</TableCell>
                      <TableCell>
                        <div className="font-medium">{f.title}</div>
                        <div className="max-w-md truncate font-mono text-xs text-muted-foreground">{f.instances[0]?.url}</div>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">{f.category}</TableCell>
                      <TableCell className="text-right font-mono">{f.instances.length}</TableCell>
                      <TableCell className="text-right font-mono text-muted-foreground">{f.occurrences}</TableCell>
                      <TableCell className="font-mono text-xs">{f.cweId && f.cweId !== "-1" ? `CWE-${f.cweId}` : "—"}</TableCell>
                    </TableRow>
                  ))}
                  {rows.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={7} className="py-10 text-center text-muted-foreground">
                        No findings match these filters.
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            </div>
          </Panel>
        </>
      )}
      <FindingSheet finding={open} onClose={() => setOpen(null)} />
    </>
  );
}
