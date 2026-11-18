import { createFileRoute, Link } from "@tanstack/react-router";
import { FileText, Trash2, Bug, Gauge } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { EmptyState, ModeBadge, PageHeader, Panel, SEV_TEXT, StatCard, hostOf } from "@/components/app/bits";
import { deleteScan, useScans } from "@/lib/store";
import { countBySeverity } from "@/lib/scanner/risk";

export const Route = createFileRoute("/history")({
  head: () => ({
    meta: [
      { title: "Scan History · SecureScan AI" },
      { name: "description", content: "All previous vulnerability scans with their risk scores and findings." },
      { property: "og:title", content: "Scan History · SecureScan AI" },
      { property: "og:description", content: "Previous vulnerability scans with risk scores and findings." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: HistoryPage,
});

function HistoryPage() {
  const scans = useScans();
  const total = scans.reduce((n, s) => n + s.findings.length, 0);
  const dupes = scans.reduce((n, s) => n + s.duplicatesRemoved, 0);
  const avg = scans.length ? Math.round(scans.reduce((n, s) => n + s.overallRisk, 0) / scans.length) : 0;

  return (
    <>
      <PageHeader title="Scan History" description="Every scan is saved in this browser so you can revisit findings and reports." />
      {scans.length === 0 ? (
        <EmptyState title="No previous scans" text="Completed scans will appear here." />
      ) : (
        <>
          <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard label="Total scans" value={scans.length} />
            <StatCard label="Unique findings" value={total} />
            <StatCard label="Duplicates removed" value={dupes} tone="text-success" />
            <StatCard label="Average risk" value={avg} tone="text-sev-high" />
          </div>
          <Panel className="p-4">
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow className="bg-muted/40">
                    <TableHead>Target</TableHead>
                    <TableHead>Engine</TableHead>
                    <TableHead>Date</TableHead>
                    <TableHead className="text-right">Risk</TableHead>
                    <TableHead className="text-center">C / H / M / L</TableHead>
                    <TableHead className="text-right">Dupes removed</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {scans.map((s) => {
                    const c = countBySeverity(s.findings);
                    return (
                      <TableRow key={s.id}>
                        <TableCell>
                          <div className="font-medium">{hostOf(s.targetUrl)}</div>
                          <div className="font-mono text-xs text-muted-foreground">{s.targetUrl}</div>
                        </TableCell>
                        <TableCell>
                          <ModeBadge mode={s.mode} />
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-sm text-muted-foreground">
                          {new Date(s.startedAt).toLocaleString()}
                        </TableCell>
                        <TableCell className="text-right font-mono font-bold">{s.overallRisk}</TableCell>
                        <TableCell className="whitespace-nowrap text-center font-mono text-sm">
                          <span className={SEV_TEXT.Critical}>{c.Critical}</span> / <span className={SEV_TEXT.High}>{c.High}</span> /{" "}
                          <span className={SEV_TEXT.Medium}>{c.Medium}</span> / <span className={SEV_TEXT.Low}>{c.Low}</span>
                        </TableCell>
                        <TableCell className="text-right font-mono">{s.duplicatesRemoved}</TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1">
                            <Button asChild size="icon" variant="ghost" title="Findings">
                              <Link to="/findings" search={{ scan: s.id }} aria-label="View findings">
                                <Bug />
                              </Link>
                            </Button>
                            <Button asChild size="icon" variant="ghost" title="Risk analysis">
                              <Link to="/risk" search={{ scan: s.id }} aria-label="Risk analysis">
                                <Gauge />
                              </Link>
                            </Button>
                            <Button asChild size="icon" variant="ghost" title="Report">
                              <Link to="/reports" search={{ scan: s.id }} aria-label="Report">
                                <FileText />
                              </Link>
                            </Button>
                            <AlertDialog>
                              <AlertDialogTrigger asChild>
                                <Button size="icon" variant="ghost" title="Delete" aria-label="Delete scan">
                                  <Trash2 className="text-destructive" />
                                </Button>
                              </AlertDialogTrigger>
                              <AlertDialogContent>
                                <AlertDialogHeader>
                                  <AlertDialogTitle>Delete this scan?</AlertDialogTitle>
                                  <AlertDialogDescription>
                                    The scan of {hostOf(s.targetUrl)} and its findings will be removed from history.
                                  </AlertDialogDescription>
                                </AlertDialogHeader>
                                <AlertDialogFooter>
                                  <AlertDialogCancel>Cancel</AlertDialogCancel>
                                  <AlertDialogAction
                                    onClick={() => {
                                      deleteScan(s.id);
                                      toast.success("Scan deleted");
                                    }}
                                  >
                                    Delete
                                  </AlertDialogAction>
                                </AlertDialogFooter>
                              </AlertDialogContent>
                            </AlertDialog>
                          </div>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </div>
          </Panel>
        </>
      )}
    </>
  );
}
