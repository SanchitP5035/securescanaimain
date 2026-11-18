import { ExternalLink } from "lucide-react";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { Finding } from "@/lib/scanner/types";
import { SeverityBadge } from "./bits";

export function FindingSheet({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  return (
    <Sheet open={!!finding} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        {finding && (
          <>
            <SheetHeader>
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={finding.severity} />
                <span className="text-xs text-muted-foreground">{finding.category}</span>
              </div>
              <SheetTitle className="font-display text-xl">{finding.title}</SheetTitle>
              <SheetDescription>
                Risk score <strong className="text-foreground">{finding.riskScore}/100</strong> · Confidence{" "}
                {finding.confidence} · Scanner risk {finding.scannerRisk}
              </SheetDescription>
            </SheetHeader>
            <div className="space-y-6 px-4 pb-8">
              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    ["Impact", finding.factors.severity],
                    ["Exploitability", finding.factors.exploitability],
                    ["Exposure", finding.factors.exposure],
                  ] as const
                ).map(([k, v]) => (
                  <div key={k} className="rounded-lg border bg-muted/40 p-3">
                    <div className="text-[11px] uppercase tracking-wider text-muted-foreground">{k}</div>
                    <div className="mt-1 font-display text-xl font-bold">{v}</div>
                    <div className="mt-2 h-1.5 rounded-full bg-muted">
                      <div className="h-full rounded-full bg-gradient-primary" style={{ width: `${v * 10}%` }} />
                    </div>
                  </div>
                ))}
              </div>
              <Section title="Description">{finding.description}</Section>
              <Section title="Remediation">{finding.solution}</Section>
              <div>
                <h3 className="mb-2 text-sm font-semibold">
                  Affected locations ({finding.instances.length})
                  {finding.occurrences > finding.instances.length && (
                    <span className="ml-2 font-normal text-muted-foreground">
                      · {finding.occurrences} raw alerts merged
                    </span>
                  )}
                </h3>
                <div className="space-y-2">
                  {finding.instances.map((i, idx) => (
                    <div key={idx} className="rounded-md border bg-background/60 p-3 font-mono text-xs">
                      <div className="break-all">
                        <span className="text-primary">{i.method}</span> {i.url}
                      </div>
                      {i.param && <div className="mt-1 text-muted-foreground">param: {i.param}</div>}
                      {i.attack && <div className="mt-1 text-sev-high">attack: {i.attack}</div>}
                      {i.evidence && <div className="mt-1 break-all text-muted-foreground">evidence: {i.evidence}</div>}
                    </div>
                  ))}
                </div>
              </div>
              <div className="flex flex-wrap gap-4 text-sm">
                {finding.cweId && finding.cweId !== "-1" && (
                  <a
                    className="inline-flex items-center gap-1 text-primary hover:underline"
                    href={`https://cwe.mitre.org/data/definitions/${finding.cweId}.html`}
                    target="_blank"
                    rel="noreferrer"
                  >
                    CWE-{finding.cweId} <ExternalLink className="size-3" />
                  </a>
                )}
                {finding.reference.split(/\s+/).filter((r) => r.startsWith("http")).slice(0, 2).map((r) => (
                  <a key={r} className="inline-flex items-center gap-1 text-primary hover:underline" href={r} target="_blank" rel="noreferrer">
                    Reference <ExternalLink className="size-3" />
                  </a>
                ))}
              </div>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function Section({ title, children }: { title: string; children: string }) {
  return (
    <div>
      <h3 className="mb-1 text-sm font-semibold">{title}</h3>
      <p className="text-sm leading-relaxed text-muted-foreground">{children || "—"}</p>
    </div>
  );
}
