import { useCallback, useEffect, useRef, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { CheckCircle2, Download, Loader2, Radar, ShieldAlert, Terminal, XCircle } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Checkbox } from "@/components/ui/checkbox";
import { Switch } from "@/components/ui/switch";
import { Progress } from "@/components/ui/progress";
import { CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { PageHeader, Panel } from "@/components/app/bits";
import { BackendStatus } from "@/components/app/backend-status";
import { isZapConfigured, useSettings } from "@/lib/store";
import { fetchBackendResults, resetJob, startScan, useScanJob, type Engine } from "@/lib/scanner/runner";
import type { BackendHealth } from "@/lib/backend/config";
import { validateTarget } from "@/lib/scanner/validate";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/scan")({
  head: () => ({
    meta: [
      { title: "New Scan · SecureScan AI" },
      { name: "description", content: "Start an authorised vulnerability scan with OWASP ZAP via your Flask backend, or Demo Scan mode." },
      { property: "og:title", content: "New Scan · SecureScan AI" },
      { property: "og:description", content: "Enter an authorised URL and start a vulnerability scan." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: NewScan,
});

const PRACTICE_TARGETS = [
  "http://testphp.vulnweb.com",
  "https://demo.testfire.net",
  "https://juice-shop.herokuapp.com",
];

const ENGINE_LABEL: Record<Engine, string> = {
  demo: "Demo Scan",
  zap: "OWASP ZAP (direct)",
  backend: "OWASP ZAP via Flask backend",
};

const RISK_TEXT = { High: "text-sev-high", Medium: "text-sev-medium", Low: "text-sev-low", Informational: "text-muted-foreground" } as const;

function NewScan() {
  const settings = useSettings();
  const zapReady = isZapConfigured(settings);
  const job = useScanJob();
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [engine, setEngine] = useState<Engine>("demo");
  const [picked, setPicked] = useState(false);
  const [active, setActive] = useState(false);
  const [touched, setTouched] = useState(false);
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const logRef = useRef<HTMLDivElement>(null);
  const backendUp = health?.state === "connected";

  const onHealth = useCallback((h: BackendHealth | null) => setHealth(h), []);
  const pick = (e: Engine) => {
    setPicked(true);
    setEngine(e);
  };

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [job.log.length]);

  useEffect(() => {
    if (picked) return;
    if (backendUp) setEngine("backend");
    else setEngine(zapReady && settings.defaultMode === "zap" ? "zap" : "demo");
  }, [picked, backendUp, zapReady, settings.defaultMode]);

  useEffect(() => {
    if (job.phase === "done") toast.success("Scan complete", { description: job.log.at(-1)?.text });
    if (job.phase === "started")
      toast.success("Real ZAP scan started", { description: `ZAP scan ID ${job.backend?.zapScanId ?? "?"}` });
    if (job.phase === "error") toast.error("Scan failed", { description: job.error });
  }, [job.phase]); // eslint-disable-line react-hooks/exhaustive-deps

  // On phones the progress panel sits below the form; bring it into view when a scan starts.
  useEffect(() => {
    if (job.phase === "running" && window.innerWidth < 1024) {
      document.getElementById("scan-progress")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [job.phase]);

  // Fetch real results once shortly after the backend accepts the scan; the user can refresh any time.
  useEffect(() => {
    if (job.phase !== "started") return;
    const t = setTimeout(() => void fetchBackendResults(), 8000);
    return () => clearTimeout(t);
  }, [job.phase]);

  const urlError = validateTarget(url);
  const running = job.phase === "running";
  const engineReady = engine === "demo" || (engine === "zap" && zapReady) || (engine === "backend" && backendUp);
  const canStart = !urlError && authorized && !running && engineReady;
  const isBackendJob = job.engine === "backend" && job.phase !== "idle";

  const onStart = () => {
    setTouched(true);
    if (!canStart) return;
    void startScan(url.trim(), engine, active);
  };

  return (
    <>
      <PageHeader
        title="New Scan"
        description="Scan only websites you own or have explicit written permission to test. Unauthorised scanning may be illegal."
      />
      <BackendStatus onHealth={onHealth} />
      <div className="grid gap-6 lg:grid-cols-[1.1fr_1fr]">
        <Panel>
          <CardHeader>
            <CardTitle>Target</CardTitle>
            <CardDescription>Authorised website URL</CardDescription>
          </CardHeader>
          <CardContent className="space-y-6">
            <div className="space-y-2">
              <Label htmlFor="target">Website URL</Label>
              <Input
                id="target"
                placeholder="https://your-website.com"
                value={url}
                disabled={running}
                onChange={(e) => setUrl(e.target.value)}
                onBlur={() => setTouched(true)}
                className="h-11 bg-background/60 font-mono"
              />
              {touched && urlError && <p className="text-xs text-destructive">{urlError}</p>}
              <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-muted-foreground">
                Legal practice targets:
                {PRACTICE_TARGETS.map((t) => (
                  <button
                    key={t}
                    type="button"
                    disabled={running}
                    onClick={() => setUrl(t)}
                    className="rounded border border-border px-2 py-0.5 font-mono hover:border-primary hover:text-primary"
                  >
                    {new URL(t).host}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <Label>Scan engine</Label>
              <div className="grid gap-3 sm:grid-cols-2">
                <ModeOption
                  className="sm:col-span-2"
                  selected={engine === "backend"}
                  onClick={() => pick("backend")}
                  disabled={running || !backendUp}
                  title="OWASP ZAP via Flask backend"
                  text={
                    backendUp
                      ? `Real scan by OWASP ZAP ${health?.zapVersion ?? ""} through your Flask backend.`
                      : health
                        ? "Backend offline — check the connection card above."
                        : "Checking backend…"
                  }
                  tag={backendUp ? "Live" : "Unavailable"}
                />
                <ModeOption
                  selected={engine === "demo"}
                  onClick={() => pick("demo")}
                  disabled={running}
                  title="Demo Scan"
                  text="Realistic sample findings. The target is not contacted."
                  tag="Sample data"
                />
                <ModeOption
                  selected={engine === "zap"}
                  onClick={() => zapReady && pick("zap")}
                  disabled={running || !zapReady}
                  title="OWASP ZAP (direct)"
                  text={zapReady ? "Real scan straight to your ZAP API." : "Optional — add a ZAP API URL in Settings."}
                  tag={zapReady ? "Live" : "Not set up"}
                />
              </div>
              {engine === "backend" && (
                <p className="text-xs text-muted-foreground">
                  ZAP runs on your backend machine, so addresses like <span className="font-mono">http://127.0.0.1:3000</span>{" "}
                  mean that machine.
                </p>
              )}
            </div>

            {engine === "zap" && (
              <div className="flex items-start justify-between gap-4 rounded-lg border bg-background/40 p-4">
                <div>
                  <Label htmlFor="active">Include active scan</Label>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Sends attack payloads (XSS, SQL injection). Slower and intrusive. Passive scan + spider only when off.
                  </p>
                </div>
                <Switch id="active" checked={active} onCheckedChange={setActive} disabled={running} />
              </div>
            )}

            <label className="flex items-start gap-3 rounded-lg border border-primary/30 bg-primary/5 p-4 text-sm">
              <Checkbox
                checked={authorized}
                onCheckedChange={(v) => setAuthorized(v === true)}
                disabled={running}
                className="mt-0.5"
                aria-label="I am authorised to test this website"
              />
              <span>
                I confirm that I own this website or have explicit permission to perform security testing on it.
              </span>
            </label>
            {touched && !authorized && <p className="-mt-4 text-xs text-destructive">Confirm authorisation to continue.</p>}

            <Button variant="hero" size="lg" className="w-full" onClick={onStart} disabled={running || (touched && !engineReady)}>
              {running ? <Loader2 className="animate-spin" /> : <Radar />}
              {running ? "Scanning…" : engine === "demo" ? "Start Demo Scan" : "Start Real ZAP Scan"}
            </Button>
          </CardContent>
        </Panel>

        <Panel id="scan-progress" className="scroll-mt-20 overflow-hidden">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Terminal className="size-4 text-primary" /> Scan progress
            </CardTitle>
            <CardDescription className="break-all">
              {job.phase === "idle" ? "Waiting to start" : `${ENGINE_LABEL[job.engine]} · ${job.target}`}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="relative flex h-28 items-center justify-center overflow-hidden rounded-lg border bg-background/60 bg-grid">
              {(running || job.phase === "started") && (
                <div className="absolute inset-x-0 top-0 h-8 bg-gradient-to-b from-primary/40 to-transparent animate-scan-sweep" />
              )}
              <div
                className={cn(
                  "flex size-14 items-center justify-center rounded-full bg-primary/15 text-primary",
                  (running || job.phase === "started") && "animate-pulse-ring",
                )}
              >
                {job.phase === "done" ? (
                  <CheckCircle2 className="size-7 text-success" />
                ) : job.phase === "error" ? (
                  <XCircle className="size-7 text-destructive" />
                ) : job.phase === "started" ? (
                  <Radar className="size-7" />
                ) : (
                  <ShieldAlert className="size-7" />
                )}
              </div>
            </div>

            {isBackendJob ? (
              <div className="text-sm">{job.stage || "Idle"}</div>
            ) : (
              <div>
                <div className="mb-2 flex justify-between text-sm">
                  <span>{job.stage || "Idle"}</span>
                  <span className="font-mono text-primary">{job.progress}%</span>
                </div>
                <Progress value={job.progress} />
              </div>
            )}

            {job.phase === "started" && job.backend && (
              <div className="space-y-3 rounded-lg border border-primary/30 bg-primary/5 p-4" aria-label="Real ZAP scan status">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-2 text-sm font-semibold text-success">
                    <span className="size-2 animate-pulse rounded-full bg-success" /> {job.backend.message}
                  </span>
                  <span className="text-[10px] uppercase tracking-wider text-muted-foreground">Real OWASP ZAP</span>
                </div>
                <div className="text-sm">
                  ZAP scan ID <span className="font-mono text-lg text-primary">{job.backend.zapScanId}</span>
                </div>
                {job.backend.counts && (
                  <div className="grid grid-cols-4 gap-2 text-center">
                    {(["High", "Medium", "Low", "Informational"] as const).map((k) => (
                      <div key={k} className="rounded-md border bg-background/60 p-2">
                        <div className={cn("font-mono text-lg font-bold", RISK_TEXT[k])}>{job.backend!.counts![k]}</div>
                        <div className="text-[10px] text-muted-foreground">{k === "Informational" ? "Info" : k}</div>
                      </div>
                    ))}
                  </div>
                )}
                {job.backend.note && <p className="text-xs text-muted-foreground">{job.backend.note}</p>}
                {job.backend.error && <p className="text-xs text-destructive">{job.backend.error}</p>}
                {job.backend.lastFetchAt && (
                  <p className="text-[11px] text-muted-foreground">
                    Results fetched {new Date(job.backend.lastFetchAt).toLocaleTimeString()}
                  </p>
                )}
              </div>
            )}

            <div ref={logRef} className="h-48 overflow-y-auto rounded-md border bg-background/70 p-3 font-mono text-xs">
              {job.log.length === 0 && <div className="text-muted-foreground">$ awaiting scan…</div>}
              {job.log.map((l, i) => (
                <div key={i} className="text-muted-foreground">
                  <span className="text-primary">{new Date(l.at).toLocaleTimeString()}</span> {l.text}
                </div>
              ))}
              {job.error && <div className="mt-1 text-destructive">{job.error}</div>}
            </div>

            {(job.phase === "done" || job.phase === "started") && (
              <div className="flex flex-wrap gap-2">
                {job.phase === "started" && (
                  <Button variant="hero" onClick={() => void fetchBackendResults()} disabled={job.backend?.fetching}>
                    {job.backend?.fetching ? <Loader2 className="animate-spin" /> : <Download />}
                    {job.scanId ? "Refresh ZAP results" : "Fetch ZAP results"}
                  </Button>
                )}
                {job.scanId && (
                  <>
                    <Button asChild variant={job.phase === "done" ? "hero" : "outline"}>
                      <Link to="/findings" search={{ scan: job.scanId }}>
                        View findings
                      </Link>
                    </Button>
                    <Button asChild variant="outline">
                      <Link to="/risk" search={{ scan: job.scanId }}>
                        AI risk analysis
                      </Link>
                    </Button>
                  </>
                )}
                <Button variant="ghost" onClick={resetJob} disabled={job.backend?.fetching}>
                  New scan
                </Button>
              </div>
            )}
            {job.phase === "error" && (
              <Button variant="outline" onClick={resetJob}>
                Reset
              </Button>
            )}
          </CardContent>
        </Panel>
      </div>
    </>
  );
}

function ModeOption({
  className,
  selected,
  onClick,
  disabled,
  title,
  text,
  tag,
}: {
  className?: string;
  selected: boolean;
  onClick: () => void;
  disabled: boolean;
  title: string;
  text: string;
  tag: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      aria-pressed={selected}
      className={cn(
        className,
        "rounded-lg border p-4 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-60",
        selected ? "border-primary bg-primary/10 shadow-glow" : "bg-background/40 hover:border-primary/50",
      )}
    >
      <div className="flex items-center justify-between">
        <span className="font-semibold">{title}</span>
        <span className="text-[10px] uppercase tracking-wider text-muted-foreground">{tag}</span>
      </div>
      <p className="mt-1 text-xs text-muted-foreground">{text}</p>
    </button>
  );
}
