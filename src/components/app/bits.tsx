import type { ReactNode } from "react";
import { Link } from "@tanstack/react-router";
import { Radar } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import type { ScanMode, Severity } from "@/lib/scanner/types";

const sevVariant = { Critical: "critical", High: "high", Medium: "medium", Low: "low" } as const;

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <Badge variant={sevVariant[severity]} className={className}>
      {severity}
    </Badge>
  );
}

export function ModeBadge({ mode }: { mode: ScanMode }) {
  return mode === "demo" ? (
    <Badge variant="demo">Demo data</Badge>
  ) : (
    <Badge variant="live">OWASP ZAP</Badge>
  );
}

export const SEV_COLOR_VAR: Record<Severity, string> = {
  Critical: "var(--sev-critical)",
  High: "var(--sev-high)",
  Medium: "var(--sev-medium)",
  Low: "var(--sev-low)",
};

export const SEV_TEXT: Record<Severity, string> = {
  Critical: "text-sev-critical",
  High: "text-sev-high",
  Medium: "text-sev-medium",
  Low: "text-sev-low",
};

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <h1 className="text-2xl font-bold sm:text-3xl">{title}</h1>
        {description && <p className="mt-1 max-w-2xl text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function Panel({ className, children, id }: { className?: string; children: ReactNode; id?: string }) {
  return (
    <Card id={id} className={cn("bg-gradient-surface shadow-card border-border/80", className)}>
      {children}
    </Card>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "text-primary",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: string;
}) {
  return (
    <Panel className="p-5">
      <div className="flex items-start justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">{label}</span>
        {icon && <span className={cn("opacity-90 [&_svg]:size-5", tone)}>{icon}</span>}
      </div>
      <div className={cn("mt-3 font-display text-3xl font-bold", tone)}>{value}</div>
      {hint && <div className="mt-1 text-xs text-muted-foreground">{hint}</div>}
    </Panel>
  );
}

export function RiskGauge({ score, size = 150 }: { score: number; size?: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score)) / 100;
  const color =
    score >= 85 ? "var(--sev-critical)" : score >= 65 ? "var(--sev-high)" : score >= 40 ? "var(--sev-medium)" : "var(--sev-low)";
  const label = score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 40 ? "Medium" : "Low";
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg viewBox="0 0 120 120" className="size-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="var(--muted)" strokeWidth="10" />
        <circle
          cx="60"
          cy="60"
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={`${c * pct} ${c}`}
          style={{ transition: "stroke-dasharray 0.8s ease", filter: `drop-shadow(0 0 6px ${color})` }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-display text-4xl font-bold">{score}</span>
        <span className="text-xs uppercase tracking-wider" style={{ color }}>
          {label} risk
        </span>
      </div>
    </div>
  );
}

export function EmptyState({ title, text }: { title: string; text: string }) {
  return (
    <Panel className="flex flex-col items-center px-6 py-16 text-center">
      <div className="mb-4 flex size-14 items-center justify-center rounded-full bg-primary/15 text-primary">
        <Radar className="size-7" />
      </div>
      <h2 className="text-lg font-semibold">{title}</h2>
      <p className="mt-1 max-w-md text-sm text-muted-foreground">{text}</p>
      <div className="mt-6 flex flex-wrap justify-center gap-2">
        <Button asChild variant="hero">
          <Link to="/scan">Start a scan</Link>
        </Button>
        <Button asChild variant="outline">
          <Link to="/settings">Load sample history</Link>
        </Button>
      </div>
    </Panel>
  );
}

export function DemoNotice({ className }: { className?: string }) {
  return (
    <div className={cn("rounded-lg border border-warning/40 bg-warning/10 px-4 py-3 text-sm text-warning", className)}>
      <strong>Demo Scan:</strong> these are realistic sample findings for demonstration. The target website was not
      actually scanned.
    </div>
  );
}

export function hostOf(url: string) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}
