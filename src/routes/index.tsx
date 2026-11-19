import { createFileRoute, Link } from "@tanstack/react-router";
import { AlertOctagon, AlertTriangle, Bug, CopyMinus, ShieldAlert, Activity, ArrowRight } from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Button } from "@/components/ui/button";
import { CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  EmptyState,
  ModeBadge,
  PageHeader,
  Panel,
  RiskGauge,
  SEV_COLOR_VAR,
  SeverityBadge,
  StatCard,
  hostOf,
} from "@/components/app/bits";
import { useScans } from "@/lib/store";
import { countBySeverity } from "@/lib/scanner/risk";
import { SEVERITIES } from "@/lib/scanner/types";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Dashboard · SecureScan AI" },
      { name: "description", content: "Security overview: vulnerability statistics, risk score and recent scans." },
      { property: "og:title", content: "Dashboard · SecureScan AI" },
      { property: "og:description", content: "Vulnerability statistics, risk scores and charts for your scans." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: Dashboard,
});

const tooltipStyle = {
  background: "var(--popover)",
  border: "1px solid var(--border)",
  borderRadius: 8,
  color: "var(--popover-foreground)",
  fontSize: 12,
};

function Dashboard() {
  const scans = useScans();
  const latest = scans[0];

  if (!latest) {
    return (
      <>
        <PageHeader title="Security Dashboard" description="Overview of your authorised web application scans." />
        <EmptyState
          title="No scans yet"
          text="Run your first scan on a website you own or are authorised to test, or load sample history in Settings to explore the dashboard."
        />
      </>
    );
  }

  const counts = countBySeverity(latest.findings);
  const pie = SEVERITIES.map((s) => ({ name: s, value: counts[s] })).filter((d) => d.value > 0);
  const byCat = Object.entries(
    latest.findings.reduce<Record<string, number>>((m, f) => {
      m[f.category] = (m[f.category] ?? 0) + 1;
      return m;
    }, {}),
  )
    .map(([name, value]) => ({ name, value }))
    .sort((a, b) => b.value - a.value);
  const trend = [...scans]
    .reverse()
    .slice(-10)
    .map((s) => ({
      name: new Date(s.startedAt).toLocaleDateString(undefined, { month: "short", day: "numeric" }),
      risk: s.overallRisk,
      findings: s.findings.length,
    }));

  return (
    <>
      <PageHeader
        title="Security Dashboard"
        description="Latest results across your authorised scans."
        actions={
          <Button asChild variant="outline">
            <Link to="/reports" search={{ scan: latest.id }}>
              View report
            </Link>
          </Button>
        }
      />

      <Panel className="mb-6 overflow-hidden">
        <div className="relative grid gap-6 p-6 md:grid-cols-[auto_1fr] md:items-center">
          <div className="pointer-events-none absolute inset-0 bg-grid opacity-60" />
          <div className="relative flex justify-center">
            <RiskGauge score={latest.overallRisk} />
          </div>
          <div className="relative">
            <div className="flex flex-wrap items-center gap-2">
              <ModeBadge mode={latest.mode} />
              <span className="text-xs text-muted-foreground">{new Date(latest.startedAt).toLocaleString()}</span>
            </div>
            <h2 className="mt-2 break-words text-xl font-bold sm:text-2xl">{hostOf(latest.targetUrl)}</h2>
            <p className="mt-1 text-sm text-muted-foreground">
              {latest.rawAlertCount} raw alerts were reduced to {latest.findings.length} unique findings after removing{" "}
              {latest.duplicatesRemoved} duplicates.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              {SEVERITIES.map((s) => (
                <div key={s} className="flex items-center gap-2 rounded-md border bg-background/50 px-3 py-1.5 text-sm">
                  <span className="size-2 rounded-full" style={{ background: SEV_COLOR_VAR[s] }} />
                  {s} <strong>{counts[s]}</strong>
                </div>
              ))}
            </div>
          </div>
        </div>
      </Panel>

      <div className="mb-6 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard label="Critical" value={counts.Critical} tone="text-sev-critical" icon={<AlertOctagon />} hint="Fix immediately" />
        <StatCard label="High" value={counts.High} tone="text-sev-high" icon={<AlertTriangle />} hint="Fix this sprint" />
        <StatCard label="Unique findings" value={latest.findings.length} icon={<Bug />} hint={`across ${latest.findings.reduce((n, f) => n + f.instances.length, 0)} locations`} />
        <StatCard label="Duplicates removed" value={latest.duplicatesRemoved} tone="text-success" icon={<CopyMinus />} hint={`from ${latest.rawAlertCount} raw alerts`} />
      </div>

      <div className="mb-6 grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel>
          <CardHeader>
            <CardTitle className="text-base">Severity distribution</CardTitle>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer>
              <PieChart>
                <Pie data={pie} dataKey="value" nameKey="name" innerRadius={55} outerRadius={85} paddingAngle={3} stroke="none">
                  {pie.map((d) => (
                    <Cell key={d.name} fill={SEV_COLOR_VAR[d.name as keyof typeof SEV_COLOR_VAR]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Panel>
        <Panel className="min-w-0 lg:col-span-2">
          <CardHeader>
            <CardTitle className="text-base">Findings by category</CardTitle>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer>
              <BarChart data={byCat} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid stroke="var(--border)" horizontal={false} />
                <XAxis type="number" allowDecimals={false} stroke="var(--muted-foreground)" fontSize={11} />
                <YAxis type="category" dataKey="name" width={170} stroke="var(--muted-foreground)" fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--accent)" }} />
                <Bar dataKey="value" name="Findings" fill="var(--primary)" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Panel>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel className="min-w-0 lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Activity className="size-4 text-primary" /> Risk trend
            </CardTitle>
          </CardHeader>
          <CardContent className="h-60">
            <ResponsiveContainer>
              <AreaChart data={trend}>
                <defs>
                  <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="var(--primary)" stopOpacity={0.5} />
                    <stop offset="100%" stopColor="var(--primary)" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="var(--border)" vertical={false} />
                <XAxis dataKey="name" stroke="var(--muted-foreground)" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="var(--muted-foreground)" fontSize={11} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="risk" name="Overall risk" stroke="var(--primary)" strokeWidth={2} fill="url(#riskFill)" />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Panel>
        <Panel>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlert className="size-4 text-sev-critical" /> Top risks
            </CardTitle>
            <Link to="/findings" search={{ scan: latest.id }} className="text-xs text-primary hover:underline">
              All findings
            </Link>
          </CardHeader>
          <CardContent className="space-y-2">
            {latest.findings.slice(0, 5).map((f) => (
              <div key={f.id} className="flex items-center justify-between gap-2 rounded-md border bg-background/40 px-3 py-2">
                <div className="min-w-0">
                  <div className="truncate text-sm font-medium">{f.title}</div>
                  <div className="text-xs text-muted-foreground">Score {f.riskScore}</div>
                </div>
                <SeverityBadge severity={f.severity} />
              </div>
            ))}
            <Button asChild variant="ghost" size="sm" className="w-full">
              <Link to="/risk" search={{ scan: latest.id }}>
                Risk analysis <ArrowRight />
              </Link>
            </Button>
          </CardContent>
        </Panel>
      </div>
    </>
  );
}
