import { useEffect, useState } from "react";
import { createFileRoute } from "@tanstack/react-router";
import { CheckCircle2, Database, Loader2, PlugZap, Save, Server, Trash2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader, Panel } from "@/components/app/bits";
import { clearScans, getScans, saveScan, saveSettings, useSettings } from "@/lib/store";
import { buildSampleScans } from "@/lib/scanner/runner";
import { zapTestConnection } from "@/lib/scanner/zap.functions";
import type { AppSettings } from "@/lib/scanner/types";
import { DEFAULT_BACKEND_URL, validateBackendUrl } from "@/lib/backend/config";

export const Route = createFileRoute("/settings")({
  head: () => ({
    meta: [
      { title: "Settings · SecureScan AI" },
      { name: "description", content: "Configure OWASP ZAP, report details and scan defaults." },
      { property: "og:title", content: "Settings · SecureScan AI" },
      { property: "og:description", content: "Configure OWASP ZAP, report details and scan defaults." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: SettingsPage,
});

function SettingsPage() {
  const stored = useSettings();
  const [form, setForm] = useState<AppSettings>(stored);
  const [testing, setTesting] = useState(false);
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => setForm(stored), [stored]);

  const set = <K extends keyof AppSettings>(k: K, v: AppSettings[K]) => setForm((f) => ({ ...f, [k]: v }));

  const save = () => {
    const backendUrl = form.backendUrl.trim();
    if (backendUrl) {
      const err = validateBackendUrl(backendUrl);
      if (err) {
        toast.error(err);
        return;
      }
    }
    if (form.zapUrl.trim()) {
      try {
        new URL(form.zapUrl.trim());
      } catch {
        toast.error("ZAP URL must be a full URL, e.g. https://zap.example.com");
        return;
      }
    }
    saveSettings({ ...form, backendUrl, zapUrl: form.zapUrl.trim(), defaultMode: form.zapUrl.trim() ? form.defaultMode : "demo" });
    toast.success("Settings saved");
  };

  const test = async () => {
    setTesting(true);
    setStatus(null);
    try {
      const r = await zapTestConnection({ data: { zapUrl: form.zapUrl.trim(), apiKey: form.zapApiKey } });
      setStatus({ ok: true, text: `Connected to OWASP ZAP ${r.version}` });
    } catch (e) {
      setStatus({ ok: false, text: e instanceof Error ? e.message : "Connection failed" });
    } finally {
      setTesting(false);
    }
  };

  const loadSamples = () => {
    const existing = new Set(getScans().map((s) => s.id));
    const samples = buildSampleScans().filter((s) => !existing.has(s.id));
    for (const s of samples) saveScan(s);
    toast.success(samples.length ? `Loaded ${samples.length} sample demo scans` : "Sample scans already loaded");
  };

  return (
    <>
      <PageHeader title="Settings" description="Application configuration. Settings and scan history are stored in this browser." />
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <PlugZap className="size-5 text-primary" /> OWASP ZAP integration
            </CardTitle>
            <CardDescription>
              Leave empty to use Demo Scan mode. ZAP must be reachable from the internet, for example a hosted ZAP
              daemon or a tunnel (ngrok / cloudflared) to ZAP on your laptop.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="zapUrl">ZAP API URL</Label>
              <Input id="zapUrl" placeholder="https://your-zap-tunnel.ngrok-free.app" value={form.zapUrl} onChange={(e) => set("zapUrl", e.target.value)} className="bg-background/60 font-mono" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="zapKey">ZAP API key</Label>
              <Input id="zapKey" type="password" placeholder="api.key value" value={form.zapApiKey} onChange={(e) => set("zapApiKey", e.target.value)} className="bg-background/60 font-mono" />
            </div>
            <div className="space-y-2">
              <Label>Default scan engine</Label>
              <Select value={form.defaultMode} onValueChange={(v) => set("defaultMode", v as AppSettings["defaultMode"])}>
                <SelectTrigger className="bg-background/60" aria-label="Default scan engine">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="demo">Demo Scan</SelectItem>
                  <SelectItem value="zap" disabled={!form.zapUrl.trim()}>
                    OWASP ZAP
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
            {status && (
              <div className={`flex items-start gap-2 rounded-md border p-3 text-sm ${status.ok ? "border-success/40 text-success" : "border-destructive/40 text-destructive"}`}>
                {status.ok ? <CheckCircle2 className="mt-0.5 size-4" /> : <XCircle className="mt-0.5 size-4" />}
                {status.text}
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <Button variant="hero" onClick={save}>
                <Save /> Save settings
              </Button>
              <Button variant="outline" onClick={test} disabled={testing || !form.zapUrl.trim()}>
                {testing ? <Loader2 className="animate-spin" /> : <PlugZap />} Test connection
              </Button>
            </div>
            <div className="rounded-md border bg-background/60 p-3 font-mono text-xs text-muted-foreground">
              <div className="mb-1 text-foreground">Start ZAP locally:</div>
              zap.sh -daemon -port 8090 -config api.key=YOUR_KEY -config api.addrs.addr.name=.* -config api.addrs.addr.regex=true
              <div className="mt-2 text-foreground">Expose it:</div>
              ngrok http 8090
            </div>
          </CardContent>
        </Panel>

        <div className="space-y-6">
          <Panel>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="size-5 text-primary" /> Flask backend
              </CardTitle>
              <CardDescription>
                Your Flask + OWASP ZAP backend. Cloudflare quick-tunnel URLs change when the tunnel restarts — paste the
                new one here. Leave empty to use the default.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="backendUrl">Backend base URL</Label>
                <Input
                  id="backendUrl"
                  placeholder={DEFAULT_BACKEND_URL}
                  value={form.backendUrl}
                  onChange={(e) => set("backendUrl", e.target.value)}
                  className="bg-background/60 font-mono"
                />
              </div>
              <Button variant="outline" onClick={save}>
                <Save /> Save
              </Button>
            </CardContent>
          </Panel>

          <Panel>
            <CardHeader>
              <CardTitle>Report details</CardTitle>
              <CardDescription>Shown on the PDF security report.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="org">Organisation / project</Label>
                <Input id="org" value={form.organization} onChange={(e) => set("organization", e.target.value)} className="bg-background/60" />
              </div>
              <div className="space-y-2">
                <Label htmlFor="analyst">Analyst name</Label>
                <Input id="analyst" placeholder="Your name" value={form.analyst} onChange={(e) => set("analyst", e.target.value)} className="bg-background/60" />
              </div>
              <Button variant="outline" onClick={save}>
                <Save /> Save
              </Button>
            </CardContent>
          </Panel>

          <Panel>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Database className="size-5 text-primary" /> Data
              </CardTitle>
              <CardDescription>Sample scans are clearly marked as demo data.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={loadSamples}>
                Load sample history
              </Button>
              <Button
                variant="destructive"
                onClick={() => {
                  if (confirm("Delete all scan history?")) {
                    clearScans();
                    toast.success("Scan history cleared");
                  }
                }}
              >
                <Trash2 /> Clear scan history
              </Button>
            </CardContent>
          </Panel>
        </div>
      </div>
    </>
  );
}
