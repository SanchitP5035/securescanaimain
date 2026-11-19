import { useCallback, useEffect, useState } from "react";
import { Link } from "@tanstack/react-router";
import { Loader2, RefreshCw, Server } from "lucide-react";
import { Button } from "@/components/ui/button";
import { CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Panel } from "@/components/app/bits";
import { useSettings } from "@/lib/store";
import { checkBackendHealth } from "@/lib/backend/backend.functions";
import { resolveBackendUrl, type BackendHealth } from "@/lib/backend/config";
import { cn } from "@/lib/utils";

const STATE_UI = {
  connected: { label: "Connected", dot: "bg-success", text: "text-success" },
  zap_unavailable: { label: "ZAP not ready", dot: "bg-warning", text: "text-warning" },
  offline: { label: "Offline", dot: "bg-destructive", text: "text-destructive" },
} as const;

/** Shows whether the Flask backend (and the OWASP ZAP behind it) answers GET /health. */
export function BackendStatus({ onHealth }: { onHealth?: (h: BackendHealth | null) => void } = {}) {
  const settings = useSettings();
  const baseUrl = resolveBackendUrl(settings.backendUrl);
  const [checking, setChecking] = useState(true);
  const [health, setHealth] = useState<BackendHealth | null>(null);

  const check = useCallback(async () => {
    setChecking(true);
    try {
      setHealth(await checkBackendHealth({ data: { baseUrl } }));
    } catch {
      setHealth({
        state: "offline",
        baseUrl,
        zapVersion: null,
        latencyMs: null,
        message: "Health check could not be run. Try again.",
        checkedAt: new Date().toISOString(),
      });
    } finally {
      setChecking(false);
    }
  }, [baseUrl]);

  useEffect(() => {
    void check();
  }, [check]);

  useEffect(() => {
    onHealth?.(checking ? null : health);
  }, [health, checking, onHealth]);

  const ui = health ? STATE_UI[health.state] : null;
  let host = baseUrl;
  try {
    host = new URL(baseUrl).host;
  } catch {
    /* show raw value */
  }

  return (
    <Panel className="mb-6">
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-4 space-y-0">
        <div className="space-y-1">
          <CardTitle className="flex items-center gap-2">
            <Server className="size-4 text-primary" /> Backend connection
          </CardTitle>
          <CardDescription>
            Flask backend + OWASP ZAP · <span className="break-all font-mono">{host}</span>
          </CardDescription>
        </div>
        <div className="flex items-center gap-3">
          <span
            role="status"
            aria-live="polite"
            className={cn(
              "inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold",
              checking || !ui ? "text-muted-foreground" : ui.text,
            )}
          >
            {checking ? (
              <Loader2 className="size-3 animate-spin" />
            ) : (
              <span className={cn("size-2 rounded-full", ui?.dot, health?.state === "connected" && "animate-pulse")} />
            )}
            {checking ? "Checking…" : ui?.label}
          </span>
          <Button variant="outline" size="sm" onClick={() => void check()} disabled={checking}>
            <RefreshCw className={cn(checking && "animate-spin")} /> Test connection
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        {health && !checking && (
          <div className="flex flex-wrap gap-x-6 gap-y-1">
            <span className={ui?.text}>{health.message}</span>
            {health.latencyMs !== null && (
              <span className="font-mono text-xs text-muted-foreground">{health.latencyMs} ms</span>
            )}
            <span className="text-xs text-muted-foreground">
              Checked {new Date(health.checkedAt).toLocaleTimeString()}
            </span>
          </div>
        )}
        <p className="text-xs text-muted-foreground">
          Status comes from GET /health. Real scans use POST /scan and results come from /zap/summary.{" "}
          {health?.state === "offline" && (
            <>
              Tunnel URL changed?{" "}
              <Link to="/settings" className="text-primary hover:underline">
                Update it in Settings
              </Link>
              .
            </>
          )}
        </p>
      </CardContent>
    </Panel>
  );
}
