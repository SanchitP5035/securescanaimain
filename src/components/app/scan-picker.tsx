import { useNavigate } from "@tanstack/react-router";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import type { Scan } from "@/lib/scanner/types";
import { hostOf } from "./bits";

export function ScanPicker({
  scans,
  current,
  to,
}: {
  scans: Scan[];
  current: Scan | undefined;
  to: "/findings" | "/risk" | "/reports";
}) {
  const navigate = useNavigate();
  if (scans.length === 0) return null;
  return (
    <Select value={current?.id ?? ""} onValueChange={(v) => navigate({ to, search: { scan: v } })}>
      <SelectTrigger className="w-[300px] bg-card" aria-label="Select scan">
        <SelectValue placeholder="Select a scan" />
      </SelectTrigger>
      <SelectContent>
        {scans.map((s) => (
          <SelectItem key={s.id} value={s.id}>
            {hostOf(s.targetUrl)} · {new Date(s.startedAt).toLocaleDateString()} · {s.mode === "demo" ? "Demo" : "ZAP"}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

export function validateScanSearch(s: Record<string, unknown>): { scan?: string } {
  return typeof s["scan"] === "string" ? { scan: s["scan"] } : {};
}
