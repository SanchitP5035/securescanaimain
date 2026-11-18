import { useSyncExternalStore } from "react";
import type { AppSettings, Scan } from "./scanner/types";

const SCANS_KEY = "securescan.scans.v1";
const SETTINGS_KEY = "securescan.settings.v1";

export const DEFAULT_SETTINGS: AppSettings = {
  backendUrl: "",
  zapUrl: "",
  zapApiKey: "",
  organization: "University Engineering Project",
  analyst: "",
  defaultMode: "demo",
};

const EMPTY: Scan[] = [];
let scansCache: Scan[] | null = null;
let settingsCache: AppSettings | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

function subscribe(l: () => void) {
  listeners.add(l);
  const onStorage = (e: StorageEvent) => {
    if (e.key === SCANS_KEY) scansCache = null;
    if (e.key === SETTINGS_KEY) settingsCache = null;
    l();
  };
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(l);
    window.removeEventListener("storage", onStorage);
  };
}

function readScans(): Scan[] {
  if (scansCache) return scansCache;
  try {
    const raw = localStorage.getItem(SCANS_KEY);
    scansCache = raw ? (JSON.parse(raw) as Scan[]) : [];
  } catch {
    scansCache = [];
  }
  return scansCache;
}

function writeScans(scans: Scan[]) {
  scansCache = [...scans].sort((a, b) => b.startedAt.localeCompare(a.startedAt));
  localStorage.setItem(SCANS_KEY, JSON.stringify(scansCache));
  emit();
}

export function getScans(): Scan[] {
  return readScans();
}

export function saveScan(scan: Scan) {
  writeScans([scan, ...readScans().filter((s) => s.id !== scan.id)]);
}

export function updateScan(id: string, patch: Partial<Scan>) {
  writeScans(readScans().map((s) => (s.id === id ? { ...s, ...patch } : s)));
}

export function deleteScan(id: string) {
  writeScans(readScans().filter((s) => s.id !== id));
}

export function clearScans() {
  writeScans([]);
}

function readSettings(): AppSettings {
  if (settingsCache) return settingsCache;
  try {
    const raw = localStorage.getItem(SETTINGS_KEY);
    settingsCache = { ...DEFAULT_SETTINGS, ...(raw ? (JSON.parse(raw) as Partial<AppSettings>) : {}) };
  } catch {
    settingsCache = DEFAULT_SETTINGS;
  }
  return settingsCache;
}

export function getSettings(): AppSettings {
  return readSettings();
}

export function saveSettings(s: AppSettings) {
  settingsCache = s;
  localStorage.setItem(SETTINGS_KEY, JSON.stringify(s));
  emit();
}

export function useScans(): Scan[] {
  return useSyncExternalStore(subscribe, readScans, () => EMPTY);
}

export function useSettings(): AppSettings {
  return useSyncExternalStore(subscribe, readSettings, () => DEFAULT_SETTINGS);
}

export function useScan(id: string | undefined): Scan | undefined {
  const scans = useScans();
  return id ? scans.find((s) => s.id === id) : scans[0];
}

export function isZapConfigured(s: AppSettings) {
  return s.zapUrl.trim().length > 0;
}
