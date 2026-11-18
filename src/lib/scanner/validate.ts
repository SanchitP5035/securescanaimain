/** Returns an error message for an unusable scan target, or null when the URL is valid. */
export function validateTarget(raw: string): string | null {
  const v = raw.trim();
  if (!v) return "Enter the website URL to scan.";
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return "Enter a full URL, including http:// or https://";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "Only http:// and https:// URLs can be scanned.";
  if (!u.hostname.includes(".") && u.hostname !== "localhost") return "Enter a valid domain name.";
  return null;
}
