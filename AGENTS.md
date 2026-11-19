<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.

## What Lovable manages

Rules outside this block are the project's own. Change the pieces below in
Lovable, not by hand. With the [Lovable MCP](https://mcp.lovable.dev)
connected, `send_message` asks Lovable to do it; otherwise ask the user to
use the editor.

- **Database.** Do not add or edit `supabase/migrations/` or `drizzle/`.
  Ask Lovable to change the schema.
- **Generated files.** Do not edit a file whose header says it is automatically
  generated.
- **AI gateway.** Keep model calls on Lovable's gateway, and keep
  `LOVABLE_API_KEY` out of browser code.
- **Connectors.** Lovable provides native connectors. `list_connectors` shows
  which are enabled; `add_connector` only returns the dashboard link. When a
  connector is enabled, calls go through the connector gateway and need
  `LOVABLE_API_KEY`. When Lovable does not provide one, users can bring their
  own key and store it in Secrets.
- **Secrets.** Lovable manages them. Do not put secret values in the repo.
<!-- LOVABLE:END -->

## Project rules

- Scan engine logic (types, risk scoring, de-duplication, demo data) lives in `src/lib/scanner/`; pages only render it. Why: one tested source for scoring rules.
- OWASP ZAP is called only from server functions in `src/lib/scanner/zap.functions.ts`, with the ZAP URL/key from Settings, blocking private hosts. Why: avoids browser CORS and limits the server to ZAP API calls.
- Demo Scan output must always be labelled as demo/sample data in UI and PDF. Why: never present simulated findings as real scans.
- Scans and settings persist in browser localStorage via `src/lib/store.ts` (useSyncExternalStore with empty server snapshot). Why: no login needed for demos; SSR-safe hydration.
- AI prioritisation runs through the Lovable AI Gateway SDK in `ai.functions.ts`, falling back to the labelled rule-based prioritiser on failure. Why: the demo never dead-ends.
- PDF reports are generated client-side with jsPDF (dynamically imported). Use ASCII arrows/symbols only in PDF text. Why: built-in PDF fonts lack those glyphs.
- The Flask backend's base URL and endpoint paths live only in `src/lib/backend/config.ts` (Settings may override the URL); calls go through server functions in `src/lib/backend/backend.functions.ts`, which only request whitelisted paths; /zap/summary parsing lives in `src/lib/backend/summary.ts` and never fabricates alerts. Why: one place to update a rotating tunnel URL, no browser CORS, no secrets in client code.
