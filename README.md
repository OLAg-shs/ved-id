# VED-ID

Working folder: `/home/chef/Downloads/wetransfer_lab-zip_2026-11-30_0153/lab/VED-ID`

VED-ID is a Ghana public-safety platform with two divisions: Police and FDA.
It is a real product, not a demo. Every account has its own dashboard and role.

See `HANDOFF.md` for the full takeover guide. This README is the short version.

## What it does

- Real role hierarchy for Police and FDA (field, team lead, supervisor, regional supervisor, department head, verifier, auditor).
- Chain-of-command messaging: same level and below, plus direct superior. Skip-level is blocked. Cross-division only for department heads.
- Registry with human approval: field staff create vehicle/product/person records; they stay pending until a verifier or department head approves; only approved records can be searched.
- QR/barcode scanner and driver/vehicle check.
- Organization overview for department heads: every department, role, and person, plus a heat map of deployed staff.
- Location sharing: every staff member shares location (with browser permission). A real map of Ghana with 16 regions shows officers as dots and regions colored by officer count.
- Secure AI assistant using FreeLLMAPI: read-only, cannot edit the DB or files, cannot reveal restricted data, resists prompt injection. Has its own dashboard section. Each request uses live data.
- Real accounts for every role with real passwords (no shared demo passwords).

## How to run

```bash
cd /home/chef/Downloads/wetransfer_lab-zip_2026-11-30_0153/lab/VED-ID
python3 server.py                # serves http://127.0.0.1:8766
```

Create accounts (only if the DB is fresh):

```bash
python3 setup_local_accounts.py
cat local-accounts.txt
```

FreeLLMAPI (for real AI replies) must run at `127.0.0.1:3001`. If it is off, the app uses a local summary fallback labeled `local-summary`.

## Checks

```bash
python3 -m py_compile server.py auth_store.py ai_service.py
node --check app.js
python3 -m unittest discover -s tests     # 13 tests, currently OK
```

## What is already done

- Backend: roles, permissions, registry approval flow, messaging rules, organization overview, driver/vehicle check, AI insights and assistant, location sharing, map data, scan logging.
- Frontend: single page app with views for home, Police tools, FDA tools, Dashboard, Team & access, Messages, Account.
- Real Ghana map (16 regions) with heat colors, markers, legend, hover tooltip, ranked region list, layer toggles (officers/reports/scans), stats panel.
- Dashboard: hero, KPI cards with count-up and skeleton loaders, SVG icon action tiles, Needs Action cards, assistant chat, map panel. Long forms open in a slide-in drawer. Forms use a 2-column grid.
- Team & access, Police tools, FDA tools, Messages views restyled with icons, compact forms, and icon empty-states.
- Location is saved on reports and registry records. Every plate/product scan is logged with location and found/not-found result.
- Service worker cache: `ved-id-v31`.
- Security: read-only AI, no key in browser, CSRF on POST, rate limits, location view gated, only approved records searchable.

## What is left (mainly UI)

- Make the lower part of the dashboard compact and icon-led (move remaining long panels into drawers/tabs).
- Apply the same visual style to every view (Police tools, FDA tools, Team & access, Messages, Account) fully.
- Map: zoom/pan, click a region to filter, keyboard-accessible tooltips, labels on small screens.
- Add more actionable task cards (share location, complete profile).
- Delete dead code: `updateRoleSummary` and unused CSS; decide on the hidden module list panel.
- Verify all 14 role logins land on the correct view.
- Hosting later: use a VPS (`deploy/vps-setup.sh`, `deploy/Caddyfile`) or Render with a persistent disk.

## Security rules (do not break)

- The AI assistant is read-only. It never edits the DB, files, or settings.
- Do not send the FreeLLMAPI key to the browser.
- `assistant_reply` sends only aggregated safe context. Never raw tables, files, or personal data.
- Keep the strict system prompts in `ai_service.py`.
- Keep rate limits on assistant, AI insights, register, login, messaging.
- Keep CSRF checks on POST routes.
- Location: only staff share; only heads/supervisors/verifiers/auditors view the map.
- Search shows only approved records.

## Service worker note

After any frontend change, bump the cache name in `sw.js` (for example `ved-id-v31` to `ved-id-v32`), then clear the browser cache or use Incognito. The service worker is cache-first, so old files will keep showing until you do this.

## File map

- `server.py` — HTTP server and API routes.
- `auth_store.py` — core: users, sessions, roles, permissions, registry, messaging, overview, AI, location, map data.
- `ai_service.py` — FreeLLMAPI helper and prompts.
- `index.html` — single page with all views and the SVG icon sprite.
- `app.js` — all frontend logic.
- `styles.css` — styles (newer visual layer at the bottom).
- `ghana-map.js` — real Ghana region paths (do not hand-edit).
- `sw.js` — service worker.
- `setup_local_accounts.py` — creates one account per role.
- `local-accounts.txt` — credentials (gitignored).
- `tests/test_backend.py` — backend tests.
- `HANDOFF.md` — full takeover guide.

## Accounts

Credentials are in `local-accounts.txt` (gitignored). Head accounts:

- `department.head@police.vedid.local`
- `department.head@fda.vedid.local`

(Passwords are in `local-accounts.txt`.)"