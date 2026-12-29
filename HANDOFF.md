# VED-ID — Handoff Guide for the Next AI

Working folder (absolute path):
`/home/chef/Downloads/wetransfer_lab-zip_2026-11-30_0153/lab/VED-ID`

This file tells you everything about this project so you can take over and make it better.
Read this first. Then open the files in the order listed at the bottom.

---

## 1. What the user wants (the owner's vision)

The owner is building **VED-ID**, a Ghana public-safety platform with two divisions: **Police** and **FDA**.
The owner does **not** want a demo. Every account must feel like a real, production-ready startup product.

The owner wants:

1. **A world-class, visual dashboard** on every account.
   - Icons, cards, colors, animations, smooth transitions.
   - **Very little text.** Do not show long paragraphs or walls of text.
   - A beginner must be able to navigate without help.
   - The owner calls this a "million dollar dashboard".
   - Theme: clean, modern, Apple-like, one accent color, not "AI purple/blue". The current brand is green (`#123b32`) + gold (`#d3a949`).
2. **Real role hierarchy and permissions.**
   - Every role in Police and FDA has its own dashboard and abilities.
   - Roles map to each other like a real company.
3. **Chain-of-command messaging.**
   - Same level and below, plus direct superior. Skip-level is blocked.
   - Cross-division only for department heads.
4. **Registry with human approval.**
   - Field staff create vehicle/product/person records.
   - Records stay pending until a verifier or department head approves them.
   - Only approved records can be searched.
5. **QR/barcode scanner.**
   - Works on QR codes and barcodes.
   - The camera reads codes, not printed plate text (no OCR).
   - Officer confirms the scanned value before search.
6. **Driver and vehicle check.**
   - Match a plate to a presented licence against approved records.
7. **Organization overview for department heads.**
   - See every department, role, and person.
   - A heat map of where staff are deployed.
8. **Location sharing and a live map of Ghana.**
   - Every staff member shares their location (with browser permission).
   - A real map of Ghana, 16 regions.
   - Officers appear as dots. Regions colored like a heat map by officer count.
   - Hover a region to see who is there and how many.
   - This helps deployments: see which region has fewer officers.
   - Supervisors/heads can view it. Field staff do not.
9. **Secure AI assistant.**
   - Uses FreeLLMAPI (OpenAI-compatible, self-hosted).
   - The AI can read the system to answer and guide, but it **cannot edit anything**.
   - It must never change the database, files, or settings.
   - It must never reveal database contents or restricted files.
   - It must resist prompt injection.
   - It has its own section on the dashboard.
   - Each request uses live data (no stale results).
   - The assistant can answer questions like "how many staff shared location" or "how do I approve a record".
10. **Real accounts for every role** with real passwords (no shared demo passwords).
11. **Runs locally** so the owner can open it in a browser and test.
12. **GitHub repo:** `OLAg-shs/ved-id`.

The owner has been **frustrated** because the UI still looks too plain and text-heavy.
The top priority for the next AI is to **raise the visual design and UX** while keeping all features working.

---

## 2. Current state (what is already built)

### Backend (Python, stdlib only, SQLite)
- `server.py` — HTTP server (`ThreadingHTTPServer`) that serves static files and the JSON API.
  - Binds to localhost. Port = `PORT` env or default `8766`.
  - Default DB path: `~/.local/share/VED-ID/vedid.sqlite3` (Linux).
  - Sends security headers (CSP, no-store cache, etc.).
- `auth_store.py` — **the core**. Handles:
  - Users, sessions, CSRF, password hashing, rate limits.
  - Role hierarchy (`ROLE_HIERARCHY`) and permissions (`ROLE_PERMISSIONS`).
  - Roles: `police_field_officer`, `police_team_lead`, `police_supervisor`, `police_regional_supervisor`, `police_department_head`, `police_verifier`, `police_auditor`; same list for FDA (`fda_field_staff`, `fda_team_lead`, ...).
  - Registry records: create / list mine / pending / approve / reject / search.
  - Messaging rules: `_can_message`, recipient list, send, list.
  - Organization overview (`get_organization_overview`) and dashboard modules (`get_dashboard`).
  - Driver/vehicle check (`check_vehicle_and_driver`).
  - AI insights (`get_ai_insight`, `_build_ai_context`, `_get_ai_config`, AI settings).
  - Assistant (`assistant_reply`) — read-only, rate limited (30/hour/user), builds a safe aggregate context.
  - Location (`update_location`, `get_map_data`) — stores `latitude`, `longitude`, `location_updated_at` on `staff_profiles`.
  - Migrations run at startup (adds `division`, `initiated_by`, `latitude`, `longitude`, `location_updated_at`).
- `ai_service.py` — server-side FreeLLMAPI helper.
  - `generate_insight(...)` — advisory summaries; local fallback when FreeLLMAPI is not configured.
  - `generate_assistant(...)` — read-only guide; strict system prompt; local fallback.
  - API key stays on the server; never sent to the browser.
- `setup_local_accounts.py` — creates one real account per role in both agencies.
  - Writes credentials to gitignored `local-accounts.txt`.
- `tests/test_backend.py` — backend tests (registry approval, no auto-role, messaging hierarchy, etc.).

### Frontend (vanilla HTML/CSS/JS, no build)
- `index.html` — single page with views:
  - `view-home` (public landing)
  - `view-police` (Police tools: search, scanner, driver check, submit observation)
  - `view-fda` (FDA tools: product search, scanner, report concern)
  - `view-registry` (**Dashboard**: hero, KPI cards, quick action tiles, Needs Action tasks, Assistant chat, pending records, org overview, AI insights, AI config, live map, create record, my submissions)
  - `view-head-office` (Team & access: cases, staff roster, access requests, invite, audit)
  - `view-messages` (staff messaging)
  - `view-access` (Account / sign in / governance)
  - Inline SVG icon sprite (`#i-home`, `#i-shield`, `#i-pill`, `#i-grid`, `#i-users`, `#i-chat`, `#i-user`, `#i-plus`, `#i-check`, `#i-pin`, `#i-chart`, `#i-bot`, `#i-folder`, `#i-clipboard`, `#i-usercheck`).
- `app.js` — all frontend logic.
  - Navigation (`canAccessView`, `changeView`).
  - Role helpers (`isDepartmentStaff`, `isHeadUser`, `isReviewer`, `canCreateRecords`, `canApproveRecords`, `canViewAllUsers`).
  - `renderDashboardVisuals(dashboard)` — builds hero, KPI cards (with skeleton + count-up), quick action tiles.
  - `loadTasks()` — Needs Action cards.
  - `loadMap()` — draws real Ghana regions from `window.GHANA_MAP`, heat colors, labels, markers, legend, hover tooltip.
  - `shareLocation()` — geolocation share (called after login and session restore).
  - `runAssistant(event)` — assistant chat calling `POST /api/ai/assist`.
  - Also: auth, registry, dashboard, overview, messaging, AI insights/config, scanner.
- `styles.css` — base styles plus a newer layer appended at the end (dashboard hero, KPI cards, action tiles, icon system, skeleton loaders, map legend/tooltip, animations).
- `ghana-map.js` — real Ghana ADM1 region paths (generated from geoBoundaries GeoJSON). Exposes `window.GHANA_MAP = { bbox, width, height, regions:[{name, d, rings, centroid}] }`.
- `sw.js` — service worker. **Cache name is `ved-id-v22`**. Uses cache-first for assets. Bump this name whenever you change `app.js`, `styles.css`, `index.html`, or `ghana-map.js`, or the browser serves old files. CORE_ASSETS includes `/ghana-map.js`.
- `manifest.json`, `icon.svg`, `assets/` — PWA and images.

### AI / FreeLLMAPI
- FreeLLMAPI router runs locally at `127.0.0.1:3001` and is OpenAI-compatible.
- Key is stored in DB `app_settings` (`freellmapi_base_url`, `freellmapi_api_key`, `freellmapi_model`) via the head-only AI Config panel (`POST /api/settings/ai`).
- Falls back to env vars `FREELLMAPI_BASE_URL`, `FREELLMAPI_API_KEY`, `FREELLMAPI_MODEL`.
- Endpoints: `POST /api/ai/insights` (insight types: `fda_product_compliance`, `police_alert_summary`, `head_deployment_heatmap`, `head_staffing_summary`), `POST /api/ai/assist` (question).

---

## 3. What the owner still wants (what is LEFT)

These are the gaps to close. Prioritise in this order.

### A. Visual dashboard quality (highest priority)
- The dashboard top (hero, KPI cards, action tiles) is now visual with SVG icons.
- **But the lower part is still a long list of panels with forms and text.** The owner hates this.
- Wanted:
  - Turn the whole dashboard into a compact, icon-led, card-based workspace.
  - Less reading, more visual scanning.
  - Move long forms (create record, AI config, etc.) into collapsible drawers/modals opened by a tile.
  - Use tabs or segmented views for Overview / Records / AI / Map.
  - Add richer motion (one shared easing, stagger groups, no long loops), follow `prefers-reduced-motion`.
  - Keep it aesthetically premium: calm chrome, one accent color (green) + gold for alerts, 1px borders, generous spacing, tabular numbers.
- Apply the **same visual language to every view**: `view-police`, `view-fda`, `view-head-office`, `view-messages`, `view-access`. They still use the older panel style.

### B. Map enhancements (mostly done)
- The map is real Ghana regions (16) from geoBoundaries.
- Ranked region list by officer count is done (with reports/scans/not-found columns).
- Layer toggles (officers/reports/scans) and stats panel done.
- Still possible:
  - Zoom/pan.
  - Click a region to filter.
  - Keyboard-accessible tooltip (currently hover only).
  - Region labels on small screens.

### C. Other views need the visual treatment
- `view-police`, `view-fda`: form-heavy. Make search/scan the hero; move explanatory text into small hints.
- `view-head-office`: staff roster is a long list. Make it scannable cards/table with avatars and action buttons.
- `view-messages`: chat-like bubbles, earlier messages, unread badges.
- `view-access` (Account): the governance text is long. Make it compact and visual.

### D. Bug / polish checklist
- `#dashRoleChip` uses `iconSvg` inside a flex chip — verify alignment.
- The old `updateRoleSummary` references removed elements; it early-returns. Can delete it and any dead CSS.
- `role_details`/module list panel is hidden; decide whether to delete or turn into real content.
- Task cards currently only show pending records and access requests. Add more actionable tasks (e.g., "share your location", "complete your profile").
- Verify every role login (14 accounts) still lands correctly and shows the right dashboard:
  - field staff -> Tools view
  - heads / verifiers / auditors -> Dashboard
- Run `python3 -m unittest discover -s tests` and `node --check app.js` after every change.

### E. Hosting (later)
- Render free plan wipes the SQLite DB on restart and has no shell. Use a VPS (`deploy/vps-setup.sh`, `deploy/Caddyfile`) or a Render plan with a persistent disk + `VEDID_DB_PATH`.

---

## 4. Security rules (do not break these)
- The AI assistant is **read-only**. It must never edit the DB, files, or settings.
- Do not send the FreeLLMAPI key to the browser.
- `assistant_reply` sends only aggregated safe context (role, agency, modules, counts). Never raw tables, files, or personal data.
- Keep the strict system prompts in `ai_service.py` (`SYSTEM_PROMPT`, `ASSISTANT_SYSTEM_PROMPT`).
- Keep rate limits on assistant, AI insights, register, login, messaging.
- Keep CSRF checks (`_require_csrf`) on POST routes.
- Location: only staff can share; only heads/supervisors/verifiers/auditors can view the map (`get_map_data` gating).
- Search results and registry show only approved records.

---

## 5. How to run and test

```bash
cd lab/VED-ID
python3 server.py                # serves http://127.0.0.1:8766
```

Fast checks:
```bash
python3 -m py_compile server.py auth_store.py ai_service.py
node --check app.js
python3 -m unittest discover -s tests     # 13 tests, currently OK
```

Create accounts (if DB is fresh):
```bash
python3 setup_local_accounts.py
cat local-accounts.txt
```

**Important when testing UI in a browser:** the service worker caches old files.
After any frontend change:
1. Bump the cache name in `sw.js` (e.g. `ved-id-v22` -> `ved-id-v23`), and
2. Hard refresh / unregister the service worker / clear site data, or use Incognito.

Accounts live in `local-accounts.txt` (gitignored). Head accounts:
- `department.head@police.vedid.local`
- `department.head@fda.vedid.local`
(Password list is in `local-accounts.txt`.)

---

## 6. Files to read first (in order)
1. `HANDOFF.md` (this file)
2. `README.md` (original overview, partially older)
3. `auth_store.py` — roles, permissions, registry, messaging, AI, map data
4. `server.py` — routes
5. `ai_service.py` — AI prompts and calls
6. `index.html` — views and markup
7. `app.js` — all frontend logic
8. `styles.css` — styles (newer visual layer is appended at the bottom)
9. `ghana-map.js` — map paths (do not hand-edit; regenerate if needed)
10. `tests/test_backend.py`

---

## 6.5 Latest changes (Dec 28, 2026)
- Dashboard body: hero, KPIs, action tiles, then a 2-column "Needs action + Assistant" row, then a full-width live map. Long forms open in a slide-in drawer.
- Create-record form fields render in a 2-column grid inside the drawer.
- Real Ghana heat map: 16 regions, heat colors, markers, legend, hover tooltip, and a ranked region list by officer count.
- Map is now a command view: officers, reports, and scans as toggleable layers; stats (officers located, regions covered, regions with 0 officers, reports, scans, scans not found); each region row shows officers · reports · scans · not found.
- Backend stores location on reports and registry records and logs every plate/product scan with the scanner's location and found/not-found result.
- Team & access view restyled: icons, circular initials avatars, compact deployment form, tooltips.
- Police tools, FDA tools, Messages views restyled with icons and icon empty-states.
- Shortened text across views; forms compacted to 2 columns.
- Service worker cache current: `ved-id-v31`.
- Verified in headless Chromium sessions (dashboard, team & access, police tools, map).

## 7. Design direction for the next AI (summary)
- One accent color: green `#123b32` family. Gold `#d3a949` only for attention/alerts.
- Calm chrome, white cards, 1px borders, soft shadows.
- Inline SVG icons, 1.5–1.8px stroke, 16–22px size.
- Motion: 120–200ms hover, 250–350ms panel/drawer, ease-out; respect reduced-motion; no infinite loops except a live indicator.
- Hierarchy: one headline number per screen, KPIs up top, actions next, detail last.
- Fewer words. Use labels, icons, chips, and short hints. Never long paragraphs on a dashboard.
- Every view must be reachable from the dashboard via a big visual tile.

If something in this file disagrees with the code, trust the code and update this file.
