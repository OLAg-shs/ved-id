# VED-ID

**Verify. Protect. Inform.** A Ghana-focused, full-stack concept platform with separate Police and FDA divisions.

## Run the application

On Windows, double-click `start.bat`, or run `python server.py` from this folder. Open <http://127.0.0.1:8766>. Python 3.10+ is recommended; the app uses only the Python standard library. The server binds to loopback by default and is not exposed to the internet.

Account and workflow data are persisted in SQLite outside the static web root at `%LOCALAPPDATA%\VED-ID\vedid.sqlite3` on Windows. Set `VEDID_DB_PATH` to choose another private path. Do not put the database under this project’s served folder.

## Host a free demo online (Render)

This repo includes `render.yaml` for a free [Render](https://render.com) web service. It binds to Render’s port on `0.0.0.0`, enables secure cookies, and trusts Render’s public URL for origin checks.

1. Sign in at <https://dashboard.render.com> with GitHub.
2. Choose **New + → Blueprint** and select the `OLAg-shs/ved-id` repository. Allow Render to access the private repo if asked.
3. Keep the free plan and click **Apply**. Render builds and starts the app at `https://ved-id.onrender.com` (or the name Render shows). Later pushes to `main` deploy again automatically.

Free Render limits: the service sleeps after inactivity (the first request is slow), it can restart at any time, and **the SQLite database resets on restart or deploy**. Accounts, reports and messages are therefore temporary. Free services also have no shell, so `render.yaml` pre-lists four fictional demo reviewer emails that receive reviewer roles when they register:

- `police-verifier@ved-id.example` — Police verifier
- `police-head@ved-id.example` — Police head
- `fda-verifier@ved-id.example` — FDA verifier
- `fda-head@ved-id.example` — FDA head

Register those exact emails with your own demo passwords to test both approval steps and head-only features. Anyone who registers a listed email gets that role, because the prototype has no email verification. Change or remove `VEDID_BOOTSTRAP_REVIEWERS` before any non-demo use. Do not enter real personal data on the public demo.

For permanent data, use a paid Render persistent disk (mount at `/var/data`, set `VEDID_DB_PATH=/var/data/vedid.sqlite3`) or another host with persistent storage. To use the normal operator command instead of the bootstrap list, keep `VEDID_BOOTSTRAP_REVIEWERS` unset and run `python server.py provision-reviewer ...` as described below.

## Division-specific access

1. The homepage provides separate **Police sign in / Create Police account** and **FDA sign in / Create FDA account** paths.
2. Accounts belong to the chosen division; an account in one division cannot sign in through the other division’s form.
3. FDA accounts can use the public product demo and submit product concerns. Each user sees their own concerns; provisioned FDA reviewers can view and update the department queue.
4. A Police account created through self-registration has **no Police tools**. The account holder submits a staff-access request; a provisioned Police verifier marks membership verified; a different Police head must approve it. Server-side checks enforce both steps. Only then can that account access the Police workspace and submit fictional vehicle observations.
5. FDA staff access follows the same separate verifier and department-head approval flow.

Reviewer accounts must be established locally by the system operator after those people have independently registered and their identities and authority have been confirmed outside this prototype. Stop the server, then run one command for each authorized reviewer:

```powershell
python server.py provision-reviewer --email verifier@example.org --agency police --position verifier
python server.py provision-reviewer --email head@example.org --agency police --position head
python server.py provision-reviewer --email fda-verifier@example.org --agency fda --position verifier
python server.py provision-reviewer --email fda-head@example.org --agency fda --position head
```

These are example email addresses only. The command grants significant review authority and must only be run by an authorized operator with access to the machine and database. Do not provision demo accounts as actual agency staff.

On a host without shell access, the operator can instead set `VEDID_BOOTSTRAP_REVIEWERS` to a comma-separated list of `email:agency:position` entries (for example `head@example.org:police:head`). A public account that registers with one of those emails receives that reviewer role immediately. Only use fictional demo emails with this variable; anyone who registers a listed email gets the role because email ownership is not verified.

## Role hierarchy and least privilege

VED-ID defines a role hierarchy for each division. Higher roles inherit every permission of the roles below them, so a regional supervisor can do everything a supervisor and team lead can do.

### Police roles (lowest to highest)

1. `police_field_officer` (alias: `police_staff`) — vehicle lookup, submit observations, view own reports.
2. `police_team_lead` (inherits field officer) — adds team report view and team deployment updates.
3. `police_supervisor` (inherits team lead and field officer) — adds regional report view.
4. `police_regional_supervisor` (inherits supervisor, team lead, field officer) — adds regional staff management.
5. `police_department_head` (inherits regional supervisor, supervisor, team lead, field officer) — all department management: staff directory, deployment, staff invitations, removal, access approval, report status updates, audit views.
6. `police_verifier` (independent) — verifies access requests only.
7. `police_auditor` (independent) — audit and report views only.

### FDA roles (lowest to highest)

1. `fda_field_staff` (alias: `fda_staff`) — product lookup, submit product concerns, view own concerns.
2. `fda_team_lead` (inherits field staff) — adds team concern view and team deployment updates.
3. `fda_supervisor` (inherits team lead and field staff) — adds regional concern view.
4. `fda_regional_supervisor` (inherits supervisor, team lead, field staff) — adds regional staff management.
5. `fda_department_head` (inherits regional supervisor, supervisor, team lead, field staff) — all department management.
6. `fda_verifier` (independent) — verifies access requests only.
7. `fda_auditor` (independent) — audit and concern views only.

### Enforcement

- Server-side permission checks use `role_has_permission(role, permission)` in `auth_store.py`.
- The backend rejects any request that lacks the required permission, even if the browser hides the UI element.
- Legacy role names (`police_staff`, `police_head`, `fda_staff`, `fda_head`) still work via aliases.
- The frontend mirrors the same hierarchy for showing or hiding pages.

## Working backend functions

- Account registration, division-specific login, 12-hour server-side sessions, and logout.
- PBKDF2-HMAC-SHA256 password hashes, HTTP-only `SameSite=Strict` session cookies, CSRF token checks, same-origin mutation checks, and persistent IP/account rate limits.
- Role-gated API endpoints: product tools require an FDA-division session; vehicle tools require approved Police roles. Hiding a page in the browser is not the security boundary—the server checks every protected API request.
- Database-backed Police and FDA staff-access requests with separate verifier and department-head actions. The final approver cannot be the verifier.
- Database-backed product concern submissions, optional resized JPEG photo storage, per-user report visibility, reviewer queues, status changes, and status audit events.
- Database-backed Police observations, visible only to the submitting approved officer and authorized Police reviewers. Submissions are restricted to fictional sample vehicles.
- Division-head workspaces with an active staff directory, demo-only deployment labels, staff invitations that retain the separate verifier/head approval flow, session revocation when staff access is removed, and an append-only staff-management activity log.
- Staff-only messaging within a division; cross-division messages are limited to Police-head/FDA-head accounts. Messages and report histories are scoped to their participants/authorized department accounts.
- Responsive homepage with a high-resolution, openly licensed photo of President John Dramani Mahama, separate division entry cards, mobile layouts, QR/barcode scanning where supported, and manual plate-entry fallbacks. Camera-based license-plate OCR is not implemented.
- Fictional vehicle sample records are stored in the `demo_vehicles` table in the local SQLite database. Plate and demo-ID lookups ignore spaces, dashes, and letter case; they are not real-world vehicle checks.

The account password is never stored in plaintext. The SQLite database is not encrypted at rest by this prototype. The current build does not provide email verification, password reset, MFA, account deletion, backup, or a full production audit/retention program.

## Sample records and official integrations

All vehicle and product lookup entries are invented demonstrations. Try vehicle samples `GR 4821-24`, `GT 5190-24`, `VED-CAR-042`, and `VED-CAR-051`; product samples `VED-FOOD-001`, `VED-COS-002`, and `VED-DRUG-003`. A missing match says nothing about a real vehicle or product.

Reports are stored in the database for users and reviewer accounts on **this VED-ID installation**. They are not delivered to Ghana Police Service, DVLA, FDA, a company, or any government system. There is no live vehicle registry, FDA product registry, identity provider, sanctions service, email provider, or government API connected. Do not enter real incident details, identity numbers, confidential material, or sensitive personal information.

The division-card photos and homepage hero image are stored locally and cached for offline viewing. The Police image is a Government of Ghana photo credited via [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:All-Women_Militarized_Police_Unit_of_the_Ghana_Police_Service.JPG) (public domain); the FDA banner is from the [Ghana FDA official website](https://fdaghana.gov.gh/). The full-height hero uses a 1,920-pixel version of a 2016 campaign photo depicting John Mahama with his arm raised among supporters. It was released as CC0 by Moving-ghana via [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:Joseph_Yieleh_Chireh_campaigning_with_John_Mahama_in_2016.jpg). VED-ID is an independent concept and is not affiliated with or endorsed by the Government of Ghana.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The tests cover password storage, sessions, rate limits, division isolation, CSRF/origin checks, server-side feature gates, two-person access approval, database-backed reporting, report privacy, and report status auditing.

## Public deployment is not enabled by default

For multi-user testing on one host, place this application behind an HTTPS reverse proxy. Configure `VEDID_COOKIE_SECURE=1`, `VEDID_PUBLIC_ORIGIN=https://your-domain.example`, a private persistent `VEDID_DB_PATH`, firewall rules, backups, and monitoring. Keep the application server on a private interface; do not expose its built-in HTTP server directly to the internet. This SQLite deployment is for a small single-instance prototype, not a high-availability production system.

Before any real Police, FDA, vehicle, identity, or product data is used, obtain written agency authorization and legal/privacy review; confirm official reporting structures and data-sharing authority; use a managed identity service with verified email and MFA; migrate to a supported production database; add account recovery, encryption/key management, retention/deletion, incident response, and independent security testing; and have the agencies approve the final workflow. The current login and reviewer configuration are a working prototype, not a government identity or recruitment-verification service.
