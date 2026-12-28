# VED-ID

**Verify. Protect. Inform.** A Ghana-focused full-stack platform with separate Police and FDA divisions. It provides secure accounts, role-based dashboards, a staff registry with approval, chain-of-command messaging, and an organization overview for department heads.

## Run the application

On Windows, double-click `start.bat`, or run `python server.py` from this folder. Open <http://127.0.0.1:8766>. Python 3.10+ is recommended; the app uses only the Python standard library.

Account and workflow data are stored in SQLite outside the static web root at `%LOCALAPPDATA%\VED-ID\vedid.sqlite3` on Windows. Set `VEDID_DB_PATH` to choose another private path. Do not put the database under the served folder.

## Host on a VPS (recommended for real use)

A small VPS keeps data between restarts and can run FreeLLMAPI on the same machine.

1. Rent a small VPS (Ubuntu 22.04 or 24.04).
2. Point your domain at the VPS IP.
3. Copy `deploy/vps-setup.sh` to the VPS and run it as root.
4. Edit `/etc/ved-id.env` to set `VEDID_PUBLIC_ORIGIN`, `FREELLMAPI_API_KEY`, and your domain.
5. Copy `deploy/Caddyfile` to `/etc/caddy/Caddyfile`, replace `YOUR_DOMAIN_HERE`, and run `systemctl reload caddy`.
6. Run FreeLLMAPI on the same machine so AI works without a tunnel.

Provision real accounts with the operator command after the first start.

## Host on Render

`render.yaml` defines a Python web service for [Render](https://render.com). It binds to Render's port on `0.0.0.0`, enables secure cookies, and trusts Render's public URL for origin checks.

1. Sign in at <https://dashboard.render.com> with GitHub.
2. Choose **New + → Blueprint** and select the `OLAg-shs/ved-id` repository.
3. Keep the free plan and click **Apply**. Later pushes to `main` deploy again automatically.

Set a private persistent `VEDID_DB_PATH` (for example `/var/data/vedid.sqlite3`) on a host with persistent storage so data survives restarts and deploys. On a free instance the database resets on restart; use the operator provisioning command after each fresh deploy.

## Division-specific access

1. The homepage provides separate **Police sign in / Create Police account** and **FDA sign in / Create FDA account** paths.
2. Accounts belong to the chosen division. An account in one division cannot sign in through the other division's form.
3. A new account is always public. It never receives a staff role automatically.
4. A Police account that needs staff tools submits an access request. A Police verifier marks membership verified; a different Police head approves it. Only then does the account receive the staff role.
5. FDA staff access follows the same two-step verification and approval flow.
6. Operator provisioning is done locally after a person has registered and their authority has been confirmed outside the system:

```powershell
python server.py provision-reviewer --email verifier@example.org --agency police --position verifier
python server.py provision-reviewer --email head@example.org --agency police --position head
python server.py provision-reviewer --email fda-verifier@example.org --agency fda --position verifier
python server.py provision-reviewer --email fda-head@example.org --agency fda --position head
```

Only an authorized operator with database access should run this command. Provision real agency accounts only after their authority is confirmed.

## Role hierarchy and least privilege

Higher roles inherit the permissions of lower roles in their chain. Each role sees a dashboard with only the modules its permissions allow.

### Police roles (lowest to highest)

1. `police_field_officer` (alias: `police_staff`) — vehicle lookup, submit observations, view own reports, search the registry, create registry records.
2. `police_team_lead` (inherits field officer) — adds team report view and team deployment updates.
3. `police_supervisor` (inherits team lead and field officer) — adds regional report view.
4. `police_regional_supervisor` (inherits supervisor, team lead, field officer) — adds regional staff management.
5. `police_department_head` (inherits all below) — department management, staff directory, invitations, removal, access approval, audit, registry approval, and the organization overview.
6. `police_verifier` (independent) — verifies access requests and approves registry records.
7. `police_auditor` (independent) — audit and read-only review views.

### FDA roles (lowest to highest)

1. `fda_field_staff` (alias: `fda_staff`) — product lookup, submit product concerns, view own concerns, search the registry, create registry records.
2. `fda_team_lead` (inherits field staff) — adds team concern view and team deployment updates.
3. `fda_supervisor` (inherits team lead and field staff) — adds regional concern view.
4. `fda_regional_supervisor` (inherits supervisor, team lead, field staff) — adds regional staff management.
5. `fda_department_head` (inherits all below) — department management, staff directory, invitations, removal, access approval, audit, registry approval, and the organization overview.
6. `fda_verifier` (independent) — verifies access requests and approves registry records.
7. `fda_auditor` (independent) — audit and read-only review views.

## Registry workflow

Field staff create vehicle, person, and product records from the **Registry** view. Each new record starts as `pending` and does not appear in search. A verifier or department head reviews pending records and approves or rejects them. Approved records become searchable. Every user can see their own submissions and their review status.

## Vehicle and driver checks

Police staff can run a **Driver & vehicle check** from the Police view. They scan or type a plate and, optionally, the driver licence presented. The system compares them against approved registry records and shows whether the presented licence matches the registered owner. It also shows any recorded caution or offence on the vehicle or person record.

- Manual entry works when the camera or network is poor.
- Scanning uses the device camera and reads QR codes and barcodes only. It does not read printed plate text.
- After a scan, the app asks the officer to confirm the scanned value before searching.
- A mismatch or recorded alert is a prompt for further checks, not proof of guilt. VED-ID is not an official Police, DVLA, or criminal database.

## Chain-of-command messaging

Approved staff can message colleagues in their division. A user can message roles at their own level or below, and can message their direct superior (the next level up). Skipping levels is blocked, so requests travel through the chain. Cross-division messages are limited to department heads. Verifiers and auditors can contact any staff member in their division.

## Organization overview

Department heads get an **Organization overview** in the Registry view. It shows total accounts, Police and FDA account counts, role breakdown, pending registry records, pending access requests, and a heat map of staff by deployment label.

## AI insights (optional)

Department staff can generate advisory AI summaries from the **Registry** view. The AI never receives user-typed prompts; it summarizes approved registry and staffing data that the server selects based on the chosen insight type and the user's role.

Supported insight types:

- **FDA product compliance summary** (FDA staff) — expired products, products expiring within 30 days, and products missing a registration number.
- **Police alert and caution summary** (Police staff) — recorded cautions and offences on approved vehicle and person records.
- **Department deployment heat map** (department heads) — narrative summary of the staff deployment heat map.
- **Department staffing summary** (department heads) — account and role counts plus pending work.

The AI is provided by a FreeLLMAPI server (OpenAI-compatible). Configure it with environment variables, or (department heads only) from the **AI configuration** panel in the Registry view. Environment variables take precedence when set. The key is stored on the server and never reaches the browser:

```powershell
$env:FREELLMAPI_BASE_URL = "http://127.0.0.1:3001/v1"
$env:FREELLMAPI_API_KEY = "freellmapi-..."
$env:FREELLMAPI_MODEL = "auto"
```

If these are not set, the insight endpoint still works: it returns the underlying statistics plus a basic local summary marked `local-summary`. Set the env vars for full AI. AI output is advisory only and is not an official record or finding.

## Security notes

- Passwords are stored as PBKDF2-HMAC-SHA256 hashes.
- Sessions use an HttpOnly, SameSite=Strict cookie plus a separate CSRF token.
- Origin checks protect mutations.
- Login and registration are rate-limited.
- All permissions are enforced on the server.
- AI requests are role-gated, rate-limited, and built only from server-side data. User input is limited to an allowlisted insight type; no free-text prompt reaches the model. The FreeLLMAPI key stays on the server.
- The built-in HTTP server is for small single-instance use. Put it behind an HTTPS reverse proxy for multi-user access and set `VEDID_COOKIE_SECURE=1` and `VEDID_PUBLIC_ORIGIN=https://your-domain.example`.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The tests cover password storage, sessions, rate limits, division isolation, CSRF/origin checks, server-side feature gates, two-person access approval, database-backed reporting, report privacy, registry approval, chain-of-command messaging, and audit logging.
