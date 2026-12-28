"""Create real local test accounts for every role in both agencies.

Run with:  python setup_local_accounts.py
Credentials are written to local-accounts.txt in this folder (gitignored).
Delete that file and the database when you are done testing.
"""

import datetime
import os
import secrets
import string
from pathlib import Path

from auth_store import AuthStore
from server import default_database_path

DB_PATH = os.environ.get("VEDID_DB_PATH", str(default_database_path()))
store = AuthStore(DB_PATH)

POLICE_ROLES = [
    ("field_officer", "Police Field Officer"),
    ("team_lead", "Police Team Lead"),
    ("supervisor", "Police Supervisor"),
    ("regional_supervisor", "Police Regional Supervisor"),
    ("department_head", "Police Department Head"),
    ("verifier", "Police Verifier"),
    ("auditor", "Police Auditor"),
]

FDA_ROLES = [
    ("field_staff", "FDA Field Staff"),
    ("team_lead", "FDA Team Lead"),
    ("supervisor", "FDA Supervisor"),
    ("regional_supervisor", "FDA Regional Supervisor"),
    ("department_head", "FDA Department Head"),
    ("verifier", "FDA Verifier"),
    ("auditor", "FDA Auditor"),
]


def make_password() -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%"
    return "".join(secrets.choice(alphabet) for _ in range(16))


def make_email(role: str, agency: str) -> str:
    return f"{role.replace('_', '.')}@{agency}.vedid.local"


lines = ["VED-ID local test accounts", "Generated: " + datetime.datetime.now().isoformat(), ""]
lines.append(f"Database: {DB_PATH}")
lines.append("")

counter = 0
for agency, roles, division in (("police", POLICE_ROLES, "police"), ("fda", FDA_ROLES, "fda")):
    lines.append(f"=== {agency.upper()} ===")
    for role_key, label in roles:
        counter += 1
        email = make_email(role_key, agency)
        password = make_password()
        display = label
        try:
            store.register(email, display, password, division, f"10.0.0.{counter}")
        except Exception as exc:  # noqa: BLE001
            print(f"register failed for {email}: {exc}")
            continue
        try:
            store.grant_reviewer(email, agency, role_key)
        except Exception as exc:  # noqa: BLE001
            print(f"provision failed for {email}: {exc}")
            continue
        lines.append(f"{label}")
        lines.append(f"  email:    {email}")
        lines.append(f"  password: {password}")
        lines.append(f"  division: {division}  (sign in via the {agency.upper()} form)")
        lines.append("")
    lines.append("")

output = "\n".join(lines)
Path("local-accounts.txt").write_text(output, encoding="utf-8")
print(output)
print("Credentials written to local-accounts.txt (gitignored).")