from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator


PBKDF2_ITERATIONS = 600_000
SESSION_HOURS = 12
EMAIL_PATTERN = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,63}$")
AGENCIES = {"police", "fda"}

# Role hierarchy: higher roles inherit permissions from lower roles in their chain.
# Each role maps to the list of roles it directly inherits from.
ROLE_HIERARCHY = {
    # Police roles (lowest to highest privilege)
    "police_field_officer": [],
    "police_team_lead": ["police_field_officer"],
    "police_supervisor": ["police_team_lead", "police_field_officer"],
    "police_regional_supervisor": ["police_supervisor", "police_team_lead", "police_field_officer"],
    "police_department_head": ["police_regional_supervisor", "police_supervisor", "police_team_lead", "police_field_officer"],
    "police_verifier": [],
    "police_auditor": [],
    # FDA roles (lowest to highest privilege)
    "fda_field_staff": [],
    "fda_team_lead": ["fda_field_staff"],
    "fda_supervisor": ["fda_team_lead", "fda_field_staff"],
    "fda_regional_supervisor": ["fda_supervisor", "fda_team_lead", "fda_field_staff"],
    "fda_department_head": ["fda_regional_supervisor", "fda_supervisor", "fda_team_lead", "fda_field_staff"],
    "fda_verifier": [],
    "fda_auditor": [],
}

# Legacy role aliases for backward compatibility
ROLE_ALIASES = {
    "police_staff": "police_field_officer",
    "police_head": "police_department_head",
    "fda_staff": "fda_field_staff",
    "fda_head": "fda_department_head",
}

# Permission definitions: each role has a set of permissions
ROLE_PERMISSIONS = {
    "public": {"view_public_products", "submit_product_concern"},
    "police_field_officer": {"view_vehicles", "submit_observation", "view_own_reports"},
    "police_team_lead": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment"},
    "police_supervisor": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_regional_reports"},
    "police_regional_supervisor": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_regional_reports", "manage_regional_staff"},
    "police_department_head": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_regional_reports", "manage_regional_staff", "manage_department", "invite_staff", "remove_staff", "approve_access", "update_report_status", "view_audit", "view_staff_directory"},
    "police_verifier": {"verify_membership", "view_access_requests", "reject_access"},
    "police_auditor": {"view_audit", "view_reports", "view_staff_directory", "view_access_requests"},
    "fda_field_staff": {"view_products", "submit_product_concern", "view_own_concerns"},
    "fda_team_lead": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment"},
    "fda_supervisor": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_regional_concerns"},
    "fda_regional_supervisor": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_regional_concerns", "manage_regional_staff"},
    "fda_department_head": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_regional_concerns", "manage_regional_staff", "manage_department", "invite_staff", "remove_staff", "approve_access", "update_report_status", "view_audit", "view_staff_directory"},
    "fda_verifier": {"verify_membership", "view_access_requests", "reject_access"},
    "fda_auditor": {"view_audit", "view_concerns", "view_staff_directory", "view_access_requests"},
}



def normalize_role(role: str) -> str:
    """Resolve legacy role aliases to their canonical form."""
    return ROLE_ALIASES.get(role, role)


def role_has_permission(role: str, permission: str) -> bool:
    """Check if a role has a specific permission, considering inheritance."""
    canonical = normalize_role(role)
    if canonical in ROLE_PERMISSIONS and permission in ROLE_PERMISSIONS[canonical]:
        return True
    # Check inherited permissions
    for inherited in ROLE_HIERARCHY.get(canonical, []):
        if role_has_permission(inherited, permission):
            return True
    return False


def role_inherits_from(role: str, base_role: str) -> bool:
    """Check if a role inherits from (or equals) a base role."""
    canonical = normalize_role(role)
    base_canonical = normalize_role(base_role)
    if canonical == base_canonical:
        return True
    for inherited in ROLE_HIERARCHY.get(canonical, []):
        if role_inherits_from(inherited, base_canonical):
            return True
    return False


def get_staff_role_names(agency: str) -> list[str]:
    """Return all valid role names for an agency (legacy and canonical)."""
    return [
        f"{agency}_staff",
        f"{agency}_verifier",
        f"{agency}_head",
        f"{agency}_field_officer",
        f"{agency}_team_lead",
        f"{agency}_supervisor",
        f"{agency}_regional_supervisor",
        f"{agency}_department_head",
    ]


def get_head_role_names(agency: str) -> list[str]:
    """Return all department head role names for an agency."""
    return [f"{agency}_department_head", f"{agency}_head"]


def is_head_role(role: str) -> bool:
    """Check if a role is a department head role (legacy or canonical)."""
    return normalize_role(role) in {
        "police_department_head",
        "fda_department_head",
    }


def get_role_level(role: str) -> int:
    """Return a numeric privilege level for a role (higher = more privilege)."""
    canonical = normalize_role(role)
    levels = {
        "public": 0,
        "police_field_officer": 1,
        "police_team_lead": 2,
        "police_supervisor": 3,
        "police_regional_supervisor": 4,
        "police_department_head": 5,
        "police_verifier": 3,
        "police_auditor": 2,
        "fda_field_staff": 1,
        "fda_team_lead": 2,
        "fda_supervisor": 3,
        "fda_regional_supervisor": 4,
        "fda_department_head": 5,
        "fda_verifier": 3,
        "fda_auditor": 2,
    }
    return levels.get(canonical, 0)


class AuthError(Exception):
    def __init__(self, message: str, status: int = 400, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_time(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


class AuthStore:
    def __init__(self, database_path: str | Path, iterations: int = PBKDF2_ITERATIONS):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.iterations = iterations
        self._initialize()
        self._dummy_password_hash = self._hash_password("dummy password for timing")

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    @contextmanager
    def _reader(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._reader() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'public',
                    agency TEXT,
                    division TEXT NOT NULL DEFAULT 'fda',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    csrf_token TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
                CREATE TABLE IF NOT EXISTS access_requests (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    initiated_by TEXT REFERENCES users(id),
                    agency TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verifier_id TEXT REFERENCES users(id),
                    head_id TEXT REFERENCES users(id),
                    decision_note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS access_requests_agency_status
                    ON access_requests(agency, status, created_at);
                CREATE UNIQUE INDEX IF NOT EXISTS one_open_request_per_user_agency
                    ON access_requests(user_id, agency)
                    WHERE status IN ('pending_verification', 'verified');
                CREATE TABLE IF NOT EXISTS rate_limits (
                    bucket TEXT NOT NULL,
                    subject_hash TEXT NOT NULL,
                    window_start REAL NOT NULL,
                    attempts INTEGER NOT NULL,
                    PRIMARY KEY(bucket, subject_hash)
                );
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    agency TEXT NOT NULL CHECK(agency IN ('police', 'fda')),
                    reporter_id TEXT NOT NULL REFERENCES users(id),
                    subject TEXT NOT NULL,
                    category TEXT NOT NULL,
                    details TEXT NOT NULL,
                    photo BLOB,
                    status TEXT NOT NULL DEFAULT 'submitted',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS reports_agency_created
                    ON reports(agency, created_at DESC);
                CREATE INDEX IF NOT EXISTS reports_reporter_created
                    ON reports(reporter_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS report_events (
                    id TEXT PRIMARY KEY,
                    report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                    actor_id TEXT NOT NULL REFERENCES users(id),
                    action TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS report_events_report_created
                    ON report_events(report_id, created_at);
                CREATE TABLE IF NOT EXISTS staff_profiles (
                    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    deployment TEXT NOT NULL DEFAULT '',
                    updated_by TEXT REFERENCES users(id),
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS staff_events (
                    id TEXT PRIMARY KEY,
                    agency TEXT NOT NULL CHECK(agency IN ('police', 'fda')),
                    actor_id TEXT NOT NULL REFERENCES users(id),
                    subject_user_id TEXT REFERENCES users(id),
                    action TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS staff_events_agency_created
                    ON staff_events(agency, created_at DESC);
                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    recipient_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS messages_sender_created
                    ON messages(sender_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS messages_recipient_created
                    ON messages(recipient_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS demo_vehicles (
                    plate TEXT PRIMARY KEY,
                    record_id TEXT NOT NULL UNIQUE,
                    make TEXT NOT NULL,
                    model TEXT NOT NULL,
                    year TEXT NOT NULL,
                    colour TEXT NOT NULL,
                    registration_status TEXT NOT NULL,
                    owner_ref TEXT NOT NULL,
                    registration_expiry TEXT NOT NULL,
                    alert TEXT NOT NULL
                );
                INSERT OR IGNORE INTO demo_vehicles
                    (plate, record_id, make, model, year, colour, registration_status,
                     owner_ref, registration_expiry, alert)
                VALUES
                    ('GR 4821-24', 'VED-CAR-042', 'Nubia Motors (fictional)',
                     'Aster 1.8 (demo)', '2021', 'Deep green',
                     'Registered in fictional demo dataset',
                     'Demo owner record #017 (fictional)', '2027-08-31',
                     'No demo alert returned. This is not a real-world clearance.'),
                    ('GT 5190-24', 'VED-CAR-051', 'Coastline Auto (fictional)',
                     'Harbour LX (demo)', '2020', 'Silver',
                     'Needs agency review (demo record only)',
                     'Demo owner record #028 (fictional)', '2026-03-30',
                     'Unverified demo report flag. A supervisor must check original sources.');
                """
            )
            user_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(users)").fetchall()
            }
            if "division" not in user_columns:
                connection.execute(
                    "ALTER TABLE users ADD COLUMN division TEXT NOT NULL DEFAULT 'fda'"
                )
            request_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(access_requests)").fetchall()
            }
            if "initiated_by" not in request_columns:
                connection.execute(
                    "ALTER TABLE access_requests ADD COLUMN initiated_by TEXT REFERENCES users(id)"
                )
        try:
            os.chmod(self.database_path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _normalize_email(email: object) -> str:
        if not isinstance(email, str):
            raise AuthError("Enter a valid email address.")
        normalized = email.strip().lower()
        if len(normalized) > 254 or not EMAIL_PATTERN.fullmatch(normalized):
            raise AuthError("Enter a valid email address.")
        return normalized

    @staticmethod
    def _hash_subject(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def _consume_rate_limit(
        self,
        connection: sqlite3.Connection,
        bucket: str,
        subject: str,
        limit: int,
        window_seconds: int,
    ) -> None:
        now = time.time()
        subject_hash = self._hash_subject(subject)
        row = connection.execute(
            "SELECT window_start, attempts FROM rate_limits WHERE bucket = ? AND subject_hash = ?",
            (bucket, subject_hash),
        ).fetchone()
        if row is None or now - row["window_start"] >= window_seconds:
            connection.execute(
                """
                INSERT INTO rate_limits(bucket, subject_hash, window_start, attempts)
                VALUES (?, ?, ?, 1)
                ON CONFLICT(bucket, subject_hash)
                DO UPDATE SET window_start = excluded.window_start, attempts = 1
                """,
                (bucket, subject_hash, now),
            )
            return
        if row["attempts"] >= limit:
            retry_after = max(1, int(window_seconds - (now - row["window_start"])))
            raise AuthError("Too many attempts. Please wait before trying again.", 429, retry_after)
        connection.execute(
            "UPDATE rate_limits SET attempts = attempts + 1 WHERE bucket = ? AND subject_hash = ?",
            (bucket, subject_hash),
        )

    def _hash_password(self, password: str) -> str:
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, self.iterations
        )
        return "pbkdf2_sha256${}${}${}".format(
            self.iterations,
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        )

    @staticmethod
    def _verify_password(password: str, encoded: str) -> bool:
        try:
            algorithm, rounds, salt_text, expected_text = encoded.split("$", 3)
            if algorithm != "pbkdf2_sha256":
                return False
            salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
            expected = base64.urlsafe_b64decode(expected_text.encode("ascii"))
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(rounds)
            )
        except (ValueError, UnicodeError):
            return False
        return hmac.compare_digest(actual, expected)

    @staticmethod
    def _public_user(row: sqlite3.Row) -> dict[str, object]:
        return {
            "id": row["id"],
            "email": row["email"],
            "display_name": row["display_name"],
            "role": row["role"],
            "agency": row["agency"],
            "division": row["division"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _new_session_values() -> tuple[str, str, str, str]:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        csrf_token = secrets.token_urlsafe(32)
        created_at = utc_now()
        expires_at = created_at + timedelta(hours=SESSION_HOURS)
        return raw_token, csrf_token, iso_time(created_at), iso_time(expires_at)

    def _insert_session(
        self, connection: sqlite3.Connection, user_id: str, old_token: str | None = None
    ) -> tuple[str, str]:
        if old_token:
            old_hash = hashlib.sha256(old_token.encode("ascii", "ignore")).hexdigest()
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (old_hash,))
        raw_token, csrf_token, created_at, expires_at = self._new_session_values()
        connection.execute(
            """
            INSERT INTO sessions(token_hash, user_id, csrf_token, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                hashlib.sha256(raw_token.encode("ascii")).hexdigest(),
                user_id,
                csrf_token,
                created_at,
                expires_at,
            ),
        )
        return raw_token, csrf_token

    @staticmethod
    def _bootstrap_reviewer(email: str) -> tuple[str, str] | None:
        """Return (agency, position) for emails pre-listed by the operator for hosted demos."""
        raw = os.environ.get("VEDID_BOOTSTRAP_REVIEWERS", "")
        for entry in raw.split(","):
            parts = [part.strip() for part in entry.split(":")]
            if len(parts) != 3:
                continue
            entry_email, agency, position = parts
            if (
                entry_email.lower() == email
                and agency in AGENCIES
                and position in {"verifier", "head"}
            ):
                return agency, position
        return None

    def register(
        self,
        email: object,
        display_name: object,
        password: object,
        division: object,
        remote_ip: str,
    ) -> tuple[dict[str, object], str, str]:
        normalized_email = self._normalize_email(email)
        if not isinstance(division, str) or division not in AGENCIES:
            raise AuthError("Choose the Police or FDA division.")
        if not isinstance(display_name, str):
            raise AuthError("Enter a display name.")
        name = " ".join(display_name.split())
        if not 2 <= len(name) <= 80:
            raise AuthError("Display name must be between 2 and 80 characters.")
        if not isinstance(password, str) or not 12 <= len(password) <= 128:
            raise AuthError("Password must be between 12 and 128 characters.")
        if password.strip() != password:
            raise AuthError("Password cannot start or end with whitespace.")
        user_id = secrets.token_urlsafe(18)
        created_at = iso_time(utc_now())
        with self._transaction() as connection:
            self._consume_rate_limit(connection, "register", remote_ip, 5, 3600)
        password_hash = self._hash_password(password)
        bootstrap = self._bootstrap_reviewer(normalized_email)
        if bootstrap is not None:
            agency, position = bootstrap
            role, assigned_agency, division = f"{agency}_{position}", agency, agency
        else:
            role, assigned_agency = "public", None
        with self._transaction() as connection:
            try:
                connection.execute(
                    """
                    INSERT INTO users(id, email, display_name, password_hash, role, agency, division, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        normalized_email,
                        name,
                        password_hash,
                        role,
                        assigned_agency,
                        division,
                        created_at,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise AuthError("That email address may already be registered.", 409) from exc
            user_row = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            raw_token, csrf_token = self._insert_session(connection, user_id)
        return self._public_user(user_row), raw_token, csrf_token

    def login(
        self,
        email: object,
        password: object,
        division: object,
        remote_ip: str,
        old_token: str | None = None,
    ) -> tuple[dict[str, object], str, str]:
        normalized_email = email.strip().lower() if isinstance(email, str) else ""
        if not isinstance(division, str) or division not in AGENCIES:
            division = ""
        if not isinstance(password, str):
            password = ""
        with self._transaction() as connection:
            self._consume_rate_limit(connection, "login_ip", remote_ip, 12, 900)
            if normalized_email:
                self._consume_rate_limit(connection, "login_email", normalized_email, 8, 900)
            row = connection.execute(
                "SELECT * FROM users WHERE email = ? AND division = ?",
                (normalized_email, division),
            ).fetchone()
        encoded_hash = row["password_hash"] if row else self._dummy_password_hash
        valid = self._verify_password(password, encoded_hash)
        if row is None or not valid:
            raise AuthError("Email or password is incorrect.", 401)
        with self._transaction() as connection:
            current = connection.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            if current is None:
                raise AuthError("Email or password is incorrect.", 401)
            raw_token, csrf_token = self._insert_session(connection, current["id"], old_token)
        return self._public_user(current), raw_token, csrf_token

    def get_session(self, raw_token: str | None) -> tuple[dict[str, object], str] | None:
        if not raw_token or len(raw_token) > 128:
            return None
        token_hash = hashlib.sha256(raw_token.encode("ascii", "ignore")).hexdigest()
        now = iso_time(utc_now())
        with self._reader() as connection:
            row = connection.execute(
                """
                SELECT users.*, sessions.csrf_token, sessions.expires_at
                FROM sessions JOIN users ON users.id = sessions.user_id
                WHERE sessions.token_hash = ?
                """,
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        if row["expires_at"] <= now:
            self.logout(raw_token)
            return None
        return self._public_user(row), row["csrf_token"]

    def logout(self, raw_token: str | None) -> None:
        if not raw_token:
            return
        token_hash = hashlib.sha256(raw_token.encode("ascii", "ignore")).hexdigest()
        with self._transaction() as connection:
            connection.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def create_access_request(
        self, user: dict[str, object], agency: object, reason: object
    ) -> dict[str, object]:
        if user["role"] != "public":
            raise AuthError("This account cannot request another agency role.", 403)
        if not isinstance(agency, str) or agency not in AGENCIES or agency != user["division"]:
            raise AuthError("You can only request access for the division you registered with.", 403)
        if not isinstance(reason, str):
            raise AuthError("Provide a short work-related reason.")
        clean_reason = " ".join(reason.split())
        if not 10 <= len(clean_reason) <= 500:
            raise AuthError("Reason must be between 10 and 500 characters.")
        request_id = secrets.token_urlsafe(18)
        now = iso_time(utc_now())
        with self._transaction() as connection:
            existing = connection.execute(
                """
                SELECT * FROM access_requests
                WHERE user_id = ? AND agency = ?
                  AND status IN ('pending_verification', 'verified')
                """,
                (user["id"], agency),
            ).fetchone()
            if existing:
                raise AuthError("An access request for this department is already in review.", 409)
            connection.execute(
                """
                INSERT INTO access_requests
                    (id, user_id, initiated_by, agency, reason, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'pending_verification', ?, ?)
                """,
                (request_id, user["id"], user["id"], agency, clean_reason, now, now),
            )
            row = connection.execute(
                """
                SELECT access_requests.*, users.email, users.display_name
                FROM access_requests JOIN users ON users.id = access_requests.user_id
                WHERE access_requests.id = ?
                """,
                (request_id,),
            ).fetchone()
        return self._public_request(row)

    def invite_staff_member(
        self, actor: dict[str, object], email: object, reason: object
    ) -> dict[str, object]:
        if not role_has_permission(actor["role"], "manage_department"):
            raise AuthError("Only a department head can invite a registered user.", 403)
        agency = actor["agency"]
        if not isinstance(agency, str) or agency not in AGENCIES:
            raise AuthError("Invalid agency.", 403)
        normalized_email = self._normalize_email(email)
        if not isinstance(reason, str):
            raise AuthError("Provide a short work-related reason.")
        clean_reason = " ".join(reason.split())
        if not 10 <= len(clean_reason) <= 500:
            raise AuthError("Reason must be between 10 and 500 characters.")
        request_id = secrets.token_urlsafe(18)
        now = iso_time(utc_now())
        with self._transaction() as connection:
            candidate = connection.execute(
                "SELECT id, role FROM users WHERE email = ? AND division = ?",
                (normalized_email, agency),
            ).fetchone()
            if candidate is None or candidate["role"] != "public":
                raise AuthError(
                    "The email must belong to an existing public account in this division.",
                    404,
                )
            existing = connection.execute(
                """
                SELECT id FROM access_requests
                WHERE user_id = ? AND agency = ?
                  AND status IN ('pending_verification', 'verified')
                """,
                (candidate["id"], agency),
            ).fetchone()
            if existing:
                raise AuthError("This account already has an access request in review.", 409)
            connection.execute(
                """
                INSERT INTO access_requests
                    (id, user_id, initiated_by, agency, reason, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'pending_verification', ?, ?)
                """,
                (
                    request_id,
                    candidate["id"],
                    actor["id"],
                    agency,
                    clean_reason,
                    now,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO staff_events(id, agency, actor_id, subject_user_id, action, created_at)
                VALUES (?, ?, ?, ?, 'invited_for_verification', ?)
                """,
                (secrets.token_urlsafe(16), agency, actor["id"], candidate["id"], now),
            )
            row = connection.execute(
                """
                SELECT access_requests.*, users.email, users.display_name
                FROM access_requests JOIN users ON users.id = access_requests.user_id
                WHERE access_requests.id = ?
                """,
                (request_id,),
            ).fetchone()
        return self._public_request(row)

    def list_staff_directory(self, actor: dict[str, object]) -> list[dict[str, object]]:
        if not role_has_permission(actor["role"], "view_staff_directory"):
            raise AuthError("Only users with staff directory access can view it.", 403)
        agency = actor["agency"]
        staff_roles = get_staff_role_names(agency)
        placeholders = ",".join("?" for _ in staff_roles)
        with self._reader() as connection:
            rows = connection.execute(
                f"""
                SELECT users.id, users.display_name, users.email, users.role,
                       COALESCE(staff_profiles.deployment, '') AS deployment
                FROM users
                LEFT JOIN staff_profiles ON staff_profiles.user_id = users.id
                WHERE users.agency = ?
                  AND users.role IN ({placeholders})
                ORDER BY users.role, users.display_name COLLATE NOCASE
                """,
                (agency, *staff_roles),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_staff_deployment(
        self, actor: dict[str, object], user_id: object, deployment: object
    ) -> dict[str, str]:
        if not role_has_permission(actor["role"], "manage_department"):
            raise AuthError("Only a department head can update staff deployment.", 403)
        agency = actor["agency"]
        if not isinstance(agency, str) or agency not in AGENCIES:
            raise AuthError("Invalid agency.", 403)
        if not isinstance(user_id, str) or not 1 <= len(user_id) <= 100:
            raise AuthError("Choose a valid staff account.")
        if not isinstance(deployment, str):
            raise AuthError("Enter a deployment label.")
        clean_deployment = " ".join(deployment.split())
        if len(clean_deployment) > 80:
            raise AuthError("Deployment must be 80 characters or fewer.")
        now = iso_time(utc_now())
        with self._transaction() as connection:
            staff_roles = get_staff_role_names(agency)
            placeholders = ",".join("?" for _ in staff_roles)
            target = connection.execute(
                f"""
                SELECT id, role FROM users
                WHERE id = ? AND agency = ? AND role IN ({placeholders})
                """,
                (user_id, agency, *staff_roles),
            ).fetchone()
            if target is None:
                raise AuthError("Staff account not found in your department.", 404)
            connection.execute(
                """
                INSERT INTO staff_profiles(user_id, deployment, updated_by, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    deployment = excluded.deployment,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (user_id, clean_deployment, actor["id"], now),
            )
            connection.execute(
                """
                INSERT INTO staff_events(id, agency, actor_id, subject_user_id, action, details, created_at)
                VALUES (?, ?, ?, ?, 'deployment_updated', ?, ?)
                """,
                (
                    secrets.token_urlsafe(16),
                    agency,
                    actor["id"],
                    user_id,
                    clean_deployment,
                    now,
                ),
            )
        return {"user_id": user_id, "deployment": clean_deployment, "updated_at": now}

    def remove_staff_access(self, actor: dict[str, object], user_id: object) -> None:
        agency = actor["agency"]
        if not role_has_permission(actor["role"], "manage_department"):
            raise AuthError("Only users with staff management permission can remove staff access.", 403)
        if not isinstance(user_id, str) or not 1 <= len(user_id) <= 100:
            raise AuthError("Choose a valid staff account.")
        if user_id == actor["id"]:
            raise AuthError("You cannot remove your own department-head access.", 403)
        with self._transaction() as connection:
            staff_roles = get_staff_role_names(agency)
            placeholders = ",".join("?" for _ in staff_roles)
            target = connection.execute(
                f"""
                SELECT id, role FROM users
                WHERE id = ? AND agency = ? AND role IN ({placeholders})
                """,
                (user_id, agency, *staff_roles),
            ).fetchone()
            if target is None:
                raise AuthError("Staff account not found in your department.", 404)
            if is_head_role(target["role"]):
                head_roles = get_head_role_names(agency)
                placeholders = ",".join("?" for _ in head_roles)
                head_count = connection.execute(
                    f"SELECT COUNT(*) FROM users WHERE agency = ? AND role IN ({placeholders})",
                    (agency, *head_roles),
                ).fetchone()[0]
                if head_count <= 1:
                    raise AuthError("The department must retain at least one active head.", 409)
            connection.execute(
                "UPDATE users SET role = 'public', agency = NULL WHERE id = ?",
                (user_id,),
            )
            connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            connection.execute("DELETE FROM staff_profiles WHERE user_id = ?", (user_id,))
            connection.execute(
                """
                INSERT INTO staff_events(id, agency, actor_id, subject_user_id, action, created_at)
                VALUES (?, ?, ?, ?, 'department_access_removed', ?)
                """,
                (secrets.token_urlsafe(16), agency, actor["id"], user_id, iso_time(utc_now())),
            )

    def list_staff_audit(self, actor: dict[str, object]) -> list[dict[str, str]]:
        if not role_has_permission(actor["role"], "view_audit"):
            raise AuthError("Only users with audit permission can view staff audit logs.", 403)
        agency = actor["agency"]
        with self._reader() as connection:
            rows = connection.execute(
                """
                SELECT staff_events.action, staff_events.details, staff_events.created_at,
                       actor.display_name AS actor_name, actor.role AS actor_role,
                       subject.display_name AS subject_name, subject.email AS subject_email
                FROM staff_events
                JOIN users AS actor ON actor.id = staff_events.actor_id
                LEFT JOIN users AS subject ON subject.id = staff_events.subject_user_id
                WHERE staff_events.agency = ?
                ORDER BY staff_events.created_at DESC, staff_events.rowid DESC
                LIMIT 100
                """,
                (agency,),
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _can_use_staff_messaging(user: dict[str, object]) -> bool:
        agency = user["agency"]
        if not isinstance(agency, str) or agency not in AGENCIES:
            return False
        role = user["role"]
        staff_roles = {
            f"{agency}_staff",
            f"{agency}_verifier",
            f"{agency}_head",
            f"{agency}_field_officer",
            f"{agency}_team_lead",
            f"{agency}_supervisor",
            f"{agency}_regional_supervisor",
            f"{agency}_department_head",
        }
        return role in staff_roles or role_has_permission(role, "manage_department")

    def list_message_recipients(self, user: dict[str, object]) -> list[dict[str, str]]:
        if not self._can_use_staff_messaging(user):
            raise AuthError("Staff messaging is available to approved department staff.", 403)
        agency = str(user["agency"])
        roles = [f"{agency}_staff", f"{agency}_verifier", f"{agency}_head"]
        # Include new role names
        for new_role in ["team_lead", "supervisor", "regional_supervisor", "department_head"]:
            roles.append(f"{agency}_{new_role}")
        if is_head_role(user["role"]) or role_has_permission(user["role"], "manage_department"):
            other_agency = "fda" if agency == "police" else "police"
            roles.append(f"{other_agency}_head")
            roles.append(f"{other_agency}_department_head")
        placeholders = ",".join("?" for _ in roles)
        with self._reader() as connection:
            rows = connection.execute(
                f"""
                SELECT id, display_name, email, agency, role
                FROM users
                WHERE id != ? AND role IN ({placeholders})
                ORDER BY agency, role, display_name COLLATE NOCASE
                """,
                (user["id"], *roles),
            ).fetchall()
        return [dict(row) for row in rows]

    def send_message(
        self, user: dict[str, object], recipient_id: object, body: object
    ) -> dict[str, str]:
        if not self._can_use_staff_messaging(user):
            raise AuthError("Staff messaging is available to approved department staff.", 403)
        if not isinstance(recipient_id, str) or not 1 <= len(recipient_id) <= 100:
            raise AuthError("Choose an authorized recipient.")
        if not isinstance(body, str):
            raise AuthError("Enter a message.")
        clean_body = body.strip()
        if not 1 <= len(clean_body) <= 2000:
            raise AuthError("Messages must be between 1 and 2,000 characters.")
        now = iso_time(utc_now())
        with self._transaction() as connection:
            self._consume_rate_limit(connection, "staff_message", str(user["id"]), 60, 3600)
            recipient = connection.execute(
                "SELECT id, agency, role FROM users WHERE id = ?",
                (recipient_id,),
            ).fetchone()
            if recipient is None or not self._can_use_staff_messaging(dict(recipient)):
                raise AuthError("The recipient is not an active staff account.", 404)
            same_agency = recipient["agency"] == user["agency"]
            both_heads = (
                user["role"] == f"{user['agency']}_head"
                and recipient["role"] == f"{recipient['agency']}_head"
            )
            if not same_agency and not both_heads:
                raise AuthError(
                    "Cross-department messages are limited to department heads.",
                    403,
                )
            message_id = secrets.token_urlsafe(18)
            connection.execute(
                """
                INSERT INTO messages(id, sender_id, recipient_id, body, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (message_id, user["id"], recipient_id, clean_body, now),
            )
        return {"id": message_id, "created_at": now}

    def list_messages(self, user: dict[str, object]) -> list[dict[str, str]]:
        if not self._can_use_staff_messaging(user):
            raise AuthError("Staff messaging is available to approved department staff.", 403)
        with self._reader() as connection:
            rows = connection.execute(
                """
                SELECT messages.id, messages.sender_id, messages.recipient_id, messages.body,
                       messages.created_at, sender.display_name AS sender_name,
                       sender.role AS sender_role, sender.agency AS sender_agency,
                       recipient.display_name AS recipient_name,
                       recipient.role AS recipient_role, recipient.agency AS recipient_agency
                FROM messages
                JOIN users AS sender ON sender.id = messages.sender_id
                JOIN users AS recipient ON recipient.id = messages.recipient_id
                WHERE messages.sender_id = ? OR messages.recipient_id = ?
                ORDER BY messages.created_at DESC, messages.id DESC
                LIMIT 100
                """,
                (user["id"], user["id"]),
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _public_request(row: sqlite3.Row) -> dict[str, object]:
        return {
            "id": row["id"],
            "email": row["email"],
            "display_name": row["display_name"],
            "agency": row["agency"],
            "reason": row["reason"],
            "status": row["status"],
            "decision_note": row["decision_note"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_access_requests(self, user: dict[str, object]) -> list[dict[str, object]]:
        role = str(user["role"])
        agency = user["agency"]
        if role == "public":
            query = """
                SELECT access_requests.*, users.email, users.display_name
                FROM access_requests JOIN users ON users.id = access_requests.user_id
                WHERE access_requests.user_id = ?
                ORDER BY access_requests.created_at DESC LIMIT 20
            """
            parameters = (user["id"],)
        elif agency in AGENCIES and role in (f"{agency}_verifier", f"{agency}_head"):
            query = """
                SELECT access_requests.*, users.email, users.display_name
                FROM access_requests JOIN users ON users.id = access_requests.user_id
                WHERE access_requests.agency = ?
                ORDER BY access_requests.created_at DESC LIMIT 100
            """
            parameters = (agency,)
        else:
            return []
        with self._reader() as connection:
            rows = connection.execute(query, parameters).fetchall()
        return [self._public_request(row) for row in rows]

    def review_access_request(
        self,
        actor: dict[str, object],
        request_id: str,
        action: object,
        note: object = "",
    ) -> dict[str, object]:
        if not isinstance(action, str) or action not in {"verify", "approve", "reject"}:
            raise AuthError("Choose a valid review action.")
        clean_note = " ".join(note.split()) if isinstance(note, str) else ""
        if len(clean_note) > 300:
            raise AuthError("Review note must be 300 characters or fewer.")
        now = iso_time(utc_now())
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT access_requests.*, users.email, users.display_name
                FROM access_requests JOIN users ON users.id = access_requests.user_id
                WHERE access_requests.id = ?
                """,
                (request_id,),
            ).fetchone()
            if row is None:
                raise AuthError("Access request not found.", 404)
            agency = row["agency"]
            if actor["agency"] != agency:
                raise AuthError("You are not authorized to review this department's requests.", 403)
            if row["user_id"] == actor["id"]:
                raise AuthError("You cannot review your own access request.", 403)
            if action == "verify":
                if not role_has_permission(actor["role"], "verify_membership") or row["status"] != "pending_verification":
                    raise AuthError("This request is not awaiting your verification.", 403)
                connection.execute(
                    """
                    UPDATE access_requests
                    SET status = 'verified', verifier_id = ?, decision_note = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (actor["id"], clean_note, now, request_id),
                )
            elif action == "approve":
                if not role_has_permission(actor["role"], "manage_department") or row["status"] != "verified":
                    raise AuthError("A separate verifier must verify this request before approval.", 403)
                if row["verifier_id"] == actor["id"]:
                    raise AuthError("The verifier and department approver must be different people.", 403)
                connection.execute(
                    """
                    UPDATE access_requests
                    SET status = 'approved', head_id = ?, decision_note = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (actor["id"], clean_note, now, request_id),
                )
                connection.execute(
                    "UPDATE users SET role = ?, agency = ? WHERE id = ?",
                    (f"{agency}_staff", agency, row["user_id"]),
                )
            else:
                if row["status"] not in {"pending_verification", "verified"}:
                    raise AuthError("This request is not awaiting your decision.", 403)
                expected_role = f"{agency}_verifier" if row["status"] == "pending_verification" else f"{agency}_head"
                if normalize_role(actor["role"]) != normalize_role(expected_role):
                    raise AuthError("This request is not awaiting your decision.", 403)
                connection.execute(
                    """
                    UPDATE access_requests
                    SET status = 'rejected', decision_note = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (clean_note or "Not approved.", now, request_id),
                )
            connection.execute(
                """
                INSERT INTO staff_events(id, agency, actor_id, subject_user_id, action, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    secrets.token_urlsafe(16),
                    agency,
                    actor["id"],
                    row["user_id"],
                    f"access_request_{action}",
                    clean_note,
                    now,
                ),
            )
            updated = connection.execute(
                """
                SELECT access_requests.*, users.email, users.display_name
                FROM access_requests JOIN users ON users.id = access_requests.user_id
                WHERE access_requests.id = ?
                """,
                (request_id,),
            ).fetchone()
        return self._public_request(updated)

    def grant_reviewer(self, email: str, agency: str, position: str) -> None:
        normalized_email = self._normalize_email(email)
        if (
            not isinstance(agency, str)
            or agency not in AGENCIES
            or not isinstance(position, str)
            or position not in {"verifier", "head"}
        ):
            raise AuthError("Choose an allowed agency and reviewer position.")
        with self._transaction() as connection:
            row = connection.execute("SELECT id, role FROM users WHERE email = ?", (normalized_email,)).fetchone()
            if row is None:
                raise AuthError("That account does not exist. Register it before provisioning.", 404)
            if row["role"] != "public":
                raise AuthError("Only a public account can be provisioned as a department reviewer.", 409)
            connection.execute(
                "UPDATE users SET role = ?, agency = ?, division = ? WHERE id = ?",
                (f"{agency}_{position}", agency, agency, row["id"]),
            )

    def find_demo_vehicle(self, query: str) -> dict[str, str] | None:
        target = "".join(query.upper().split()).replace("-", "")
        if not target:
            return None
        with self._reader() as connection:
            row = connection.execute(
                """
                SELECT plate, record_id AS recordId, make, model, year, colour,
                       registration_status AS registrationStatus, owner_ref AS ownerRef,
                       registration_expiry AS registrationExpiry, alert
                FROM demo_vehicles
                WHERE REPLACE(REPLACE(UPPER(plate), ' ', ''), '-', '') = ?
                   OR REPLACE(REPLACE(UPPER(record_id), ' ', ''), '-', '') = ?
                LIMIT 1
                """,
                (target, target),
            ).fetchone()
        return dict(row) if row else None

    def find_demo_product(self, query: str) -> dict[str, str] | None:
        target = "".join(query.upper().split()).replace("-", "")
        records = [
            {
                "code": "VED-FOOD-001",
                "barcode": "1000000000017",
                "name": "Ahenfie Demo Tomato Blend",
                "category": "Packaged food",
                "company": "Ahenfie Demo Foods Ltd (fictional)",
                "status": "Registered in fictional demo dataset",
                "registrationNo": "DEMO-FD-0042",
                "manufacture": "2026-08-15",
                "expiry": "2027-04-30",
                "batch": "DEMO-BT-1007",
            },
            {
                "code": "VED-COS-002",
                "barcode": "1000000000024",
                "name": "Coastal Demo Shea Lotion",
                "category": "Cosmetic",
                "company": "Coastal Sample Care Ltd (fictional)",
                "status": "Registered in fictional demo dataset",
                "registrationNo": "DEMO-CS-0118",
                "manufacture": "2026-09-10",
                "expiry": "2026-12-03",
                "batch": "DEMO-BT-2051",
            },
            {
                "code": "VED-DRUG-003",
                "barcode": "1000000000031",
                "name": "Demo Relief Tablets",
                "category": "Medicine",
                "company": "Sample Health Works (fictional)",
                "status": "Expired example in fictional demo dataset",
                "registrationNo": "DEMO-MD-0021",
                "manufacture": "2025-03-01",
                "expiry": "2026-03-01",
                "batch": "DEMO-BT-3099",
            },
        ]
        return next(
            (
                record
                for record in records
                if target
                in {
                    "".join(record["code"].upper().split()).replace("-", ""),
                    "".join(record["barcode"].upper().split()).replace("-", ""),
                    "".join(record["name"].upper().split()).replace("-", ""),
                }
            ),
            None,
        )

    @staticmethod
    def _report_permission(user: dict[str, object], agency: str, reporter_id: str) -> tuple[bool, bool]:
        if agency not in AGENCIES:
            return False, False
        reviewer = role_has_permission(user["role"], "view_reports") and user["agency"] == agency
        owner = user["id"] == reporter_id
        if agency == "fda":
            # FDA: owner can view their own concerns, reviewers can view all
            return bool(owner or reviewer), bool(reviewer)
        if agency == "police":
            # Police: staff can view their own reports, reviewers can view all
            officer = role_has_permission(user["role"], "view_vehicles") and user["agency"] == "police"
            return bool(reviewer or (owner and officer)), bool(reviewer)
        return False, False
        return False, False

    def create_report(
        self,
        user: dict[str, object],
        agency: str,
        subject: object,
        category: object,
        details: object,
        photo_data: object = None,
    ) -> dict[str, object]:
        if agency not in AGENCIES:
            raise AuthError("Unknown report type.", 403)
        if agency == "police":
            if not role_has_permission(user["role"], "view_vehicles") or user["agency"] != "police":
                raise AuthError("Approved Police staff access is required.", 403)
            record = self.find_demo_vehicle(subject if isinstance(subject, str) else "")
            if record is None:
                raise AuthError("For this prototype, Police reports must refer to a fictional demo vehicle.")
            clean_subject = record["plate"]
            allowed_categories = {
                "Registration record needs checking",
                "Possible stolen-vehicle match — unverified",
                "Vehicle and presented document differ",
                "Other road-safety concern",
            }
        elif agency == "fda":
            if not role_has_permission(user["role"], "submit_product_concern") or user["division"] != "fda":
                raise AuthError("Sign in to submit an FDA product concern.", 403)
            if not isinstance(subject, str):
                raise AuthError("Enter the product name.")
            clean_subject = " ".join(subject.split())
            if not 2 <= len(clean_subject) <= 100:
                raise AuthError("Product name must be between 2 and 100 characters.")
            allowed_categories = {
                "Possible registration concern — unverified",
                "Possible expired product — check the label",
                "Packaging or label concern",
                "Possible adverse event — urgent official guidance needed",
                "Other product-safety concern",
            }
        else:
            raise AuthError("Unknown report type.")
        if not isinstance(category, str) or category not in allowed_categories:
            raise AuthError("Choose a valid report category.")
        if not isinstance(details, str):
            raise AuthError("Add a short factual description.")
        clean_details = " ".join(details.split())
        maximum = 500 if agency == "police" else 700
        if not 10 <= len(clean_details) <= maximum:
            raise AuthError(f"Description must be between 10 and {maximum} characters.")

        photo = None
        if photo_data is not None:
            if agency != "fda" or not isinstance(photo_data, str):
                raise AuthError("A photo is only supported for FDA product concerns.")
            prefix = "data:image/jpeg;base64,"
            if not photo_data.startswith(prefix) or len(photo_data) > 2_500_000:
                raise AuthError("Photo must be a JPEG smaller than 1.8 MB.")
            try:
                photo = base64.b64decode(photo_data[len(prefix):], validate=True)
            except (ValueError, binascii.Error) as exc:
                raise AuthError("The photo data is invalid.") from exc
            if len(photo) > 1_800_000 or not photo.startswith(b"\xff\xd8\xff"):
                raise AuthError("Photo must be a JPEG smaller than 1.8 MB.")

        report_id = secrets.token_urlsafe(18)
        now = iso_time(utc_now())
        with self._transaction() as connection:
            self._consume_rate_limit(connection, f"{agency}_report", str(user["id"]), 10, 3600)
            connection.execute(
                """
                INSERT INTO reports
                    (id, agency, reporter_id, subject, category, details, photo, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?)
                """,
                (
                    report_id,
                    agency,
                    user["id"],
                    clean_subject,
                    category,
                    clean_details,
                    photo,
                    now,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO report_events(id, report_id, actor_id, action, note, created_at)
                VALUES (?, ?, ?, 'submitted', '', ?)
                """,
                (secrets.token_urlsafe(16), report_id, user["id"], now),
            )
            row = connection.execute(
                "SELECT * FROM reports WHERE id = ?", (report_id,)
            ).fetchone()
        return self._public_report(row, include_contact=False)

    @staticmethod
    def _public_report(row: sqlite3.Row, include_contact: bool) -> dict[str, object]:
        result = {
            "id": row["id"],
            "agency": row["agency"],
            "subject": row["subject"],
            "category": row["category"],
            "details": row["details"],
            "has_photo": row["photo"] is not None,
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_contact:
            result["reporter_name"] = row["display_name"]
            result["reporter_email"] = row["email"]
        return result

    def list_reports(self, user: dict[str, object], agency: str) -> list[dict[str, object]]:
        if agency not in AGENCIES:
            raise AuthError("Unknown report type.", 403)
        # For FDA, public users can view their own concerns
        if agency == "fda" and user["division"] != "fda":
            raise AuthError("This report queue belongs to another division.", 403)
        # For police, only staff can view reports
        if agency == "police" and (user["agency"] != "police" or not role_has_permission(user["role"], "view_vehicles")):
            raise AuthError("Approved Police staff access is required.", 403)
        reviewer = (
            agency == "fda"
            and user["agency"] == "fda"
            and role_has_permission(user["role"], "view_team_concerns")
        ) or (
            agency == "police"
            and user["agency"] == "police"
            and role_has_permission(user["role"], "view_reports")
        )
        if reviewer:
            query = """
                SELECT reports.*, users.display_name, users.email
                FROM reports JOIN users ON users.id = reports.reporter_id
                WHERE reports.agency = ?
                ORDER BY reports.created_at DESC LIMIT 100
            """
            parameters = (agency,)
        else:
            query = """
                SELECT reports.*, users.display_name, users.email
                FROM reports JOIN users ON users.id = reports.reporter_id
                WHERE reports.agency = ? AND reports.reporter_id = ?
                ORDER BY reports.created_at DESC LIMIT 100
            """
            parameters = (agency, user["id"])
        with self._reader() as connection:
            rows = connection.execute(query, parameters).fetchall()
            events_by_report: dict[str, list[dict[str, str]]] = {}
            if rows:
                report_ids = [row["id"] for row in rows]
                placeholders = ",".join("?" for _ in report_ids)
                events = connection.execute(
                    f"""
                    SELECT report_events.report_id, report_events.action,
                           report_events.note, report_events.created_at, users.role AS actor_role
                    FROM report_events
                    JOIN users ON users.id = report_events.actor_id
                    WHERE report_events.report_id IN ({placeholders})
                    ORDER BY report_events.created_at ASC, report_events.rowid ASC
                    """,
                    report_ids,
                ).fetchall()
                for event in events:
                    events_by_report.setdefault(event["report_id"], []).append(
                        {
                            "action": event["action"],
                            "note": event["note"],
                            "created_at": event["created_at"],
                            "actor_role": event["actor_role"],
                        }
                    )
        return [
            {
                **self._public_report(row, reviewer),
                "events": events_by_report.get(row["id"], []),
            }
            for row in rows
        ]

    def get_report_photo(self, user: dict[str, object], report_id: str) -> bytes:
        with self._reader() as connection:
            row = connection.execute(
                "SELECT * FROM reports WHERE id = ?",
                (report_id,),
            ).fetchone()
        if row is None:
            raise AuthError("Report not found.", 404)
        allowed, _ = self._report_permission(user, row["agency"], row["reporter_id"])
        if not allowed:
            raise AuthError("You cannot access this report.", 403)
        if row["photo"] is None:
            raise AuthError("This report has no photo.", 404)
        return bytes(row["photo"])

    def update_report_status(
        self,
        user: dict[str, object],
        report_id: str,
        status: object,
        note: object = "",
    ) -> dict[str, object]:
        allowed_statuses = {"under_review", "needs_information", "resolved", "closed"}
        if not isinstance(status, str) or status not in allowed_statuses:
            raise AuthError("Choose a valid report status.")
        clean_note = " ".join(note.split()) if isinstance(note, str) else ""
        if len(clean_note) > 300:
            raise AuthError("Review note must be 300 characters or fewer.")
        now = iso_time(utc_now())
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT reports.*, users.display_name, users.email
                FROM reports JOIN users ON users.id = reports.reporter_id
                WHERE reports.id = ?
                """,
                (report_id,),
            ).fetchone()
            if row is None:
                raise AuthError("Report not found.", 404)
            agency = row["agency"]
            if user["agency"] != agency or not role_has_permission(user["role"], "update_report_status"):
                raise AuthError("Only authorized department reviewers can update report status.", 403)
            connection.execute(
                "UPDATE reports SET status = ?, updated_at = ? WHERE id = ?",
                (status, now, report_id),
            )
            connection.execute(
                """
                INSERT INTO report_events(id, report_id, actor_id, action, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (secrets.token_urlsafe(16), report_id, user["id"], status, clean_note, now),
            )
            updated = connection.execute(
                """
                SELECT reports.*, users.display_name, users.email
                FROM reports JOIN users ON users.id = reports.reporter_id
                WHERE reports.id = ?
                """,
                (report_id,),
            ).fetchone()
        return self._public_report(updated, include_contact=True)
