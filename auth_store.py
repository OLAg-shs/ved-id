from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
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
    "police_field_officer": {"view_vehicles", "submit_observation", "view_own_reports", "view_registry", "create_registry_record"},
    "police_team_lead": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_registry", "create_registry_record"},
    "police_supervisor": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_regional_reports", "view_registry", "create_registry_record"},
    "police_regional_supervisor": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_regional_reports", "manage_regional_staff", "view_registry", "create_registry_record"},
    "police_department_head": {"view_vehicles", "submit_observation", "view_own_reports", "view_team_reports", "manage_team_deployment", "view_regional_reports", "manage_regional_staff", "manage_department", "invite_staff", "remove_staff", "approve_access", "update_report_status", "view_audit", "view_staff_directory", "view_registry", "create_registry_record", "approve_registry_record", "view_all_users"},
    "police_verifier": {"verify_membership", "view_access_requests", "reject_access", "view_registry", "approve_registry_record"},
    "police_auditor": {"view_audit", "view_reports", "view_staff_directory", "view_access_requests", "view_registry"},
    "fda_field_staff": {"view_products", "submit_product_concern", "view_own_concerns", "view_registry", "create_registry_record"},
    "fda_team_lead": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_registry", "create_registry_record"},
    "fda_supervisor": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_regional_concerns", "view_registry", "create_registry_record"},
    "fda_regional_supervisor": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_regional_concerns", "manage_regional_staff", "view_registry", "create_registry_record"},
    "fda_department_head": {"view_products", "submit_product_concern", "view_own_concerns", "view_team_concerns", "manage_team_deployment", "view_regional_concerns", "manage_regional_staff", "manage_department", "invite_staff", "remove_staff", "approve_access", "update_report_status", "view_audit", "view_staff_directory", "view_registry", "create_registry_record", "approve_registry_record", "view_all_users"},
    "fda_verifier": {"verify_membership", "view_access_requests", "reject_access", "view_registry", "approve_registry_record"},
    "fda_auditor": {"view_audit", "view_concerns", "view_staff_directory", "view_access_requests", "view_registry"},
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
                CREATE TABLE IF NOT EXISTS registry_records (
                    id TEXT PRIMARY KEY,
                    agency TEXT NOT NULL CHECK(agency IN ('police', 'fda')),
                    kind TEXT NOT NULL CHECK(kind IN ('vehicle', 'product', 'person')),
                    title TEXT NOT NULL,
                    identifier TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    reviewed_by TEXT REFERENCES users(id),
                    review_note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS registry_records_agency_kind_status
                    ON registry_records(agency, kind, status);
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_by TEXT REFERENCES users(id),
                    updated_at TEXT NOT NULL
                );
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
            profile_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(staff_profiles)").fetchall()
            }
            if "latitude" not in profile_columns:
                connection.execute("ALTER TABLE staff_profiles ADD COLUMN latitude REAL")
            if "longitude" not in profile_columns:
                connection.execute("ALTER TABLE staff_profiles ADD COLUMN longitude REAL")
            if "location_updated_at" not in profile_columns:
                connection.execute("ALTER TABLE staff_profiles ADD COLUMN location_updated_at TEXT")
            # reports location
            report_columns = {row["name"] for row in connection.execute("PRAGMA table_info(reports)").fetchall()}
            if "latitude" not in report_columns:
                connection.execute("ALTER TABLE reports ADD COLUMN latitude REAL")
            if "longitude" not in report_columns:
                connection.execute("ALTER TABLE reports ADD COLUMN longitude REAL")
            # registry_records location
            registry_columns = {row["name"] for row in connection.execute("PRAGMA table_info(registry_records)").fetchall()}
            if "latitude" not in registry_columns:
                connection.execute("ALTER TABLE registry_records ADD COLUMN latitude REAL")
            if "longitude" not in registry_columns:
                connection.execute("ALTER TABLE registry_records ADD COLUMN longitude REAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_events (
                    id TEXT PRIMARY KEY,
                    agency TEXT NOT NULL CHECK(agency IN ('police', 'fda')),
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    subject TEXT NOT NULL,
                    found INTEGER NOT NULL DEFAULT 0,
                    latitude REAL,
                    longitude REAL,
                    created_at TEXT NOT NULL
                )
                """
            )
            connection.execute("CREATE INDEX IF NOT EXISTS scan_events_agency_created ON scan_events(agency, created_at DESC)")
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
        role = str(user["role"])
        return (
            role_has_permission(role, "view_registry")
            or role_has_permission(role, "approve_registry_record")
            or role_has_permission(role, "verify_membership")
            or role_has_permission(role, "view_audit")
        )

    @staticmethod
    def _can_message(sender: dict[str, object], recipient: dict[str, object]) -> bool:
        if not AuthStore._can_use_staff_messaging(sender) or not AuthStore._can_use_staff_messaging(recipient):
            return False
        if sender["agency"] != recipient["agency"]:
            return is_head_role(str(sender["role"])) and is_head_role(str(recipient["role"]))
        sender_role = str(sender["role"])
        recipient_role = str(recipient["role"])
        if is_head_role(sender_role):
            return True
        oversight_roles = {
            "police_verifier",
            "police_auditor",
            "fda_verifier",
            "fda_auditor",
        }
        if normalize_role(sender_role) in oversight_roles or normalize_role(recipient_role) in oversight_roles:
            return True
        sender_level = get_role_level(sender_role)
        recipient_level = get_role_level(recipient_role)
        # Downward or same-level contact is allowed. Upward contact only with the
        # direct superior (the next level up), so messages travel through the chain.
        return recipient_level <= sender_level or recipient_level == sender_level + 1

    def list_message_recipients(self, user: dict[str, object]) -> list[dict[str, str]]:
        if not self._can_use_staff_messaging(user):
            raise AuthError("Staff messaging is available to approved department staff.", 403)
        with self._reader() as connection:
            rows = connection.execute(
                "SELECT id, display_name, email, agency, role FROM users WHERE id != ?",
                (user["id"],),
            ).fetchall()
        recipients: list[dict[str, str]] = []
        for row in rows:
            candidate = dict(row)
            if self._can_message(user, candidate):
                recipients.append(candidate)
        return recipients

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
            recipient_row = connection.execute(
                "SELECT id, agency, role FROM users WHERE id = ?",
                (recipient_id,),
            ).fetchone()
            if recipient_row is None:
                raise AuthError("The recipient is not an active staff account.", 404)
            recipient = dict(recipient_row)
            if not self._can_use_staff_messaging(recipient):
                raise AuthError("The recipient is not an active staff account.", 404)
            if not self._can_message(user, recipient):
                raise AuthError(
                    "This message must follow the chain of command. Contact your direct supervisor or a role at your level or below.",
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

    ROLE_LABELS = {
        "public": "Public member",
        "police_field_officer": "Police field officer",
        "police_team_lead": "Police team lead",
        "police_supervisor": "Police supervisor",
        "police_regional_supervisor": "Police regional supervisor",
        "police_department_head": "Police department head",
        "police_verifier": "Police verifier",
        "police_auditor": "Police auditor",
        "fda_field_staff": "FDA field staff",
        "fda_team_lead": "FDA team lead",
        "fda_supervisor": "FDA supervisor",
        "fda_regional_supervisor": "FDA regional supervisor",
        "fda_department_head": "FDA department head",
        "fda_verifier": "FDA verifier",
        "fda_auditor": "FDA auditor",
    }

    @staticmethod
    def _public_registry_record(row: sqlite3.Row) -> dict[str, object]:
        try:
            details = json.loads(row["details"]) if row["details"] else {}
        except (ValueError, TypeError):
            details = {}
        return {
            "id": row["id"],
            "agency": row["agency"],
            "kind": row["kind"],
            "title": row["title"],
            "identifier": row["identifier"],
            "details": details,
            "status": row["status"],
            "review_note": row["review_note"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "latitude": row["latitude"] if "latitude" in row.keys() else None,
            "longitude": row["longitude"] if "longitude" in row.keys() else None,
        }

    @staticmethod
    def _clean_text(value: object, max_length: int = 120) -> str:
        return " ".join(str(value or "").split())[:max_length]

    def _require_registry_creator(self, user: dict[str, object]) -> None:
        if not role_has_permission(str(user["role"]), "create_registry_record"):
            raise AuthError("Your role cannot create registry records.", 403)
        agency = user["agency"]
        if not isinstance(agency, str) or agency not in AGENCIES:
            raise AuthError("Approved department access is required.", 403)

    def create_registry_record(
        self, user: dict[str, object], kind: object, data: object
    ) -> dict[str, object]:
        self._require_registry_creator(user)
        if kind not in {"vehicle", "product", "person"}:
            raise AuthError("Choose a valid record type.")
        agency = str(user["agency"])
        if agency == "police" and kind not in {"vehicle", "person"}:
            raise AuthError("Police staff can create vehicle and person records.")
        if agency == "fda" and kind != "product":
            raise AuthError("FDA staff can create product records.")
        if not isinstance(data, dict):
            raise AuthError("Enter the record details.")
        fields: dict[str, str] = {}
        if kind == "vehicle":
            title = self._clean_text(data.get("plate"), 30).upper()
            identifier = self._clean_text(data.get("record_id"), 40).upper()
            if len(title) < 2:
                raise AuthError("Enter the vehicle plate.")
            for key in ("make", "model", "year", "colour", "registration_status", "owner_ref", "owner_name", "registration_expiry", "alert_level", "alert_notes"):
                value = self._clean_text(data.get(key), 120)
                if value:
                    fields[key] = value
        elif kind == "product":
            title = self._clean_text(data.get("name"), 100)
            identifier = self._clean_text(data.get("barcode"), 60)
            if len(title) < 2:
                raise AuthError("Enter the product name.")
            if not identifier:
                identifier = self._clean_text(data.get("code"), 60)
            for key in ("category", "company", "registration_no", "manufacture", "expiry", "batch"):
                value = self._clean_text(data.get(key), 120)
                if value:
                    fields[key] = value
        else:
            title = self._clean_text(data.get("full_name"), 100)
            identifier = self._clean_text(data.get("id_number"), 60)
            if len(title) < 2:
                raise AuthError("Enter the person's full name.")
            if len(identifier) < 2:
                raise AuthError("Enter an ID or licence number.")
            for key in ("phone", "address", "licence_no", "licence_type", "licence_expiry", "linked_plate", "alert_level", "alert_notes"):
                value = self._clean_text(data.get(key), 160)
                if value:
                    fields[key] = value
        if not identifier:
            identifier = f"VED-{kind.upper()[:3]}-{secrets.token_hex(4).upper()}"
        record_id = secrets.token_urlsafe(18)
        now = iso_time(utc_now())
        with self._transaction() as connection:
            profile = connection.execute("SELECT latitude, longitude FROM staff_profiles WHERE user_id = ?", (user["id"],)).fetchone()
            lat = profile["latitude"] if profile else None
            lon = profile["longitude"] if profile else None
            connection.execute(
                """
                INSERT INTO registry_records(
                    id, agency, kind, title, identifier, details, status,
                    created_by, created_at, updated_at, latitude, longitude
                )
                VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
                """,
                (record_id, agency, kind, title, identifier, json.dumps(fields), user["id"], now, now, lat, lon),
            )
            row = connection.execute("SELECT * FROM registry_records WHERE id = ?", (record_id,)).fetchone()
        return self._public_registry_record(row)

    def list_my_registry_records(self, user: dict[str, object]) -> list[dict[str, object]]:
        if not role_has_permission(str(user["role"]), "view_registry"):
            raise AuthError("Registry access is required.", 403)
        with self._reader() as connection:
            rows = connection.execute(
                "SELECT * FROM registry_records WHERE created_by = ? ORDER BY created_at DESC LIMIT 100",
                (user["id"],),
            ).fetchall()
        return [self._public_registry_record(row) for row in rows]

    def search_registry(self, user: dict[str, object], kind: object, query: object) -> dict[str, object] | None:
        if kind not in {"vehicle", "product", "person"}:
            raise AuthError("Choose a valid record type.")
        if kind == "product":
            if user["division"] != "fda":
                raise AuthError("FDA division sign-in is required for product tools.", 403)
            agency = "fda"
        else:
            if user["agency"] != "police" or not role_has_permission(str(user["role"]), "view_registry"):
                raise AuthError("Police staff approval is required for this registry.", 403)
            agency = "police"
        target = "".join(str(query or "").upper().split()).replace("-", "")
        if not target:
            return None
        with self._reader() as connection:
            rows = connection.execute(
                "SELECT * FROM registry_records WHERE agency = ? AND kind = ? AND status = 'approved' ORDER BY updated_at DESC",
                (agency, kind),
            ).fetchall()
        for row in rows:
            record = self._public_registry_record(row)
            candidates = {
                "".join(str(record["title"]).upper().split()).replace("-", ""),
                "".join(str(record["identifier"]).upper().split()).replace("-", ""),
            }
            if target in candidates:
                return record
        return None

    @staticmethod
    def _normalize_identifier(value: object) -> str:
        return "".join(str(value or "").upper().split()).replace("-", "")

    def _find_approved_records(self, agency: str, kind: str) -> list[sqlite3.Row]:
        with self._reader() as connection:
            return connection.execute(
                "SELECT * FROM registry_records WHERE agency = ? AND kind = ? AND status = 'approved' ORDER BY updated_at DESC",
                (agency, kind),
            ).fetchall()

    def _person_matches(self, record: dict[str, object], target: str) -> bool:
        if not target:
            return False
        details = record.get("details") or {}
        candidates = {
            self._normalize_identifier(record.get("title")),
            self._normalize_identifier(record.get("identifier")),
            self._normalize_identifier(details.get("id_number")),
            self._normalize_identifier(details.get("licence_no")),
        }
        return target in candidates

    def _collect_alerts(self, record: dict[str, object] | None) -> list[dict[str, str]]:
        if not record:
            return []
        details = record.get("details") or {}
        level = str(details.get("alert_level") or "").strip().lower()
        notes = str(details.get("alert_notes") or details.get("offense_notes") or "").strip()
        if level not in {"watch", "wanted", "stolen", "caution"} and not notes:
            return []
        return [
            {
                "record_id": str(record.get("id") or ""),
                "title": str(record.get("title") or ""),
                "level": level or "caution",
                "notes": notes,
            }
        ]

    def check_vehicle_and_driver(
        self, user: dict[str, object], plate: object, presented_license: object = None
    ) -> dict[str, object]:
        if not role_has_permission(str(user["role"]), "view_registry"):
            raise AuthError("Registry access is required.", 403)
        if str(user.get("agency")) != "police":
            raise AuthError("Police staff approval is required for this check.", 403)
        plate_target = self._normalize_identifier(plate)
        presented_target = self._normalize_identifier(presented_license)
        if not plate_target and not presented_target:
            raise AuthError("Enter a vehicle plate or a licence number.")
        vehicle = None
        if plate_target:
            for row in self._find_approved_records("police", "vehicle"):
                record = self._public_registry_record(row)
                candidates = {
                    self._normalize_identifier(record.get("title")),
                    self._normalize_identifier(record.get("identifier")),
                }
                if plate_target in candidates:
                    vehicle = record
                    break
        owner = None
        if vehicle:
            details = vehicle.get("details") or {}
            owner_ref = self._normalize_identifier(details.get("owner_ref"))
            if owner_ref:
                for row in self._find_approved_records("police", "person"):
                    candidate = self._public_registry_record(row)
                    if self._person_matches(candidate, owner_ref):
                        owner = candidate
                        break
        presented = None
        if presented_target:
            for row in self._find_approved_records("police", "person"):
                candidate = self._public_registry_record(row)
                if self._person_matches(candidate, presented_target):
                    presented = candidate
                    break
        alerts: list[dict[str, str]] = []
        for record in (vehicle, owner, presented):
            alerts.extend(self._collect_alerts(record))
        seen: set[str] = set()
        unique_alerts: list[dict[str, str]] = []
        for alert in alerts:
            key = alert["record_id"] + alert["level"]
            if key in seen:
                continue
            seen.add(key)
            unique_alerts.append(alert)
        plate_matches_presented = None
        if vehicle and presented:
            details = vehicle.get("details") or {}
            owner_ref = self._normalize_identifier(details.get("owner_ref"))
            presented_ids = {
                self._normalize_identifier((presented.get("details") or {}).get("id_number")),
                self._normalize_identifier((presented.get("details") or {}).get("licence_no")),
                self._normalize_identifier(presented.get("identifier")),
            }
            if owner_ref:
                plate_matches_presented = owner_ref in presented_ids
            elif owner is not None:
                plate_matches_presented = owner.get("id") == presented.get("id")
        if plate_target and vehicle is None:
            summary = "No approved vehicle record matches this plate."
        elif plate_target and presented is None and not presented_target:
            summary = "Vehicle record found. No driver licence was presented for comparison."
        elif plate_target and plate_matches_presented is True:
            summary = "Vehicle and presented driver licence match the approved record."
        elif plate_target and plate_matches_presented is False:
            summary = "Mismatch: the presented driver licence does not match the registered owner of this vehicle."
        elif plate_target:
            summary = "Vehicle record found. Driver match could not be confirmed."
        elif presented is None:
            summary = "No approved person record matches this licence."
        else:
            summary = "Licence record found. Review any recorded caution or offence below."
        if unique_alerts:
            summary += " Alert: recorded caution or offence on file."
        return {
            "plate": plate_target,
            "vehicle": vehicle,
            "owner": owner,
            "presented_driver": presented,
            "plate_matches_presented": plate_matches_presented,
            "alerts": unique_alerts,
            "summary": summary,
        }

    def list_pending_registry_records(self, user: dict[str, object]) -> list[dict[str, object]]:
        if not role_has_permission(str(user["role"]), "approve_registry_record"):
            raise AuthError("Record approval permission is required.", 403)
        agency = user["agency"]
        with self._reader() as connection:
            rows = connection.execute(
                "SELECT * FROM registry_records WHERE agency = ? AND status = 'pending' ORDER BY created_at ASC LIMIT 200",
                (agency,),
            ).fetchall()
        return [self._public_registry_record(row) for row in rows]

    def review_registry_record(
        self, user: dict[str, object], record_id: object, action: object, note: object = ""
    ) -> dict[str, object]:
        if not role_has_permission(str(user["role"]), "approve_registry_record"):
            raise AuthError("Record approval permission is required.", 403)
        if action not in {"approve", "reject"}:
            raise AuthError("Choose approve or reject.")
        if not isinstance(record_id, str) or not 1 <= len(record_id) <= 100:
            raise AuthError("Choose a valid record.")
        clean_note = " ".join(str(note or "").split())
        if len(clean_note) > 300:
            raise AuthError("Review note must be 300 characters or fewer.")
        agency = user["agency"]
        now = iso_time(utc_now())
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM registry_records WHERE id = ? AND agency = ?",
                (record_id, agency),
            ).fetchone()
            if row is None:
                raise AuthError("Record not found in your department.", 404)
            if row["status"] != "pending":
                raise AuthError("Only pending records can be reviewed.", 409)
            new_status = "approved" if action == "approve" else "rejected"
            connection.execute(
                "UPDATE registry_records SET status = ?, reviewed_by = ?, review_note = ?, updated_at = ? WHERE id = ?",
                (new_status, user["id"], clean_note, now, record_id),
            )
            updated = connection.execute("SELECT * FROM registry_records WHERE id = ?", (record_id,)).fetchone()
        return self._public_registry_record(updated)

    def get_organization_overview(self, user: dict[str, object]) -> dict[str, object]:
        if not role_has_permission(str(user["role"]), "view_all_users"):
            raise AuthError("Department head permission is required for the organization overview.", 403)
        with self._reader() as connection:
            user_rows = connection.execute("SELECT role, agency FROM users").fetchall()
            deployment_rows = connection.execute(
                """
                SELECT COALESCE(staff_profiles.deployment, '') AS deployment, COUNT(*) AS total
                FROM users
                LEFT JOIN staff_profiles ON staff_profiles.user_id = users.id
                WHERE users.role != 'public'
                GROUP BY deployment
                """
            ).fetchall()
            pending_records = connection.execute("SELECT COUNT(*) FROM registry_records WHERE status = 'pending'").fetchone()[0]
            pending_requests = connection.execute(
                "SELECT COUNT(*) FROM access_requests WHERE status IN ('pending_verification', 'verified')"
            ).fetchone()[0]
            report_rows = connection.execute("SELECT agency, COUNT(*) AS total FROM reports GROUP BY agency").fetchall()
        by_role: dict[str, int] = {}
        by_agency = {"police": 0, "fda": 0}
        total = 0
        for row in user_rows:
            total += 1
            role = normalize_role(str(row["role"]))
            by_role[role] = by_role.get(role, 0) + 1
            if row["agency"] in by_agency:
                by_agency[row["agency"]] += 1
        max_total = max((row["total"] for row in deployment_rows), default=1) or 1
        heat_map = [
            {
                "deployment": row["deployment"] or "Unassigned",
                "total": row["total"],
                "intensity": round(row["total"] / max_total, 3),
            }
            for row in deployment_rows
        ]
        heat_map.sort(key=lambda item: item["total"], reverse=True)
        return {
            "total_users": total,
            "by_agency": by_agency,
            "by_role": by_role,
            "heat_map": heat_map,
            "pending_registry_records": pending_records,
            "pending_access_requests": pending_requests,
            "reports_by_agency": {row["agency"]: row["total"] for row in report_rows},
        }

    def get_dashboard(self, user: dict[str, object]) -> dict[str, object]:
        role = normalize_role(str(user["role"]))
        modules: list[str] = []
        if role == "public":
            modules = ["Product lookup", "Submit product concern"]
        else:
            checks = [
                ("view_registry", "Search registry"),
                ("create_registry_record", "Submit registry record"),
                ("approve_registry_record", "Approve registry records"),
                ("submit_observation", "Submit observation"),
                ("submit_product_concern", "Submit product concern"),
                ("view_team_reports", "Team reports"),
                ("manage_team_deployment", "Team deployment"),
                ("view_regional_reports", "Regional reports"),
                ("manage_regional_staff", "Regional staff"),
                ("manage_department", "Department management"),
                ("view_all_users", "Organization overview"),
                ("verify_membership", "Verify access requests"),
                ("view_audit", "Audit log"),
                ("view_staff_directory", "Staff directory"),
            ]
            for permission, label in checks:
                if role_has_permission(role, permission):
                    modules.append(label)
        return {
            "role": role,
            "role_label": self.ROLE_LABELS.get(role, "Public member"),
            "agency": user["agency"],
            "modules": modules,
        }

    def get_ai_insight(self, user: dict[str, object], insight_type: object) -> dict[str, object]:
        if not isinstance(insight_type, str) or insight_type not in {
            "fda_product_compliance",
            "police_alert_summary",
            "head_deployment_heatmap",
            "head_staffing_summary",
        }:
            raise AuthError("Choose a valid AI insight type.")

        role = str(user["role"])
        agency = user.get("agency")

        if insight_type == "fda_product_compliance":
            if agency != "fda" or not (
                role_has_permission(role, "view_products") or role_has_permission(role, "view_registry")
            ):
                raise AuthError("FDA staff access is required for this insight.", 403)
        elif insight_type == "police_alert_summary":
            if agency != "police" or not role_has_permission(role, "view_registry"):
                raise AuthError("Police registry access is required for this insight.", 403)
        else:
            if not role_has_permission(role, "view_all_users"):
                raise AuthError("Department head access is required for this insight.", 403)

        # Rate limit AI calls per user.
        with self._transaction() as connection:
            self._consume_rate_limit(connection, "ai_insight", str(user["id"]), 20, 3600)

        context = self._build_ai_context(user, insight_type)

        from ai_service import generate_insight

        base_url, api_key, model_name = self._get_ai_config()

        narrative, model, ai_available, error = generate_insight(
            insight_type, context, base_url=base_url, api_key=api_key, model=model_name
        )
        return {
            "insight": insight_type,
            "stats": context.get("stats", {}),
            "narrative": narrative,
            "model": model,
            "ai_available": ai_available,
            "error": error,
            "generated_at": iso_time(utc_now()),
            "disclaimer": "AI-generated summary is advisory only and is not an official record or finding.",
        }

    def assistant_reply(self, user: dict[str, object], question: object) -> dict[str, object]:
        if not isinstance(question, str) or not question.strip():
            raise AuthError("Ask a question.")
        question = question.strip()[:300]

        with self._transaction() as connection:
            self._consume_rate_limit(connection, "ai_assistant", str(user["id"]), 30, 3600)

        dashboard = self.get_dashboard(user)
        context = {
            "role": user.get("role"),
            "agency": user.get("agency"),
            "modules": dashboard.get("modules", []),
            "role_label": dashboard.get("role_label"),
        }
        # Location summary for map-related questions (read-only aggregate).
        try:
            map_data = self.get_map_data(user)
            staff = map_data.get("staff", [])
            located = [s for s in staff if s.get("latitude") is not None]
            context["map_summary"] = {
                "total_staff": len(staff),
                "staff_with_location": len(located),
                "by_agency": {a: sum(1 for s in staff if s.get("agency") == a) for a in {s.get("agency") for s in staff}},
            }
        except AuthError:
            pass
        # Add counts for heads
        if role_has_permission(str(user.get("role", "")), "view_all_users"):
            with self._reader() as connection:
                context["pending_registry_records"] = connection.execute(
                    "SELECT COUNT(*) FROM registry_records WHERE status = 'pending'"
                ).fetchone()[0]
                context["pending_access_requests"] = connection.execute(
                    "SELECT COUNT(*) FROM access_requests WHERE status IN ('pending_verification', 'verified')"
                ).fetchone()[0]

        from ai_service import generate_assistant
        base_url, api_key, model_name = self._get_ai_config()

        answer, model, available, error = generate_assistant(
            question, context, base_url=base_url, api_key=api_key, model=model_name
        )
        return {
            "answer": answer,
            "model": model,
            "ai_available": available,
            "error": error,
        }

    def update_location(self, user: dict[str, object], latitude: object, longitude: object) -> dict[str, object]:
        if user.get("role") == "public":
            raise AuthError("Sign in as staff to share location.", 403)
        try:
            lat = float(latitude)
            lon = float(longitude)
        except (TypeError, ValueError):
            raise AuthError("Invalid location.")
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise AuthError("Invalid location.")
        now = iso_time(utc_now())
        with self._transaction() as connection:
            existing = connection.execute(
                "SELECT 1 FROM staff_profiles WHERE user_id = ?", (user["id"],)
            ).fetchone()
            if existing:
                connection.execute(
                    "UPDATE staff_profiles SET latitude = ?, longitude = ?, location_updated_at = ? WHERE user_id = ?",
                    (lat, lon, now, user["id"]),
                )
            else:
                connection.execute(
                    "INSERT INTO staff_profiles(user_id, deployment, updated_by, updated_at, latitude, longitude, location_updated_at) VALUES (?, '', ?, ?, ?, ?, ?)",
                    (user["id"], user["id"], now, lat, lon, now),
                )
        return {"ok": True, "latitude": lat, "longitude": lon}

    def get_map_data(self, user: dict[str, object]) -> dict[str, object]:
        role = str(user.get("role", ""))
        can_view = (
            role_has_permission(role, "view_all_users")
            or role_has_permission(role, "view_staff_directory")
            or role_has_permission(role, "manage_regional_staff")
            or role_has_permission(role, "manage_department")
        )
        if not can_view:
            raise AuthError("Staff access is required.", 403)
        with self._reader() as connection:
            rows = connection.execute(
                """
                SELECT users.id, users.display_name, users.role, users.agency, users.division,
                       staff_profiles.deployment, staff_profiles.latitude, staff_profiles.longitude,
                       staff_profiles.location_updated_at
                FROM users
                LEFT JOIN staff_profiles ON staff_profiles.user_id = users.id
                WHERE users.role != 'public'
                """
            ).fetchall()
        staff = []
        for row in rows:
            staff.append({
                "id": row["id"],
                "name": row["display_name"],
                "role": normalize_role(str(row["role"])),
                "agency": row["agency"],
                "deployment": row["deployment"] or "",
                "latitude": row["latitude"],
                "longitude": row["longitude"],
                "location_updated_at": row["location_updated_at"],
            })
        # Reports with location (for heat map layers)
        with self._reader() as connection:
            report_rows = connection.execute(
                """
                SELECT reports.id, reports.agency, reports.subject, reports.status, reports.created_at,
                       reports.latitude, reports.longitude, users.display_name
                FROM reports JOIN users ON users.id = reports.reporter_id
                WHERE reports.latitude IS NOT NULL AND reports.longitude IS NOT NULL
                ORDER BY reports.created_at DESC LIMIT 500
                """
            ).fetchall()
            scan_rows = connection.execute(
                """
                SELECT scan_events.id, scan_events.agency, scan_events.subject, scan_events.found,
                       scan_events.created_at, scan_events.latitude, scan_events.longitude, users.display_name
                FROM scan_events JOIN users ON users.id = scan_events.user_id
                WHERE scan_events.latitude IS NOT NULL AND scan_events.longitude IS NOT NULL
                ORDER BY scan_events.created_at DESC LIMIT 500
                """
            ).fetchall()
        reports = [
            {
                "id": r["id"],
                "agency": r["agency"],
                "subject": r["subject"],
                "status": r["status"],
                "created_at": r["created_at"],
                "latitude": r["latitude"],
                "longitude": r["longitude"],
                "reporter": r["display_name"],
            }
            for r in report_rows
        ]
        scans = [
            {
                "id": s["id"],
                "agency": s["agency"],
                "subject": s["subject"],
                "found": bool(s["found"]),
                "created_at": s["created_at"],
                "latitude": s["latitude"],
                "longitude": s["longitude"],
                "scanned_by": s["display_name"],
            }
            for s in scan_rows
        ]
        return {"staff": staff, "reports": reports, "scans": scans, "generated_at": iso_time(utc_now())}

    def log_scan(self, user: dict[str, object], agency: str, subject: object, found: bool) -> None:
        if agency not in AGENCIES:
            return
        if not isinstance(subject, str):
            return
        clean_subject = " ".join(subject.split())[:100]
        if not clean_subject:
            return
        profile = None
        with self._reader() as connection:
            profile = connection.execute("SELECT latitude, longitude FROM staff_profiles WHERE user_id = ?", (user["id"],)).fetchone()
        lat = profile["latitude"] if profile else None
        lon = profile["longitude"] if profile else None
        scan_id = secrets.token_urlsafe(16)
        now = iso_time(utc_now())
        with self._transaction() as connection:
            connection.execute(
                "INSERT INTO scan_events(id, agency, user_id, subject, found, latitude, longitude, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, agency, user["id"], clean_subject, 1 if found else 0, lat, lon, now),
            )

    def _is_department_head(self, user: dict[str, object]) -> bool:
        return role_has_permission(str(user.get("role", "")), "manage_department")

    def _get_ai_config(self) -> tuple[str | None, str | None, str | None]:
        # Database settings take precedence; fall back to environment variables.
        with self._reader() as connection:
            rows = connection.execute("SELECT key, value FROM app_settings WHERE key IN ('freellmapi_base_url', 'freellmapi_api_key', 'freellmapi_model')").fetchall()
        db = {row["key"]: row["value"] for row in rows}
        base_url = (db.get("freellmapi_base_url") or os.environ.get("FREELLMAPI_BASE_URL", "")).strip().rstrip("/")
        api_key = (db.get("freellmapi_api_key") or os.environ.get("FREELLMAPI_API_KEY", "")).strip()
        model = (db.get("freellmapi_model") or os.environ.get("FREELLMAPI_MODEL", "")).strip() or "auto"
        return (base_url or None, api_key or None, model)

    def get_ai_settings(self, user: dict[str, object]) -> dict[str, object]:
        if not self._is_department_head(user):
            raise AuthError("Department head access is required.", 403)
        base_url, api_key, model = self._get_ai_config()
        source = "database" if self._has_db_ai_settings() else "environment"
        masked = None
        if api_key:
            masked = ("*" * max(0, len(api_key) - 4)) + api_key[-4:]
        return {
            "base_url": base_url or "",
            "model": model or "auto",
            "has_key": bool(api_key),
            "key_preview": masked,
            "source": source,
        }

    def _has_db_ai_settings(self) -> bool:
        with self._reader() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM app_settings WHERE key IN ('freellmapi_base_url', 'freellmapi_api_key')"
            ).fetchone()[0]
        return count > 0

    def set_ai_settings(self, actor: dict[str, object], base_url: object, api_key: object, model: object) -> dict[str, object]:
        if not self._is_department_head(actor):
            raise AuthError("Department head access is required.", 403)
        clean_url = "" if base_url is None else str(base_url).strip().rstrip("/")
        clean_key = "" if api_key is None else str(api_key).strip()
        clean_model = "auto" if model is None or not str(model).strip() else str(model).strip()
        if clean_url:
            from urllib.parse import urlsplit

            parsed = urlsplit(clean_url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise AuthError("Enter a valid AI base URL.")
        if clean_key and len(clean_key) < 8:
            raise AuthError("Enter a valid AI API key.")
        if len(clean_url) > 500 or len(clean_key) > 500 or len(clean_model) > 100:
            raise AuthError("AI settings are too long.")

        # Rate limit settings changes.
        with self._transaction() as connection:
            self._consume_rate_limit(connection, "ai_settings", str(actor["id"]), 10, 3600)
            now = iso_time(utc_now())
            pairs = {
                "freellmapi_base_url": clean_url,
                "freellmapi_api_key": clean_key,
                "freellmapi_model": clean_model,
            }
            for key, value in pairs.items():
                if value == "":
                    connection.execute("DELETE FROM app_settings WHERE key = ?", (key,))
                else:
                    connection.execute(
                        """
                        INSERT INTO app_settings(key, value, updated_by, updated_at)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = excluded.value,
                            updated_by = excluded.updated_by,
                            updated_at = excluded.updated_at
                        """,
                        (key, value, actor["id"], now),
                    )
            agency = actor.get("agency")
            if agency in ("police", "fda"):
                connection.execute(
                    """
                    INSERT INTO staff_events(id, agency, actor_id, subject_user_id, action, details, created_at)
                    VALUES (?, ?, ?, NULL, 'ai_settings_updated', ?, ?)
                    """,
                    (secrets.token_urlsafe(16), agency, actor["id"], "updated", now),
                )
        return self.get_ai_settings(actor)

    def clear_ai_settings(self, actor: dict[str, object]) -> None:
        if not self._is_department_head(actor):
            raise AuthError("Department head access is required.", 403)
        with self._transaction() as connection:
            self._consume_rate_limit(connection, "ai_settings", str(actor["id"]), 10, 3600)
            connection.execute("DELETE FROM app_settings WHERE key IN ('freellmapi_base_url', 'freellmapi_api_key', 'freellmapi_model')")
            now = iso_time(utc_now())
            agency = actor.get("agency")
            if agency in ("police", "fda"):
                connection.execute(
                    """
                    INSERT INTO staff_events(id, agency, actor_id, subject_user_id, action, details, created_at)
                    VALUES (?, ?, ?, NULL, 'ai_settings_cleared', '', ?)
                    """,
                    (secrets.token_urlsafe(16), agency, actor["id"], now),
                )

    def _build_ai_context(self, user: dict[str, object], insight_type: str) -> dict[str, object]:
        if insight_type == "fda_product_compliance":
            return self._ai_context_fda_products()
        if insight_type == "police_alert_summary":
            return self._ai_context_police_alerts()
        if insight_type == "head_deployment_heatmap":
            return self._ai_context_head_heatmap()
        return self._ai_context_head_staffing()

    def _ai_context_fda_products(self) -> dict[str, object]:
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        rows = self._find_approved_records("fda", "product")
        records = [self._public_registry_record(row) for row in rows]
        expired: list[dict[str, object]] = []
        expiring_soon: list[dict[str, object]] = []
        missing_registration: list[dict[str, object]] = []
        missing_expiry: list[dict[str, object]] = []
        for record in records:
            details = record.get("details") or {}
            expiry_text = str(details.get("expiry") or "").strip()
            reg_no = str(details.get("registration_no") or "").strip()
            item = {
                "title": record.get("title"),
                "barcode": record.get("identifier"),
                "company": details.get("company"),
                "expiry": expiry_text,
                "registration_no": reg_no,
                "category": details.get("category"),
            }
            if not reg_no:
                missing_registration.append(item)
            parsed_expiry = None
            if expiry_text:
                for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y"):
                    try:
                        parsed_expiry = datetime.strptime(expiry_text, fmt).replace(tzinfo=timezone.utc)
                        break
                    except ValueError:
                        continue
            if parsed_expiry is None:
                if expiry_text:
                    missing_expiry.append(item)
                continue
            if parsed_expiry < now:
                expired.append(item)
            elif (parsed_expiry - now).days <= 30:
                expiring_soon.append(item)
        stats = {
            "total_approved_products": len(records),
            "expired_count": len(expired),
            "expiring_within_30_days_count": len(expiring_soon),
            "missing_registration_count": len(missing_registration),
            "missing_or_unparsed_expiry_count": len(missing_expiry),
        }
        def trim(items: list[dict[str, object]]) -> list[dict[str, object]]:
            return items[:50]
        return {
            "stats": stats,
            "expired_products": trim(expired),
            "expiring_within_30_days": trim(expiring_soon),
            "missing_registration": trim(missing_registration),
        }

    def _ai_context_police_alerts(self) -> dict[str, object]:
        alerts: list[dict[str, str]] = []
        counts: dict[str, int] = {}
        for kind in ("vehicle", "person"):
            for row in self._find_approved_records("police", kind):
                record = self._public_registry_record(row)
                for alert in self._collect_alerts(record):
                    alerts.append({"kind": kind, **alert})
                    counts[alert["level"]] = counts.get(alert["level"], 0) + 1
        stats = {
            "total_alerts": len(alerts),
            "alerts_by_level": counts,
            "approved_vehicles": len(self._find_approved_records("police", "vehicle")),
            "approved_persons": len(self._find_approved_records("police", "person")),
        }
        return {"stats": stats, "alerts": alerts[:50]}

    def _ai_context_head_heatmap(self) -> dict[str, object]:
        # Read aggregate data directly (head permission already verified by caller).
        with self._reader() as connection:
            deployment_rows = connection.execute(
                """
                SELECT COALESCE(staff_profiles.deployment, '') AS deployment, COUNT(*) AS total
                FROM users
                LEFT JOIN staff_profiles ON staff_profiles.user_id = users.id
                WHERE users.role != 'public'
                GROUP BY deployment
                """
            ).fetchall()
            user_rows = connection.execute("SELECT role, agency FROM users").fetchall()
            pending_records = connection.execute("SELECT COUNT(*) FROM registry_records WHERE status = 'pending'").fetchone()[0]
            pending_requests = connection.execute("SELECT COUNT(*) FROM access_requests WHERE status IN ('pending_verification', 'verified')").fetchone()[0]
        by_role: dict[str, int] = {}
        by_agency = {"police": 0, "fda": 0}
        total_users = 0
        for row in user_rows:
            total_users += 1
            role = normalize_role(str(row["role"]))
            by_role[role] = by_role.get(role, 0) + 1
            if row["agency"] in by_agency:
                by_agency[row["agency"]] += 1
        max_total = max((row["total"] for row in deployment_rows), default=1) or 1
        heat_map = [
            {
                "deployment": row["deployment"] or "Unassigned",
                "total": row["total"],
                "intensity": round(row["total"] / max_total, 3),
            }
            for row in deployment_rows
        ]
        heat_map.sort(key=lambda item: item["total"], reverse=True)
        stats = {
            "total_users": total_users,
            "by_agency": by_agency,
            "by_role": by_role,
            "pending_registry_records": pending_records,
            "pending_access_requests": pending_requests,
        }
        return {"stats": stats, "heat_map": heat_map}

    def _ai_context_head_staffing(self) -> dict[str, object]:
        with self._reader() as connection:
            user_rows = connection.execute("SELECT role, agency FROM users").fetchall()
            pending_records = connection.execute("SELECT COUNT(*) FROM registry_records WHERE status = 'pending'").fetchone()[0]
            pending_requests = connection.execute("SELECT COUNT(*) FROM access_requests WHERE status IN ('pending_verification', 'verified')").fetchone()[0]
            report_rows = connection.execute("SELECT agency, COUNT(*) FROM reports GROUP BY agency").fetchall()
        by_role: dict[str, int] = {}
        by_agency = {"police": 0, "fda": 0}
        total_users = 0
        for row in user_rows:
            total_users += 1
            role = normalize_role(str(row["role"]))
            by_role[role] = by_role.get(role, 0) + 1
            if row["agency"] in by_agency:
                by_agency[row["agency"]] += 1
        stats = {
            "total_users": total_users,
            "by_agency": by_agency,
            "by_role": by_role,
            "pending_registry_records": pending_records,
            "pending_access_requests": pending_requests,
            "reports_by_agency": {row[0]: row[1] for row in report_rows},
        }
        return {"stats": stats}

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
        allowed_positions = {
            "police": {
                "field_officer",
                "staff",
                "team_lead",
                "supervisor",
                "regional_supervisor",
                "department_head",
                "head",
                "verifier",
                "auditor",
            },
            "fda": {
                "field_staff",
                "staff",
                "team_lead",
                "supervisor",
                "regional_supervisor",
                "department_head",
                "head",
                "verifier",
                "auditor",
            },
        }
        if (
            not isinstance(agency, str)
            or agency not in AGENCIES
            or not isinstance(position, str)
            or position not in allowed_positions[agency]
        ):
            raise AuthError("Choose an allowed agency and role position.")
        role = f"{agency}_{position}"
        with self._transaction() as connection:
            row = connection.execute("SELECT id, role FROM users WHERE email = ?", (normalized_email,)).fetchone()
            if row is None:
                raise AuthError("That account does not exist. Register it before provisioning.", 404)
            if row["role"] != "public":
                raise AuthError("Only a public account can be provisioned into a department role.", 409)
            connection.execute(
                "UPDATE users SET role = ?, agency = ?, division = ? WHERE id = ?",
                (role, agency, agency, row["id"]),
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
            if not isinstance(subject, str):
                raise AuthError("Enter the vehicle plate or reference.")
            clean_subject = " ".join(subject.split())
            if not 2 <= len(clean_subject) <= 100:
                raise AuthError("Vehicle reference must be between 2 and 100 characters.")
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
            profile = connection.execute("SELECT latitude, longitude FROM staff_profiles WHERE user_id = ?", (user["id"],)).fetchone()
            lat = profile["latitude"] if profile else None
            lon = profile["longitude"] if profile else None
            connection.execute(
                """
                INSERT INTO reports
                    (id, agency, reporter_id, subject, category, details, photo, status, created_at, updated_at, latitude, longitude)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?, ?, ?)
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
                    lat,
                    lon,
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
            "latitude": row["latitude"] if "latitude" in row.keys() else None,
            "longitude": row["longitude"] if "longitude" in row.keys() else None,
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
        if agency == "police" and (
            user["agency"] != "police"
            or not (
                role_has_permission(user["role"], "view_vehicles")
                or role_has_permission(user["role"], "view_reports")
                or role_has_permission(user["role"], "view_team_reports")
                or role_has_permission(user["role"], "view_regional_reports")
            )
        ):
            raise AuthError("Approved Police staff access is required.", 403)
        reviewer = (
            agency == "fda"
            and user["agency"] == "fda"
            and (
                role_has_permission(user["role"], "view_team_concerns")
                or role_has_permission(user["role"], "view_regional_concerns")
                or role_has_permission(user["role"], "view_concerns")
            )
        ) or (
            agency == "police"
            and user["agency"] == "police"
            and (
                role_has_permission(user["role"], "view_reports")
                or role_has_permission(user["role"], "view_team_reports")
                or role_has_permission(user["role"], "view_regional_reports")
            )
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
