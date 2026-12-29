from __future__ import annotations

import argparse
import json
import os
import re
import secrets
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from auth_store import AuthError, AuthStore, role_has_permission


ROOT = Path(__file__).resolve().parent
HOST = os.environ.get("VEDID_HOST", "127.0.0.1")
PORT = int(os.environ.get("VEDID_PORT") or os.environ.get("PORT") or "8766")
COOKIE_NAME = "vedid_session"
COOKIE_SECURE = os.environ.get("VEDID_COOKIE_SECURE") == "1"
PUBLIC_ORIGIN = os.environ.get(
    "VEDID_PUBLIC_ORIGIN", os.environ.get("RENDER_EXTERNAL_URL", "")
).rstrip("/")
MAX_BODY_SIZE = 3_000_000
ACCESS_ACTION = re.compile(r"^/api/access-requests/([A-Za-z0-9_-]{1,100})/(verify|approve|reject)$")
REPORT_STATUS = re.compile(r"^/api/reports/([A-Za-z0-9_-]{1,100})/status$")
REPORT_PHOTO = re.compile(r"^/api/reports/([A-Za-z0-9_-]{1,100})/photo$")
STAFF_ACTION = re.compile(r"^/api/staff/([A-Za-z0-9_-]{1,100})/(deployment|remove)$")
REGISTRY_REVIEW = re.compile(r"^/api/registry/([A-Za-z0-9_-]{1,100})/(approve|reject)$")


def default_database_path() -> Path:
    override = os.environ.get("VEDID_DB_PATH")
    if override:
        return Path(override).expanduser().resolve()
    app_data = os.environ.get("LOCALAPPDATA")
    if app_data:
        parent = Path(app_data) / "VED-ID"
    else:
        parent = Path.home() / ".local" / "share" / "VED-ID"
    return parent / "vedid.sqlite3"


AUTH_STORE = AuthStore(default_database_path())


class VEDIDServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class VEDIDHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "img-src 'self' https://presidency.gov.gh blob: data:; "
            "style-src 'self'; script-src 'self'; connect-src 'self'; "
            "font-src 'self' data:; worker-src 'self'; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; "
            "frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header(
            "Permissions-Policy",
            "camera=(self), geolocation=(), microphone=()",
        )
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, fmt: str, *args: object) -> None:
        # Do not log request URLs, which may contain user-entered search terms.
        print(f"VED-ID request from {self.client_address[0]}")

    def _send_json(
        self,
        status: int,
        payload: dict[str, object] | list[object] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for name, value in extra_headers.items():
                self.send_header(name, value)
        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _error(self, error: AuthError) -> None:
        headers = {}
        if error.retry_after is not None:
            headers["Retry-After"] = str(error.retry_after)
        self._send_json(error.status, {"error": str(error)}, headers)

    def _read_json(self) -> dict[str, object]:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise AuthError("Send this request as JSON.", 415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise AuthError("Invalid request body.", 400) from exc
        if length < 1 or length > MAX_BODY_SIZE:
            raise AuthError("Request body is missing or larger than 3 MB.", 413)
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthError("Invalid JSON request body.", 400) from exc
        if not isinstance(payload, dict):
            raise AuthError("Request body must be a JSON object.", 400)
        return payload

    def _check_origin(self) -> None:
        origin = self.headers.get("Origin")
        if not origin:
            return
        expected = PUBLIC_ORIGIN or (
            f"{'https' if COOKIE_SECURE else 'http'}://{self.headers.get('Host', '')}"
        )
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() != urlsplit(expected).netloc.lower():
            raise AuthError("Cross-origin requests are not allowed.", 403)
        if origin.rstrip("/").lower() != expected.lower():
            raise AuthError("Cross-origin requests are not allowed.", 403)

    def _raw_session_token(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _current_session(self) -> tuple[dict[str, object], str] | None:
        return AUTH_STORE.get_session(self._raw_session_token())

    def _require_user(self) -> tuple[dict[str, object], str]:
        session = self._current_session()
        if session is None:
            raise AuthError("Sign in to continue.", 401)
        return session

    def _require_csrf(self) -> tuple[dict[str, object], str]:
        user, expected = self._require_user()
        supplied = self.headers.get("X-CSRF-Token", "")
        if not supplied or not secrets.compare_digest(supplied, expected):
            raise AuthError("Session security check failed. Refresh and try again.", 403)
        return user, expected

    def _set_session_cookie(self, token: str, max_age: int = 12 * 60 * 60) -> dict[str, str]:
        value = f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        if COOKIE_SECURE:
            value += "; Secure"
        return {"Set-Cookie": value}

    def _clear_session_cookie(self) -> dict[str, str]:
        value = f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
        if COOKIE_SECURE:
            value += "; Secure"
        return {"Set-Cookie": value}

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/api/auth/me":
                session = self._current_session()
                if session is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sign in to continue."})
                    return
                user, csrf_token = session
                self._send_json(HTTPStatus.OK, {"user": user, "csrf_token": csrf_token})
                return

            if path == "/api/access-requests":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_access_requests(user))
                return

            if path == "/api/staff/directory":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_staff_directory(user))
                return

            if path == "/api/staff/audit":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_staff_audit(user))
                return

            if path == "/api/message-recipients":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_message_recipients(user))
                return

            if path == "/api/messages":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_messages(user))
                return

            if path == "/api/dashboard":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.get_dashboard(user))
                return

            if path == "/api/overview":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.get_organization_overview(user))
                return

            if path == "/api/map":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.get_map_data(user))
                return

            if path == "/api/settings/ai":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.get_ai_settings(user))
                return

            if path == "/api/registry/search":
                user, _ = self._require_user()
                query_values = parse_qs(urlsplit(self.path).query)
                kind = query_values.get("kind", [""])[0]
                query = query_values.get("q", [""])[0][:100]
                record = AUTH_STORE.search_registry(user, kind, query)
                try:
                    AUTH_STORE.log_scan(user, user.get("agency", "police") or "police", query, record is not None)
                except Exception:
                    pass
                self._send_json(HTTPStatus.OK, {"record": record})
                return

            if path == "/api/registry/mine":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_my_registry_records(user))
                return

            if path == "/api/registry/pending":
                user, _ = self._require_user()
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_pending_registry_records(user))
                return

            if path in {"/api/reports/police", "/api/reports/fda"}:
                user, _ = self._require_user()
                agency = "police" if path.endswith("/police") else "fda"
                self._send_json(HTTPStatus.OK, AUTH_STORE.list_reports(user, agency))
                return

            photo_match = REPORT_PHOTO.fullmatch(path)
            if photo_match:
                user, _ = self._require_user()
                photo = AUTH_STORE.get_report_photo(user, photo_match.group(1))
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(photo)))
                self.send_header("Cache-Control", "private, no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(photo)
                return

            if path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
                return
            super().do_GET()
        except AuthError as error:
            self._error(error)

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            self._check_origin()
            payload = self._read_json()

            if path == "/api/auth/register":
                user, token, csrf_token = AUTH_STORE.register(
                    payload.get("email"),
                    payload.get("display_name"),
                    payload.get("password"),
                    payload.get("division"),
                    self.client_address[0],
                )
                self._send_json(
                    HTTPStatus.CREATED,
                    {"user": user, "csrf_token": csrf_token},
                    self._set_session_cookie(token),
                )
                return

            if path == "/api/auth/login":
                user, token, csrf_token = AUTH_STORE.login(
                    payload.get("email"),
                    payload.get("password"),
                    payload.get("division"),
                    self.client_address[0],
                    self._raw_session_token(),
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"user": user, "csrf_token": csrf_token},
                    self._set_session_cookie(token),
                )
                return

            if path == "/api/auth/logout":
                self._require_csrf()
                AUTH_STORE.logout(self._raw_session_token())
                self._send_json(
                    HTTPStatus.NO_CONTENT,
                    extra_headers=self._clear_session_cookie(),
                )
                return

            if path == "/api/access-requests":
                user, _ = self._require_csrf()
                result = AUTH_STORE.create_access_request(
                    user, payload.get("agency"), payload.get("reason")
                )
                self._send_json(HTTPStatus.CREATED, result)
                return

            if path == "/api/staff/invitations":
                user, _ = self._require_csrf()
                result = AUTH_STORE.invite_staff_member(
                    user, payload.get("email"), payload.get("reason")
                )
                self._send_json(HTTPStatus.CREATED, result)
                return

            staff_match = STAFF_ACTION.fullmatch(path)
            if staff_match:
                user, _ = self._require_csrf()
                target_id, action = staff_match.groups()
                if action == "deployment":
                    result = AUTH_STORE.update_staff_deployment(
                        user, target_id, payload.get("deployment")
                    )
                    self._send_json(HTTPStatus.OK, result)
                else:
                    AUTH_STORE.remove_staff_access(user, target_id)
                    self._send_json(HTTPStatus.NO_CONTENT)
                return

            if path == "/api/messages":
                user, _ = self._require_csrf()
                result = AUTH_STORE.send_message(
                    user, payload.get("recipient_id"), payload.get("body")
                )
                self._send_json(HTTPStatus.CREATED, result)
                return

            if path == "/api/registry":
                user, _ = self._require_csrf()
                result = AUTH_STORE.create_registry_record(
                    user, payload.get("kind"), payload.get("data")
                )
                self._send_json(HTTPStatus.CREATED, result)
                return

            if path == "/api/registry/check":
                user, _ = self._require_csrf()
                result = AUTH_STORE.check_vehicle_and_driver(
                    user, payload.get("plate"), payload.get("presented_license")
                )
                try:
                    AUTH_STORE.log_scan(user, user.get("agency", "police") or "police", payload.get("plate"), bool(result.get("record")))
                except Exception:
                    pass
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/ai/insights":
                user, _ = self._require_csrf()
                result = AUTH_STORE.get_ai_insight(user, payload.get("insight"))
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/ai/assist":
                user, _ = self._require_csrf()
                result = AUTH_STORE.assistant_reply(user, payload.get("question"))
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/location":
                user, _ = self._require_csrf()
                result = AUTH_STORE.update_location(user, payload.get("latitude"), payload.get("longitude"))
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/settings/ai":
                user, _ = self._require_csrf()
                result = AUTH_STORE.set_ai_settings(
                    user,
                    payload.get("base_url"),
                    payload.get("api_key"),
                    payload.get("model"),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/settings/ai/clear":
                user, _ = self._require_csrf()
                AUTH_STORE.clear_ai_settings(user)
                self._send_json(HTTPStatus.NO_CONTENT)
                return

            registry_match = REGISTRY_REVIEW.fullmatch(path)
            if registry_match:
                user, _ = self._require_csrf()
                action = "approve" if registry_match.group(2) == "approve" else "reject"
                result = AUTH_STORE.review_registry_record(
                    user, registry_match.group(1), action, payload.get("note", "")
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path in {"/api/reports/police", "/api/reports/fda"}:
                user, _ = self._require_csrf()
                agency = "police" if path.endswith("/police") else "fda"
                result = AUTH_STORE.create_report(
                    user,
                    agency,
                    payload.get("subject"),
                    payload.get("category"),
                    payload.get("details"),
                    payload.get("photo_data"),
                )
                self._send_json(HTTPStatus.CREATED, result)
                return

            status_match = REPORT_STATUS.fullmatch(path)
            if status_match:
                user, _ = self._require_csrf()
                result = AUTH_STORE.update_report_status(
                    user,
                    status_match.group(1),
                    payload.get("status"),
                    payload.get("note", ""),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            match = ACCESS_ACTION.fullmatch(path)
            if match:
                user, _ = self._require_csrf()
                result = AUTH_STORE.review_access_request(
                    user,
                    match.group(1),
                    match.group(2),
                    payload.get("note", ""),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})
        except AuthError as error:
            self._error(error)

    def do_HEAD(self) -> None:
        if urlsplit(self.path).path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, None)
            return
        super().do_HEAD()


def provision_reviewer(email: str, agency: str, position: str) -> None:
    AUTH_STORE.grant_reviewer(email, agency, position)
    print(f"Provisioned {agency} {position} access for {email.strip().lower()}.")


def run_server() -> None:
    if HOST not in {"127.0.0.1", "::1", "localhost"} and not COOKIE_SECURE:
        raise SystemExit(
            "Refusing non-local access without secure cookies. "
            "Use an HTTPS reverse proxy and set VEDID_COOKIE_SECURE=1."
        )
    server = VEDIDServer((HOST, PORT), VEDIDHandler)
    scheme = "https" if COOKIE_SECURE else "http"
    print(f"VED-ID is running at {PUBLIC_ORIGIN or f'{scheme}://{HOST}:{PORT}'}")
    print(f"Account database: {AUTH_STORE.database_path}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping VED-ID.")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="VED-ID local full-stack prototype")
    commands = parser.add_subparsers(dest="command")
    provision = commands.add_parser(
        "provision-reviewer",
        help="Assign a reviewer role to an already registered account",
    )
    provision.add_argument("--email", required=True)
    provision.add_argument("--agency", required=True, choices=("police", "fda"))
    provision.add_argument(
        "--position",
        required=True,
        choices=(
            "field_officer",
            "field_staff",
            "staff",
            "team_lead",
            "supervisor",
            "regional_supervisor",
            "department_head",
            "head",
            "verifier",
            "auditor",
        ),
    )
    args = parser.parse_args()

    try:
        if args.command == "provision-reviewer":
            provision_reviewer(args.email, args.agency, args.position)
            return
        run_server()
    except AuthError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
