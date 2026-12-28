import http.cookiejar
import base64
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import server
from auth_store import AuthError, AuthStore


PASSWORD = "correct horse battery staple 4"


class AuthStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.store = AuthStore(Path(self.temporary_directory.name) / "users.sqlite3", iterations=2_000)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def register(self, email):
        return self.store.register(email, "Demo User", PASSWORD, "police", "127.0.0.1")

    def test_passwords_are_hashed_and_sessions_revoke(self):
        user, token, csrf = self.register("user@example.test")
        self.assertEqual(user["role"], "public")
        self.assertNotEqual(token, csrf)
        with self.store._reader() as connection:
            stored = connection.execute(
                "SELECT password_hash FROM users WHERE email = ?",
                ("user@example.test",),
            ).fetchone()["password_hash"]
        self.assertNotIn(PASSWORD, stored)
        self.assertTrue(self.store.get_session(token))
        self.store.logout(token)
        self.assertIsNone(self.store.get_session(token))

    def test_enrollment_requires_two_different_department_reviewers(self):
        applicant, applicant_token, _ = self.register("applicant@example.test")
        verifier, verifier_token, _ = self.register("verifier@example.test")
        head, head_token, _ = self.register("head@example.test")
        self.store.grant_reviewer(verifier["email"], "police", "verifier")
        self.store.grant_reviewer(head["email"], "police", "head")
        verifier = self.store.get_session(verifier_token)[0]
        head = self.store.get_session(head_token)[0]

        request = self.store.create_access_request(
            applicant, "police", "I am requesting authorized department access."
        )
        verified = self.store.review_access_request(verifier, request["id"], "verify")
        self.assertEqual(verified["status"], "verified")
        with self.assertRaises(AuthError):
            self.store.review_access_request(verifier, request["id"], "approve")

        approved = self.store.review_access_request(head, request["id"], "approve")
        self.assertEqual(approved["status"], "approved")
        refreshed = self.store.get_session(applicant_token)[0]
        self.assertEqual(refreshed["role"], "police_staff")
        with self.store._reader() as connection:
            assigned = connection.execute(
                "SELECT role, agency FROM users WHERE id = ?", (applicant["id"],)
            ).fetchone()
        self.assertEqual((assigned["role"], assigned["agency"]), ("police_staff", "police"))

    def test_signup_validation_and_throttle(self):
        with self.assertRaises(AuthError):
            self.store.register("bad", "Test User", PASSWORD, "police", "10.0.0.1")
        with self.assertRaises(AuthError):
            self.store.register("short@example.test", "Test User", "weak", "police", "10.0.0.1")
        for index in range(5):
            self.store.register(
                f"person{index}@example.test",
                "Demo User",
                PASSWORD,
                "police",
                "10.0.0.2",
            )
        with self.assertRaises(AuthError) as error:
            self.store.register("sixth@example.test", "Demo User", PASSWORD, "police", "10.0.0.2")
        self.assertEqual(error.exception.status, 429)

    def test_registry_records_need_approval_before_search(self):
        officer, officer_token, _ = self.store.register(
            "officer@example.test", "Officer", PASSWORD, "police", "10.0.0.40"
        )
        head, head_token, _ = self.store.register(
            "head@example.test", "Head", PASSWORD, "police", "10.0.0.41"
        )
        for user_id, role in (
            (officer["id"], "police_field_officer"),
            (head["id"], "police_department_head"),
        ):
            with self.store._transaction() as connection:
                connection.execute(
                    "UPDATE users SET role = ?, agency = ? WHERE id = ?",
                    (role, "police", user_id),
                )
        officer = self.store.get_session(officer_token)[0]
        head = self.store.get_session(head_token)[0]
        record = self.store.create_registry_record(
            officer,
            "vehicle",
            {"plate": "GR 1234-24", "make": "Toyota", "model": "Corolla", "registration_status": "Valid"},
        )
        self.assertEqual(record["status"], "pending")
        self.assertIsNone(self.store.search_registry(officer, "vehicle", "gr123424"))
        self.assertEqual(len(self.store.list_pending_registry_records(head)), 1)
        approved = self.store.review_registry_record(head, record["id"], "approve", "Checked source.")
        self.assertEqual(approved["status"], "approved")
        found = self.store.search_registry(officer, "vehicle", "gr123424")
        self.assertEqual(found["title"], "GR 1234-24")
        reopened = AuthStore(self.store.database_path, iterations=2_000)
        self.assertEqual(reopened.search_registry(officer, "vehicle", "GR 1234-24")["title"], "GR 1234-24")

    def test_registration_never_grants_staff_role_automatically(self):
        user, _, _ = self.store.register(
            "boss@example.test", "Head", PASSWORD, "police", "10.0.0.30"
        )
        self.assertEqual(user["role"], "public")
        self.assertIsNone(user["agency"])

    def test_head_invitation_preserves_two_person_approval_and_staff_controls(self):
        candidate, candidate_token, _ = self.store.register(
            "candidate@example.test", "Candidate", PASSWORD, "police", "10.0.0.10"
        )
        verifier, verifier_token, _ = self.store.register(
            "verifier@example.test", "Verifier", PASSWORD, "police", "10.0.0.11"
        )
        head, head_token, _ = self.store.register(
            "head@example.test", "Head", PASSWORD, "police", "10.0.0.12"
        )
        self.store.grant_reviewer(verifier["email"], "police", "verifier")
        self.store.grant_reviewer(head["email"], "police", "head")
        verifier = self.store.get_session(verifier_token)[0]
        head = self.store.get_session(head_token)[0]

        request = self.store.invite_staff_member(
            head, candidate["email"], "Assign candidate to patrol team."
        )
        with self.assertRaises(AuthError):
            self.store.review_access_request(head, request["id"], "approve")
        self.store.review_access_request(verifier, request["id"], "verify")
        self.store.review_access_request(head, request["id"], "approve")
        active_candidate = self.store.get_session(candidate_token)[0]
        self.assertEqual(active_candidate["role"], "police_staff")

        report = self.store.create_report(
            active_candidate,
            "police",
            "GR 4821-24",
            "Registration record needs checking",
            "A fictional sample record needs supervisor review.",
        )
        self.store.update_report_status(
            head, report["id"], "under_review", "Reviewed the fictional sample."
        )
        case = self.store.list_reports(active_candidate, "police")[0]
        self.assertEqual(case["events"][-1]["note"], "Reviewed the fictional sample.")
        self.assertEqual(case["events"][-1]["actor_role"], "police_head")

        assignment = self.store.update_staff_deployment(
            head, candidate["id"], "Central station · Unit 4"
        )
        self.assertEqual(assignment["deployment"], "Central station · Unit 4")
        directory = self.store.list_staff_directory(head)
        candidate_row = next(row for row in directory if row["id"] == candidate["id"])
        self.assertEqual(candidate_row["deployment"], "Central station · Unit 4")

        self.store.remove_staff_access(head, candidate["id"])
        self.assertIsNone(self.store.get_session(candidate_token))
        with self.store._reader() as connection:
            row = connection.execute(
                "SELECT role, agency FROM users WHERE id = ?", (candidate["id"],)
            ).fetchone()
        self.assertEqual((row["role"], row["agency"]), ("public", None))
        with self.assertRaises(AuthError):
            self.store.list_staff_directory(active_candidate)

    def test_staff_messages_are_private_and_cross_department_is_head_only(self):
        def create_staff(email, agency, role):
            user, token, _ = self.store.register(
                email, email.split("@")[0], PASSWORD, agency, "10.0.0.20"
            )
            with self.store._transaction() as connection:
                connection.execute(
                    "UPDATE users SET role = ?, agency = ? WHERE id = ?",
                    (role, agency, user["id"]),
                )
            return self.store.get_session(token)[0]

        police_staff = create_staff("police-staff@example.test", "police", "police_staff")
        police_lead = create_staff("police-lead@example.test", "police", "police_team_lead")
        police_head = create_staff("police-head@example.test", "police", "police_head")
        fda_staff = create_staff("fda-staff@example.test", "fda", "fda_staff")
        fda_head = create_staff("fda-head@example.test", "fda", "fda_head")

        recipients = self.store.list_message_recipients(police_staff)
        self.assertEqual({row["id"] for row in recipients}, {police_lead["id"]})
        with self.assertRaises(AuthError):
            self.store.send_message(
                police_staff, fda_staff["id"], "Cross-department staff message."
            )
        with self.assertRaises(AuthError):
            self.store.send_message(
                police_staff, police_head["id"], "Skip-level staff message."
            )

        same_agency = self.store.send_message(
            police_staff, police_lead["id"], "Same-agency chain update."
        )
        cross_head = self.store.send_message(
            police_head, fda_head["id"], "Head-to-head coordination."
        )
        self.assertEqual(
            {message["id"] for message in self.store.list_messages(police_staff)},
            {same_agency["id"]},
        )
        self.assertEqual(
            {message["id"] for message in self.store.list_messages(fda_head)},
            {cross_head["id"]},
        )
        with self.assertRaises(AuthError):
            self.store.list_messages(
                {"id": "public", "agency": None, "role": "public"}
            )

    def test_product_concerns_are_persisted_and_private_until_reviewer_access(self):
        reporter, _, _ = self.store.register(
            "reporter@example.test", "Customer", PASSWORD, "fda", "10.0.0.3"
        )
        other_user, _, _ = self.store.register(
            "other@example.test", "Other Customer", PASSWORD, "fda", "10.0.0.4"
        )
        photo = "data:image/jpeg;base64," + base64.b64encode(b"\xff\xd8\xffsample").decode("ascii")
        report = self.store.create_report(
            reporter,
            "fda",
            "Demo food package",
            "Possible expired product — check the label",
            "The printed date appears unclear on the outside package.",
            photo,
        )
        self.assertTrue(report["has_photo"])
        self.assertEqual(len(self.store.list_reports(reporter, "fda")), 1)
        self.assertEqual(self.store.list_reports(other_user, "fda"), [])
        with self.assertRaises(AuthError):
            self.store.get_report_photo(other_user, report["id"])

        head, head_token, _ = self.store.register(
            "fda-head@example.test", "FDA Head", PASSWORD, "fda", "10.0.0.5"
        )
        self.store.grant_reviewer(head["email"], "fda", "head")
        head = self.store.get_session(head_token)[0]
        self.assertEqual(len(self.store.list_reports(head, "fda")), 1)
        self.store.update_report_status(head, report["id"], "under_review", "Initial review.")
        self.assertEqual(self.store.list_reports(reporter, "fda")[0]["status"], "under_review")
        history = self.store.list_reports(reporter, "fda")[0]["events"]
        self.assertEqual(history[-1]["note"], "Initial review.")
        self.assertEqual(history[-1]["actor_role"], "fda_head")
        with self.store._reader() as connection:
            event_count = connection.execute(
                "SELECT COUNT(*) FROM report_events WHERE report_id = ?",
                (report["id"],),
            ).fetchone()[0]
        self.assertEqual(event_count, 2)


class BackendHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary_directory = tempfile.TemporaryDirectory()
        cls.original_store = server.AUTH_STORE
        server.AUTH_STORE = AuthStore(
            Path(cls.temporary_directory.name) / "http.sqlite3",
            iterations=2_000,
        )
        cls.httpd = server.VEDIDServer(("127.0.0.1", 0), server.VEDIDHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)
        server.AUTH_STORE = cls.original_store
        cls.temporary_directory.cleanup()

    def setUp(self):
        self.cookies = http.cookiejar.CookieJar()
        self.client = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookies)
        )

    def request(self, path, method="GET", body=None, csrf=None, origin=None):
        headers = {"Origin": origin or self.base_url}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        if csrf:
            headers["X-CSRF-Token"] = csrf
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            response = self.client.open(request, timeout=3)
        except urllib.error.HTTPError as error:
            response = error
        payload = response.read()
        return response.code, json.loads(payload) if payload else None

    def register(self, email, division="police"):
        return self.request(
            "/api/auth/register",
            "POST",
            {
                "email": email,
                "display_name": "Test Account",
                "password": PASSWORD,
                "division": division,
            },
        )

    def test_features_are_blocked_until_signed_in_and_police_role_is_approved(self):
        self.assertEqual(self.request("/api/registry/search?kind=product")[0], 401)
        self.assertEqual(self.request("/api/registry/search?kind=vehicle")[0], 401)

        code, registration = self.register("applicant@example.test")
        self.assertEqual(code, 201)
        self.assertEqual(registration["user"]["role"], "public")
        self.assertEqual(self.request("/api/registry/search?kind=product&q=VED-FOOD-001")[0], 403)
        self.assertEqual(self.request("/api/registry/search?kind=vehicle&q=GR%204821-24")[0], 403)

        code, no_csrf = self.request(
            "/api/access-requests",
            "POST",
            {"agency": "police", "reason": "Requesting verified Police team access."},
        )
        self.assertEqual(code, 403)
        self.assertIn("Session security check failed", no_csrf["error"])

        code, access_request = self.request(
            "/api/access-requests",
            "POST",
            {"agency": "police", "reason": "Requesting verified Police team access."},
            csrf=registration["csrf_token"],
        )
        self.assertEqual(code, 201)
        request_id = access_request["id"]

        verifier, _, _ = server.AUTH_STORE.register(
            "verifier@example.test", "Verifier", PASSWORD, "police", "127.0.0.1"
        )
        head, _, _ = server.AUTH_STORE.register(
            "head@example.test", "Department Head", PASSWORD, "police", "127.0.0.1"
        )
        server.AUTH_STORE.grant_reviewer(verifier["email"], "police", "verifier")
        server.AUTH_STORE.grant_reviewer(head["email"], "police", "head")

        self.request("/api/auth/logout", "POST", {}, csrf=registration["csrf_token"])
        self.cookies.clear()
        _, verifier_login = self.request(
            "/api/auth/login",
            "POST",
            {"email": verifier["email"], "password": PASSWORD, "division": "police"},
        )
        code, _ = self.request(
            f"/api/access-requests/{request_id}/verify",
            "POST",
            {},
            csrf=verifier_login["csrf_token"],
        )
        self.assertEqual(code, 200)
        code, _ = self.request(
            f"/api/access-requests/{request_id}/approve",
            "POST",
            {},
            csrf=verifier_login["csrf_token"],
        )
        self.assertEqual(code, 403)

        self.request("/api/auth/logout", "POST", {}, csrf=verifier_login["csrf_token"])
        self.cookies.clear()
        _, head_login = self.request(
            "/api/auth/login",
            "POST",
            {"email": head["email"], "password": PASSWORD, "division": "police"},
        )
        code, approved = self.request(
            f"/api/access-requests/{request_id}/approve",
            "POST",
            {},
            csrf=head_login["csrf_token"],
        )
        self.assertEqual(code, 200)
        self.assertEqual(approved["status"], "approved")
        self.request("/api/auth/logout", "POST", {}, csrf=head_login["csrf_token"])
        self.cookies.clear()
        _, applicant_login = self.request(
            "/api/auth/login",
            "POST",
            {"email": "applicant@example.test", "password": PASSWORD, "division": "police"},
        )
        self.assertEqual(self.request("/api/registry/search?kind=vehicle&q=GR%204821-24")[0], 200)
        code, vehicle = self.request("/api/registry/search?kind=vehicle&q=gr482124")
        self.assertEqual(code, 200)
        self.assertIsNone(vehicle["record"])

    def test_cross_origin_mutation_is_rejected(self):
        code, body = self.request(
            "/api/auth/register",
            "POST",
            {
                "email": "cross-origin@example.test",
                "display_name": "Test Account",
                "password": PASSWORD,
                "division": "fda",
            },
            origin="https://attacker.example",
        )
        self.assertEqual(code, 403)
        self.assertIn("Cross-origin", body["error"])

    def test_head_management_endpoints_keep_verification_and_revoke_removed_sessions(self):
        candidate, candidate_token, _ = server.AUTH_STORE.register(
            "candidate-http@example.test",
            "Candidate",
            PASSWORD,
            "police",
            "10.0.0.21",
        )
        head, _, _ = server.AUTH_STORE.register(
            "head-http@example.test", "Head", PASSWORD, "police", "10.0.0.22"
        )
        verifier, verifier_token, _ = server.AUTH_STORE.register(
            "verifier-http@example.test", "Verifier", PASSWORD, "police", "10.0.0.23"
        )
        server.AUTH_STORE.grant_reviewer(head["email"], "police", "head")
        server.AUTH_STORE.grant_reviewer(verifier["email"], "police", "verifier")
        verifier = server.AUTH_STORE.get_session(verifier_token)[0]

        _, head_login = self.request(
            "/api/auth/login",
            "POST",
            {"email": head["email"], "password": PASSWORD, "division": "police"},
        )
        code, invitation = self.request(
            "/api/staff/invitations",
            "POST",
            {
                "email": candidate["email"],
                "reason": "Assign candidate to a patrol unit.",
            },
            csrf=head_login["csrf_token"],
        )
        self.assertEqual(code, 201)
        with self.assertRaises(AuthError):
            server.AUTH_STORE.review_access_request(head, invitation["id"], "approve")
        server.AUTH_STORE.review_access_request(verifier, invitation["id"], "verify")
        code, _ = self.request(
            f"/api/access-requests/{invitation['id']}/approve",
            "POST",
            {},
            csrf=head_login["csrf_token"],
        )
        self.assertEqual(code, 200)

        code, roster = self.request("/api/staff/directory")
        self.assertEqual(code, 200)
        self.assertIn(candidate["id"], {member["id"] for member in roster})
        code, deployment = self.request(
            f"/api/staff/{candidate['id']}/deployment",
            "POST",
            {"deployment": "Central station · Unit 4"},
            csrf=head_login["csrf_token"],
        )
        self.assertEqual(code, 200)
        self.assertEqual(deployment["deployment"], "Central station · Unit 4")
        code, audit = self.request("/api/staff/audit")
        self.assertEqual(code, 200)
        self.assertTrue(any(event["action"] == "deployment_updated" for event in audit))

        code, _ = self.request(
            f"/api/staff/{candidate['id']}/remove",
            "POST",
            {},
            csrf=head_login["csrf_token"],
        )
        self.assertEqual(code, 204)
        self.assertIsNone(server.AUTH_STORE.get_session(candidate_token))

    def test_staff_messages_are_private_and_restricted_to_division_colleagues(self):
        police_staff, _, _ = server.AUTH_STORE.register(
            "message-police@example.test", "Police staff", PASSWORD, "police", "10.0.0.31"
        )
        police_lead, _, _ = server.AUTH_STORE.register(
            "message-police-lead@example.test", "Police lead", PASSWORD, "police", "10.0.0.34"
        )
        police_head, _, _ = server.AUTH_STORE.register(
            "message-police-head@example.test", "Police head", PASSWORD, "police", "10.0.0.32"
        )
        fda_staff, _, _ = server.AUTH_STORE.register(
            "message-fda@example.test", "FDA staff", PASSWORD, "fda", "10.0.0.33"
        )
        for user, agency, role in (
            (police_staff, "police", "police_staff"),
            (police_lead, "police", "police_team_lead"),
            (police_head, "police", "police_head"),
            (fda_staff, "fda", "fda_staff"),
        ):
            with server.AUTH_STORE._transaction() as connection:
                connection.execute(
                    "UPDATE users SET agency = ?, role = ? WHERE id = ?",
                    (agency, role, user["id"]),
                )

        _, staff_login = self.request(
            "/api/auth/login",
            "POST",
            {"email": police_staff["email"], "password": PASSWORD, "division": "police"},
        )
        _, recipients = self.request("/api/message-recipients")
        recipient_ids = {row["id"] for row in recipients}
        self.assertIn(police_lead["id"], recipient_ids)
        self.assertNotIn(police_head["id"], recipient_ids)
        self.assertNotIn(police_staff["id"], recipient_ids)
        self.assertTrue(all(row["agency"] == "police" for row in recipients))
        code, message = self.request(
            "/api/messages",
            "POST",
            {"recipient_id": police_lead["id"], "body": "Checkpoint handoff to team lead."},
            csrf=staff_login["csrf_token"],
        )
        self.assertEqual(code, 201)
        code, messages = self.request("/api/messages")
        self.assertEqual(code, 200)
        self.assertEqual(messages[0]["id"], message["id"])
        self.assertEqual(messages[0]["body"], "Checkpoint handoff to team lead.")

        self.request("/api/auth/logout", "POST", {}, csrf=staff_login["csrf_token"])
        self.cookies.clear()
        _, fda_login = self.request(
            "/api/auth/login",
            "POST",
            {"email": fda_staff["email"], "password": PASSWORD, "division": "fda"},
        )
        self.assertEqual(self.request("/api/messages")[0], 200)
        self.assertEqual(self.request("/api/messages")[1], [])
        self.assertEqual(
            self.request(
                "/api/messages",
                "POST",
                {"recipient_id": police_head["id"], "body": "Not authorized cross-division."},
                csrf=fda_login["csrf_token"],
            )[0],
            403,
        )

    def test_fda_division_can_use_product_tools_but_not_police_tools(self):
        code, registration = self.register("fda-user@example.test", division="fda")
        self.assertEqual(code, 201)
        self.assertEqual(registration["user"]["division"], "fda")
        self.assertEqual(self.request("/api/registry/search?kind=product&q=VED-FOOD-001")[0], 200)
        self.assertEqual(self.request("/api/registry/search?kind=vehicle&q=GR%204821-24")[0], 403)
        code, report = self.request(
            "/api/reports/fda",
            "POST",
            {
                "subject": "Demo product",
                "category": "Packaging or label concern",
                "details": "The package label needs a closer review.",
            },
            csrf=registration["csrf_token"],
        )
        self.assertEqual(code, 201)
        self.assertEqual(self.request("/api/reports/fda")[1][0]["id"], report["id"])


if __name__ == "__main__":
    unittest.main()
