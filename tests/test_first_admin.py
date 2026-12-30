"""First-admin setup and approval tests. Never read or modify the real project's auth.db."""
import importlib.util
import io
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials


PROJECT = Path(__file__).resolve().parents[1]
PASSWORD = "LocalTest!Password42"


def request(origin="http://localhost:5173", host="127.0.0.1:8000",
            client="127.0.0.1"):
    headers = [(b"host", host.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    return Request({
        "type": "http", "method": "POST", "path": "/api/auth/register",
        "headers": headers, "client": (client, 12345),
        "server": ("127.0.0.1", 8000), "scheme": "http",
    })


class FirstAdminTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        target = Path(self.temp.name) / "backend" / "auth.py"
        target.parent.mkdir()
        shutil.copyfile(PROJECT / "backend" / "auth.py", target)
        spec = importlib.util.spec_from_file_location("ifw_auth_test", target)
        self.auth = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.auth)
        self.assertEqual(self.auth.DB_FILE.parent.parent, Path(self.temp.name))
        # Keep tests fast. The real module still uses 600,000 iterations.
        self.auth.ITERATIONS = 1000
        self.startup()

    def startup(self):
        with redirect_stdout(io.StringIO()):
            self.auth.prepare_browser_setup()

    def payload(self, username="TestAdmin", **kwargs):
        values = dict(username=username, password=PASSWORD,
                      confirm_password=PASSWORD,
                      setup_code=self.auth._setup_code or "old-code")
        values.update(kwargs)
        return self.auth.RegisterRequest(**values)

    def assert_http(self, status, func, *args):
        with self.assertRaises(HTTPException) as error:
            func(*args)
        self.assertEqual(error.exception.status_code, status)

    def count(self):
        with self.auth.database() as conn:
            return conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0]

    def test_register_then_login_and_require_approval(self):
        a = self.auth
        self.assertTrue(a.setup_status(request(origin=None))["registration_available"])
        saved_code = a._setup_code
        result = a.register(self.payload(), request())
        self.assertEqual(result["username"], "testadmin")
        self.assertEqual(self.count(), 1)
        self.assertIsNone(a._setup_code)
        self.assertEqual(a.setup_status(request()), {"registration_available": True, "mode": "admin_approval"})
        self.assert_http(409, a.register,
                         self.payload("other", setup_code=saved_code), request())
        with a.database() as conn:
            row = conn.execute("SELECT * FROM admins").fetchone()
            self.assertNotEqual(row["password_hash"], PASSWORD)
            self.assertEqual(row["password_hash"], a.hash_password(PASSWORD, row["salt"]))
        token = a.login(a.LoginRequest(username="TestAdmin", password=PASSWORD))
        admin = a.require_admin(HTTPAuthorizationCredentials(
            scheme="Bearer", credentials=token["access_token"]))
        self.assertEqual(admin["username"], "testadmin")
        a.logout(admin)
        self.startup()
        self.assertIsNone(a._setup_code)
        self.assertEqual(a.setup_status(request()), {"registration_available": True, "mode": "admin_approval"})

    def test_wrong_setup_code_is_rejected(self):
        self.assert_http(403, self.auth.register,
                         self.payload(setup_code="incorrect"), request())
        self.assertEqual(self.count(), 0)

    def test_mismatched_password_is_rejected(self):
        self.assert_http(400, self.auth.register,
                         self.payload(confirm_password="Different12345"), request())
        self.assertEqual(self.count(), 0)

    def test_untrusted_origin_host_or_client_is_rejected(self):
        for req in (request(origin="https://example.org"), request(origin=None),
                    request(host="example.org"), request(client="192.0.2.8")):
            self.assert_http(403, self.auth.register, self.payload(), req)
        self.assertEqual(self.count(), 0)

    def test_existing_admin_disables_first_time_setup(self):
        a = self.auth
        saved_code = a._setup_code
        salt = "ab" * 32
        with a.database() as conn:
            conn.execute("INSERT INTO admins VALUES (?, ?, ?)",
                         ("existing", a.hash_password(PASSWORD, salt), salt))
        self.startup()
        self.assertIsNone(a._setup_code)
        self.assertEqual(a.setup_status(request()), {"registration_available": True, "mode": "admin_approval"})
        self.assert_http(409, a.register,
                         self.payload("another", setup_code=saved_code), request())
        self.assertEqual(self.count(), 1)

    def make_first(self):
        self.auth.register(self.payload("owner"), request())

    def approval_payload(self, username="second", **kwargs):
        values = {
            "mode": "admin_approval",
            "setup_code": None,
            "approver_username": "owner",
            "approver_password": PASSWORD,
            "password": "Different!Password45",
            "confirm_password": "Different!Password45",
        }
        values.update(kwargs)
        return self.payload(username, **values)

    def test_admin_approval_creates_second_account(self):
        self.make_first()
        a = self.auth
        result = a.register(self.approval_payload(), request())
        self.assertEqual(result["username"], "second")
        self.assertNotIn("access_token", result)
        self.assertEqual(self.count(), 2)
        for name, password in (("owner", PASSWORD), ("second", "Different!Password45")):
            token = a.login(a.LoginRequest(username=name, password=password))
            self.assertEqual(token["username"], name)

    def test_approval_required_and_wrong_credentials_rejected(self):
        self.make_first()
        a = self.auth
        for payload in (
            self.approval_payload(approver_password=None),
            self.approval_payload(approver_password="wrong"),
            self.approval_payload(approver_username="unknown"),
        ):
            self.assert_http(403, a.register, payload, request())
        self.assertEqual(self.count(), 1)

    def test_approval_and_login_share_attempt_limit(self):
        self.make_first()
        a = self.auth
        for _ in range(3):
            self.assert_http(403, a.register,
                             self.approval_payload(approver_password="wrong"), request())
        for _ in range(2):
            self.assert_http(401, a.login, a.LoginRequest(username="owner", password="wrong"))
        self.assert_http(429, a.register, self.approval_payload(), request())
        self.assertEqual(self.count(), 1)

    def test_duplicate_username_cannot_overwrite_existing_account(self):
        self.make_first()
        a = self.auth
        self.assert_http(409, a.register, self.approval_payload("OWNER"), request())
        self.assertEqual(self.count(), 1)
        self.assertEqual(a.login(a.LoginRequest(username="owner", password=PASSWORD))["username"], "owner")

    def test_approval_does_not_bypass_empty_database_bootstrap(self):
        self.assert_http(409, self.auth.register, self.approval_payload(), request())
        self.assertEqual(self.count(), 0)

    def test_approval_rejects_untrusted_origin(self):
        self.make_first()
        self.assert_http(403, self.auth.register, self.approval_payload(),
                         request(origin="https://example.org"))
        self.assertEqual(self.count(), 1)

    def test_concurrent_requests_can_only_create_one_admin(self):
        a = self.auth
        code = a._setup_code

        def attempt(name):
            try:
                a.register(self.payload(name, setup_code=code), request())
                return 201
            except HTTPException as error:
                return error.status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, ("first", "second")))
        self.assertEqual(sorted(outcomes), [201, 409])
        self.assertEqual(self.count(), 1)


if __name__ == "__main__":
    unittest.main()
