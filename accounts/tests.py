from datetime import timedelta
from io import StringIO
import os
import tempfile
import subprocess
import sys
from unittest.mock import patch
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.management import call_command, CommandError
from django.db import IntegrityError
from django.utils import timezone
from rest_framework.test import APITestCase, APIClient
from rest_framework import status
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken
from config.secrets import ensure_local_secret_file, is_placeholder_secret, require_secret
from config import settings
from accounts.views import AdminPingView
from dotenv import dotenv_values

User = get_user_model()
STRONG_PASSWORD = "C0mpl3x!Training-Passphrase-2026"

class AuthenticationApiTests(APITestCase):
    def setUp(self):
        self.admin = User.objects.create_superuser(email="admin@example.test", password=STRONG_PASSWORD)
        self.specialist = User.objects.create_user(email="specialist@example.test", password=STRONG_PASSWORD)

    def authenticate(self, user):
        self.client.force_authenticate(user=user)

    def test_admin_command_creates_hash_without_printing_password(self):
        User.objects.all().delete()
        inputs = iter(["firstadmin@example.test", STRONG_PASSWORD, STRONG_PASSWORD])
        with patch("builtins.input", side_effect=lambda _: next(inputs)), patch("getpass.getpass", side_effect=lambda _: next(inputs)):
            output = StringIO()
            call_command("create_first_admin", stdout=output)
        admin = User.objects.get(email="firstadmin@example.test")
        self.assertTrue(admin.check_password(STRONG_PASSWORD))
        self.assertNotIn(STRONG_PASSWORD, output.getvalue())
        self.assertEqual(admin.role, User.Role.ADMIN)

    def test_admin_command_rejects_missing_and_invalid_email_before_password_prompt(self):
        User.objects.all().delete()
        for email in ("", "not-an-email"):
            with self.subTest(email=email), patch("builtins.input", return_value=email), patch("getpass.getpass") as password_prompt:
                with self.assertRaises(CommandError):
                    call_command("create_first_admin", stdout=StringIO())
                password_prompt.assert_not_called()
        self.assertFalse(User.objects.exists())

    def test_admin_command_requires_password_and_confirmation(self):
        User.objects.all().delete()
        for passwords in (("", ""), (STRONG_PASSWORD, "")):
            with self.subTest(passwords=("empty" if not passwords[0] else "set", "empty" if not passwords[1] else "set")):
                with patch("builtins.input", return_value="firstadmin@example.test"), patch("getpass.getpass", side_effect=passwords):
                    with self.assertRaises(CommandError):
                        call_command("create_first_admin", stdout=StringIO())
        self.assertFalse(User.objects.exists())

    def test_local_secrets_are_generated_stably_and_placeholders_are_rejected(self):
        with tempfile.TemporaryDirectory(dir=settings.BASE_DIR) as temporary_directory:
            env_path = Path(temporary_directory) / ".env"
            env_path.write_text("DJANGO_SECRET_KEY=replace-with-a-long-random-secret\nJWT_SIGNING_KEY=replace-with-a-different-long-random-secret\n", encoding="utf-8")
            ensure_local_secret_file(env_path)
            initial = dotenv_values(env_path)
            ensure_local_secret_file(env_path)
            second = dotenv_values(env_path)
        self.assertEqual(initial, second)
        self.assertNotEqual(initial["DJANGO_SECRET_KEY"], initial["JWT_SIGNING_KEY"])
        self.assertTrue(all(len(initial[name]) >= 32 for name in ("DJANGO_SECRET_KEY", "JWT_SIGNING_KEY")))
        self.assertFalse(is_placeholder_secret(initial["DJANGO_SECRET_KEY"]))
        self.assertTrue(is_placeholder_secret("replace-with-a-long-random-secret"))
        with self.assertRaises(RuntimeError):
            require_secret("JWT_SIGNING_KEY", "replace-with-a-different-long-random-secret")
        with self.assertRaises(RuntimeError):
            require_secret("DJANGO_SECRET_KEY", "short")

    def test_production_settings_reject_placeholder_and_reused_keys(self):
        cases = (
            {"DJANGO_SECRET_KEY": "replace-with-a-production-secret-placeholder", "JWT_SIGNING_KEY": "j" * 48},
            {"DJANGO_SECRET_KEY": "s" * 48, "JWT_SIGNING_KEY": "s" * 48},
        )
        for secrets_to_test in cases:
            with self.subTest(reused=secrets_to_test["DJANGO_SECRET_KEY"] == secrets_to_test["JWT_SIGNING_KEY"]):
                process_env = os.environ.copy()
                process_env.update({"DEBUG": "False", **secrets_to_test})
                result = subprocess.run(
                    [sys.executable, "-c", "import config.settings"],
                    cwd=settings.BASE_DIR,
                    env=process_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(secrets_to_test["DJANGO_SECRET_KEY"], result.stderr)
                self.assertNotIn(secrets_to_test["JWT_SIGNING_KEY"], result.stderr)

    def test_workspace_local_secrets_exist_and_are_stable(self):
        env_path = settings.BASE_DIR / ".env"
        values = dotenv_values(env_path)
        self.assertFalse(is_placeholder_secret(values.get("DJANGO_SECRET_KEY")))
        self.assertFalse(is_placeholder_secret(values.get("JWT_SIGNING_KEY")))
        self.assertNotEqual(values["DJANGO_SECRET_KEY"], values["JWT_SIGNING_KEY"])
        before = env_path.read_bytes()
        ensure_local_secret_file(env_path)
        self.assertEqual(before, env_path.read_bytes())

    def test_registration_requires_admin_and_creates_specialist(self):
        response = self.client.post("/api/auth/register/", {"email": "new@example.test", "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(response.status_code, status.HTTP_401_UNAUTHORIZED)
        self.authenticate(self.specialist)
        response = self.client.post("/api/auth/register/", {"email": "new@example.test", "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.authenticate(self.admin)
        response = self.client.post("/api/auth/register/", {"email": "New@Example.test", "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        user = User.objects.get(pk=response.data["user_id"])
        self.assertEqual(user.email, "new@example.test")
        self.assertEqual(user.role, User.Role.SPECIALIST)
        self.assertNotIn("password", response.data)

    def test_invalid_email_duplicate_weak_password_and_required_fields(self):
        self.authenticate(self.admin)
        cases = [({}, 400), ({"email": "bad", "password": STRONG_PASSWORD}, 400),
                 ({"email": self.specialist.email, "password": STRONG_PASSWORD}, 400),
                 ({"email": "weak@example.test", "password": "password"}, 400)]
        for payload, expected in cases:
            with self.subTest(payload=payload):
                response = self.client.post("/api/auth/register/", payload, format="json")
                self.assertEqual(response.status_code, expected)
                self.assertIn("error", response.data)
                self.assertEqual(response.data["error"]["code"], "validation_error")

    def test_registration_rejects_privileged_field_injection(self):
        self.authenticate(self.admin)
        for privileged in ("role", "is_staff", "is_superuser"):
            response = self.client.post("/api/auth/register/", {"email": "escalate@example.test", "password": STRONG_PASSWORD, privileged: True}, format="json")
            self.assertEqual(response.status_code, 400)
            self.assertNotIn("escalate@example.test", User.objects.values_list("email", flat=True))

    def test_concurrent_duplicate_registration_returns_validation_error(self):
        self.authenticate(self.admin)
        with patch("accounts.serializers.User.objects.create_user", side_effect=IntegrityError("duplicate key")), \
             patch("accounts.serializers.User.objects.filter") as mocked_filter:
            mocked_filter.return_value.exists.side_effect = [False, True]
            response = self.client.post("/api/auth/register/", {"email": "race@example.test", "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data["error"]["code"], "validation_error")
        self.assertIn("email", response.data["error"]["fields"])

    def test_login_generic_error_and_token_claims(self):
        errors = []
        for email, password in (("unknown@example.test", STRONG_PASSWORD), (self.specialist.email, "wrong-password")):
            response = self.client.post("/api/auth/login/", {"email": email, "password": password}, format="json")
            self.assertEqual(response.status_code, 401)
            errors.append(response.data)
        self.assertEqual(errors[0], errors[1])
        response = self.client.post("/api/auth/login/", {"email": self.specialist.email.upper(), "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(response.status_code, 200)
        access = AccessToken(response.data["access"])
        refresh = RefreshToken(response.data["refresh"])
        self.assertEqual(access["role"], "SPECIALIST")
        self.assertEqual(access["user_id"], self.specialist.pk)
        self.assertIn("exp", access)
        self.assertEqual(refresh["role"], "SPECIALIST")

    def test_inactive_user_cannot_login_or_refresh(self):
        token = str(RefreshToken.for_user(self.specialist))
        self.specialist.is_active = False
        self.specialist.save()
        response = self.client.post("/api/auth/login/", {"email": self.specialist.email, "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(response.status_code, 401)
        response = self.client.post("/api/auth/token/refresh/", {"refresh": token}, format="json")
        self.assertEqual(response.status_code, 400, response.data)

    def test_refresh_rotation_and_blacklist_reuse(self):
        refresh = str(RefreshToken.for_user(self.specialist))
        response = self.client.post("/api/auth/token/refresh/", {"refresh": refresh}, format="json")
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn("refresh", response.data)
        self.assertNotEqual(response.data["refresh"], refresh)
        old_again = self.client.post("/api/auth/token/refresh/", {"refresh": refresh}, format="json")
        self.assertEqual(old_again.status_code, 400)

    def test_refresh_uses_current_database_role_in_both_new_tokens(self):
        refresh = RefreshToken.for_user(self.specialist)
        refresh["role"] = User.Role.SPECIALIST
        self.specialist.role = User.Role.ADMIN
        self.specialist.save()
        response = self.client.post("/api/auth/token/refresh/", {"refresh": str(refresh)}, format="json")
        self.assertEqual(response.status_code, 200, response.data)
        new_access = AccessToken(response.data["access"])
        new_refresh = RefreshToken(response.data["refresh"])
        self.assertEqual(new_access["role"], User.Role.ADMIN)
        self.assertEqual(new_refresh["role"], User.Role.ADMIN)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {response.data['access']}")
        self.assertEqual(client.get("/api/admin/ping/").status_code, 200)

    def test_malformed_and_expired_refresh_tokens_are_rejected(self):
        malformed = self.client.post("/api/auth/token/refresh/", {"refresh": "not-a-jwt"}, format="json")
        self.assertEqual(malformed.status_code, 400)
        expired = RefreshToken.for_user(self.specialist)
        expired.set_exp(from_time=timezone.now() - timedelta(days=8), lifetime=timedelta(days=1))
        response = self.client.post("/api/auth/token/refresh/", {"refresh": str(expired)}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.data)

    def test_logout_blacklists_own_refresh_and_rejects_other_users(self):
        self.authenticate(self.specialist)
        other_refresh = str(RefreshToken.for_user(self.admin))
        response = self.client.post("/api/auth/logout/", {"refresh": other_refresh}, format="json")
        self.assertEqual(response.status_code, 400)
        own_refresh = str(RefreshToken.for_user(self.specialist))
        response = self.client.post("/api/auth/logout/", {"refresh": own_refresh}, format="json")
        self.assertEqual(response.status_code, 200)
        response = self.client.post("/api/auth/token/refresh/", {"refresh": own_refresh}, format="json")
        self.assertEqual(response.status_code, 400)

    def test_role_endpoints_and_database_role_overrides_stale_claim(self):
        admin_token = str(AccessToken.for_user(self.admin))
        specialist_access = AccessToken.for_user(self.specialist)
        specialist_access["role"] = User.Role.SPECIALIST  # Deliberately stale after the DB role is changed below.
        specialist_token = str(specialist_access)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {admin_token}")
        self.assertEqual(client.get("/api/admin/ping/").status_code, 200)
        self.assertEqual(client.get("/api/specialist/ping/").status_code, 403)
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {specialist_token}")
        self.assertEqual(client.get("/api/specialist/ping/").status_code, 200)
        self.assertEqual(client.get("/api/admin/ping/").status_code, 403)
        self.specialist.role = User.Role.ADMIN
        self.specialist.save()
        self.assertEqual(client.get("/api/admin/ping/").status_code, 200)

    def test_missing_invalid_and_expired_access_tokens(self):
        client = APIClient()
        self.assertEqual(client.get("/api/admin/ping/").status_code, 401)
        client.credentials(HTTP_AUTHORIZATION="Bearer malformed")
        self.assertEqual(client.get("/api/admin/ping/").status_code, 401)
        token = AccessToken.for_user(self.admin)
        token.set_exp(from_time=timezone.now() - timedelta(minutes=11), lifetime=timedelta(minutes=1))
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
        self.assertEqual(client.get("/api/admin/ping/").status_code, 401)

    def test_api_errors_have_consistent_envelope(self):
        response = self.client.get("/api/admin/ping/")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(set(response.data.keys()), {"error"})
        self.assertEqual(set(response.data["error"].keys()), {"code", "message", "fields"})

    def test_unexpected_exception_is_safely_logged_without_exception_text(self):
        secret_marker = "sensitive-test-marker-never-log"
        self.authenticate(self.admin)
        with self.assertLogs("django.request", level="ERROR") as captured:
            with patch.object(AdminPingView, "get", side_effect=ValueError(secret_marker)):
                response = self.client.get("/api/admin/ping/")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.data["error"]["code"], "internal_error")
        self.assertNotIn(secret_marker, "\n".join(captured.output))
        self.assertNotIn(secret_marker, str(response.data))

    def test_all_six_assignment_endpoints_are_routed(self):
        from django.urls import reverse
        endpoint_names = ("register", "login", "token-refresh", "logout", "admin-ping", "specialist-ping")
        for name in endpoint_names:
            with self.subTest(name=name):
                self.assertTrue(reverse(name).startswith("/api/"))

    def test_login_and_registration_throttling(self):
        from accounts.throttles import LoginThrottle, RegistrationThrottle
        from rest_framework.throttling import AnonRateThrottle, UserRateThrottle
        AnonRateThrottle.cache.clear()
        UserRateThrottle.cache.clear()
        login_payload = {"email": self.specialist.email, "password": "bad"}
        with patch.object(LoginThrottle, "THROTTLE_RATES", {"login": "1/minute"}), patch.object(RegistrationThrottle, "THROTTLE_RATES", {"registration": "1/minute"}):
            self.client.post("/api/auth/login/", login_payload, format="json")
            response = self.client.post("/api/auth/login/", login_payload, format="json")
            self.assertEqual(response.status_code, 429, response.data)
            self.assertEqual(response.data["error"]["code"], "throttled")
            self.authenticate(self.admin)
            first = self.client.post("/api/auth/register/", {"email": "one@example.test", "password": STRONG_PASSWORD}, format="json")
            second = self.client.post("/api/auth/register/", {"email": "two@example.test", "password": STRONG_PASSWORD}, format="json")
        self.assertEqual(first.status_code, 201)
        self.assertEqual(second.status_code, 429)

