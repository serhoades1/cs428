import base64
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import app
from vault import Vault


class BiometricVaultTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_vault = app.VAULT
        self.original_biometric_path = app.BIOMETRIC_PATH
        app.VAULT = Vault(os.path.join(self.temp_dir.name, "vault.json"))
        app.BIOMETRIC_PATH = os.path.join(self.temp_dir.name, "biometric.json")
        app.VAULT.add("test-master", "example", "saved-secret")
        app.PENDING_CEREMONIES.clear()
        app.VERIFIED_SESSIONS.clear()
        self.client = app.app.test_client()
        self.base_url = "http://localhost:5000"

    def tearDown(self):
        app.VAULT = self.original_vault
        app.BIOMETRIC_PATH = self.original_biometric_path
        app.PENDING_CEREMONIES.clear()
        app.VERIFIED_SESSIONS.clear()
        self.temp_dir.cleanup()

    def test_vault_unlock_requires_face_id_and_master_password(self):
        master_only = self.client.post(
            "/api/vault/unlock",
            json={"master": "test-master"},
            base_url=self.base_url,
        )
        self.assertEqual(master_only.status_code, 403)

        credential_id = base64.urlsafe_b64encode(b"credential-id").decode().rstrip("=")
        public_key = base64.urlsafe_b64encode(b"test-public-key").decode().rstrip("=")
        app._save_biometric_data({
            "credential_id": credential_id,
            "public_key": public_key,
            "sign_count": 0,
            "rp_id": "localhost",
            "origin": self.base_url,
        })

        options = self.client.post(
            "/api/vault/biometric/auth/options",
            json={},
            base_url=self.base_url,
        )
        self.assertEqual(options.status_code, 200)

        with patch.object(
            app,
            "verify_authentication_response",
            return_value=SimpleNamespace(new_sign_count=1),
        ):
            assertion = self.client.post(
                "/api/vault/biometric/auth/verify",
                json={"credential": {"id": credential_id}},
                base_url=self.base_url,
            )
        self.assertEqual(assertion.status_code, 200)
        self.assertEqual(assertion.json, {"ok": True})

        wrong_password = self.client.post(
            "/api/vault/unlock",
            json={"master": "incorrect"},
            base_url=self.base_url,
        )
        self.assertEqual(wrong_password.status_code, 400)

        spent_assertion = self.client.post(
            "/api/vault/unlock",
            json={"master": "test-master"},
            base_url=self.base_url,
        )
        self.assertEqual(spent_assertion.status_code, 403)

        options = self.client.post(
            "/api/vault/biometric/auth/options",
            json={},
            base_url=self.base_url,
        )
        self.assertEqual(options.status_code, 200)
        with patch.object(
            app,
            "verify_authentication_response",
            return_value=SimpleNamespace(new_sign_count=2),
        ):
            assertion = self.client.post(
                "/api/vault/biometric/auth/verify",
                json={"credential": {"id": credential_id}},
                base_url=self.base_url,
            )
        self.assertEqual(assertion.status_code, 200)

        response = self.client.post(
            "/api/vault/unlock",
            json={"master": "test-master"},
            base_url=self.base_url,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["entries"][0]["password"], "saved-secret")

    def test_registration_does_not_require_master_password(self):
        response = self.client.post(
            "/api/vault/biometric/register/options",
            json={},
            base_url=self.base_url,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json["authenticatorSelection"]["authenticatorAttachment"],
            "platform",
        )
        self.assertEqual(
            response.json["authenticatorSelection"]["userVerification"],
            "required",
        )

    def test_biometric_unlock_requires_an_enrolled_credential(self):
        status = self.client.get(
            "/api/vault/biometric/status",
            base_url=self.base_url,
        )
        self.assertFalse(status.json["registered"])

        unlock = self.client.post(
            "/api/vault/biometric/auth/options",
            json={},
            base_url=self.base_url,
        )
        self.assertEqual(unlock.status_code, 400)

    def test_registration_rejects_an_unverified_credential(self):
        options = self.client.post(
            "/api/vault/biometric/register/options",
            json={"master": "test-master"},
            base_url=self.base_url,
        )
        self.assertEqual(options.status_code, 200)

        rejected = self.client.post(
            "/api/vault/biometric/register/verify",
            json={"credential": {}},
            base_url=self.base_url,
        )
        self.assertEqual(rejected.status_code, 400)
        self.assertFalse(os.path.exists(app.BIOMETRIC_PATH))


if __name__ == "__main__":
    unittest.main()
