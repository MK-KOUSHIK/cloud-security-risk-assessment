import os
import unittest
from unittest.mock import MagicMock, patch
from fastapi import HTTPException
from azure.core.exceptions import (
    HttpResponseError,
    ClientAuthenticationError,
    ServiceRequestTimeoutError,
)

from backend.config import validate_config, _is_valid_guid
from backend.network_config import configure_network_preferences
from backend.azure_auth import verify_azure_authentication
from backend.storage_scanner import get_storage_security_config
from backend.nsg_scanner import get_nsg_security_config
from backend.main import health_check, scan_environment


class TestConfigValidation(unittest.TestCase):
    def test_valid_guid(self):
        self.assertTrue(_is_valid_guid("00000000-0000-0000-0000-000000000000"))
        self.assertTrue(_is_valid_guid("c3b4e9f8-1234-4567-89ab-cdef01234567"))
        self.assertFalse(_is_valid_guid("invalid-guid"))
        self.assertFalse(_is_valid_guid(""))
        self.assertFalse(_is_valid_guid(None))

    @patch("backend.config.get_config")
    def test_missing_config_raises_runtime_error(self, mock_get_config):
        mock_get_config.return_value = {
            "AZURE_TENANT_ID": None,
            "AZURE_CLIENT_ID": "c3b4e9f8-1234-4567-89ab-cdef01234567",
            "AZURE_CLIENT_SECRET": "secret",
            "AZURE_SUBSCRIPTION_ID": "c3b4e9f8-1234-4567-89ab-cdef01234567",
            "AZURE_RESOURCE_GROUP": "rg-demo",
            "AZURE_STORAGE_ACCOUNT": "stdemo",
            "AZURE_NSG_NAME": "nsg-demo",
        }
        with self.assertRaises(RuntimeError) as ctx:
            validate_config()
        self.assertIn("Missing required environment variables", str(ctx.exception))
        self.assertIn("AZURE_TENANT_ID", str(ctx.exception))

    @patch("backend.config.get_config")
    def test_invalid_guid_raises_value_error(self, mock_get_config):
        mock_get_config.return_value = {
            "AZURE_TENANT_ID": "not-a-valid-guid",
            "AZURE_CLIENT_ID": "c3b4e9f8-1234-4567-89ab-cdef01234567",
            "AZURE_CLIENT_SECRET": "secret",
            "AZURE_SUBSCRIPTION_ID": "c3b4e9f8-1234-4567-89ab-cdef01234567",
            "AZURE_RESOURCE_GROUP": "rg-demo",
            "AZURE_STORAGE_ACCOUNT": "stdemo",
            "AZURE_NSG_NAME": "nsg-demo",
        }
        with self.assertRaises(ValueError) as ctx:
            validate_config()
        self.assertIn("Invalid format for AZURE_TENANT_ID", str(ctx.exception))


class TestNetworkConfiguration(unittest.TestCase):
    def test_configure_network_preferences(self):
        configure_network_preferences(force_ipv4=True)
        import urllib3.util.connection as urllib3_cn
        import socket
        self.assertEqual(urllib3_cn.allowed_gai_family(), socket.AF_INET)


class TestAzureAuthDiagnostics(unittest.TestCase):
    def test_verify_authentication_success(self):
        mock_cred = MagicMock()
        mock_token = MagicMock()
        mock_token.expires_on = 1234567890
        mock_cred.get_token.return_value = mock_token

        result = verify_azure_authentication(credential=mock_cred)
        self.assertEqual(result["status"], "authenticated")
        self.assertEqual(result["expires_on"], 1234567890)

    def test_verify_authentication_auth_error(self):
        mock_cred = MagicMock()
        mock_cred.get_token.side_effect = ClientAuthenticationError(
            message="Invalid client secret provided."
        )

        with self.assertRaises(RuntimeError) as ctx:
            verify_azure_authentication(credential=mock_cred)
        self.assertIn("Azure authentication failed", str(ctx.exception))
        self.assertIn("Invalid client secret provided", str(ctx.exception))

    def test_verify_authentication_timeout(self):
        mock_cred = MagicMock()
        mock_cred.get_token.side_effect = ServiceRequestTimeoutError(
            message="Connection timed out."
        )

        with self.assertRaises(TimeoutError) as ctx:
            verify_azure_authentication(credential=mock_cred)
        self.assertIn("timed out", str(ctx.exception))


class TestScannerDiagnostics(unittest.TestCase):
    @patch("backend.storage_scanner.StorageManagementClient")
    def test_storage_scanner_403_forbidden(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_client.storage_accounts.get_properties.side_effect = HttpResponseError(
            message="The client does not have authorization.",
            response=mock_response,
        )

        with self.assertRaises(PermissionError) as ctx:
            get_storage_security_config(
                resource_group_name="rg-demo",
                account_name="stdemo",
                credential=MagicMock(),
            )
        self.assertIn("Access denied (403)", str(ctx.exception))

    @patch("backend.storage_scanner.StorageManagementClient")
    def test_storage_scanner_404_not_found(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_client.storage_accounts.get_properties.side_effect = HttpResponseError(
            message="Resource not found.",
            response=mock_response,
        )

        with self.assertRaises(FileNotFoundError) as ctx:
            get_storage_security_config(
                resource_group_name="rg-demo",
                account_name="stdemo",
                credential=MagicMock(),
            )
        self.assertIn("not found (404)", str(ctx.exception))

    @patch("backend.nsg_scanner.NetworkManagementClient")
    def test_nsg_scanner_403_forbidden(self, mock_client_cls):
        mock_client = MagicMock()
        mock_client_cls.return_value = mock_client
        mock_response = MagicMock()
        mock_response.status_code = 403
        mock_client.network_security_groups.get.side_effect = HttpResponseError(
            message="Authorization failed.",
            response=mock_response,
        )

        with self.assertRaises(PermissionError) as ctx:
            get_nsg_security_config(
                resource_group_name="rg-demo",
                nsg_name="nsg-demo",
                credential=MagicMock(),
            )
        self.assertIn("Access denied (403)", str(ctx.exception))


class TestApiEndpoints(unittest.TestCase):
    def test_health_endpoint(self):
        response = health_check()
        self.assertEqual(
            response,
            {"status": "ok", "service": "cloud-security-risk-assessment"},
        )

    @patch("backend.main.run_security_scan")
    @patch("backend.main.validate_config")
    def test_scan_endpoint_success(self, mock_validate, mock_scan):
        mock_validate.return_value = {}
        mock_scan.return_value = {
            "risk_score": 25,
            "risk_level": "LOW",
            "findings": [
                {
                    "rule_id": "STORAGE-001",
                    "severity": "PASS",
                    "title": "HTTPS-only traffic is enabled",
                    "description": "Passed check.",
                    "recommendation": "None.",
                    "resource_name": "stdemo",
                    "resource_type": "Microsoft.Storage/storageAccounts",
                }
            ],
        }

        response = scan_environment()
        self.assertEqual(response["status"], "completed")
        self.assertEqual(response["summary"]["risk_score"], 25)
        self.assertEqual(response["summary"]["risk_level"], "LOW")
        self.assertEqual(response["summary"]["total_findings"], 1)
        self.assertEqual(response["summary"]["passed_checks"], 1)
        self.assertEqual(len(response["findings"]), 1)

    @patch("backend.main.validate_config")
    def test_scan_endpoint_config_failure(self, mock_validate):
        mock_validate.side_effect = RuntimeError("Missing required environment variables: AZURE_CLIENT_ID")
        with self.assertRaises(HTTPException) as ctx:
            scan_environment()
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertIn("Missing required environment variables", ctx.exception.detail)
