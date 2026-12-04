from email import message
import importlib
import io
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock
import urllib.error
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from saifguard.skills.saifguard.scripts import gcp_scan
from saifguard.skills.saifguard.scripts.gcp_scan import (
    GCPProjectScanner,
    format_gcp_markdown_report,
    format_sarif,
    scan_gcp_project,
)

FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"


class TestGCPProjectScanner(unittest.TestCase):
    def test_gcp_scan_rules_and_compression(self):
        result = scan_gcp_project(
            project_id="gcp-project",
            mock_assets_path=str(FIXTURES_DIR / "mock_gcp_assets.json"),
            mock_iam_path=str(FIXTURES_DIR / "mock_iam_policies.json"),
        )
        findings = result.get("findings", [])
        rule_ids = {f["rule_id"] for f in findings}

        # Verify all core GCP deterministic rules triggered on mock fixture
        self.assertIn("GCP_CLOUD_ARMOR_MISSING", rule_ids)
        self.assertIn("GCP_CMEK_MISSING", rule_ids)
        self.assertIn("GCP_SA_USER_KEY_EXPOSED", rule_ids)
        self.assertIn("GCP_VERTEX_PUBLIC_ENDPOINT", rule_ids)
        self.assertIn("GCP_IAM_PRIMITIVE_OR_PUBLIC", rule_ids)
        self.assertIn("GCP_MODEL_ARMOR_MISSING", rule_ids)

        # Verify Console URLs are generated deterministically
        for f in findings:
            self.assertTrue(f["url"].startswith("https://console.cloud.google.com/"))

        # Verify noise resources (Revision, default-route) were dropped from compressed topology
        compressed = result.get("compressed_topology", [])
        types_in_compressed = {item["type"] for item in compressed}
        self.assertNotIn("Revision", types_in_compressed)
        self.assertNotIn("Route", types_in_compressed)

        # Verify markdown report rendering
        md = format_gcp_markdown_report(result)
        self.assertIn("# 🛡️ SAIFGuard Security Audit Report — GCP Project `gcp-project`", md)
        self.assertIn("Executive Summary Scorecard", md)
        self.assertIn("Audit Coverage & API Visibility", md)

        # Verify SARIF 2.1.0 valid JSON export
        sarif_str = format_sarif(result)
        sarif_obj = json.loads(sarif_str)
        self.assertEqual(sarif_obj["version"], "2.1.0")
        self.assertGreater(len(sarif_obj["runs"][0]["results"]), 0)

    def test_model_armor_mtls_retry_and_inactive_floor_settings(self):
        scanner = GCPProjectScanner("example-project")
        seen_endpoints = []

        def fake_gcloud(args, timeout=30, extra_env=None):
            del timeout
            endpoint = (extra_env or {}).get(
                "CLOUDSDK_API_ENDPOINT_OVERRIDES_MODELARMOR", ""
            )
            seen_endpoints.append(endpoint)
            if "floorsettings" in args and ".mtls." not in endpoint:
                return (
                    False,
                    None,
                    "UNAUTHENTICATED: Certificate-based access is enabled, not using mTLS",
                )
            if "floorsettings" in args:
                return (
                    True,
                    {"enableFloorSettingEnforcement": False, "filterConfig": {}},
                    "",
                )
            return True, [], ""

        with mock.patch.object(
            gcp_scan, "_run_gcloud_json", autospec=True, side_effect=fake_gcloud
        ):
            scanner.fetch_model_armor()
            scanner.compress_and_evaluate()

        self.assertIn("https://modelarmor.mtls.googleapis.com/", seen_endpoints)
        self.assertEqual(scanner.model_armor_data["floor_settings"], [])
        self.assertIn(
            "GCP_MODEL_ARMOR_MISSING", {f.rule_id for f in scanner.findings}
        )

    def test_fetch_model_armor_rest_fallback_uses_rep_and_singular_floor(self):
        scanner = GCPProjectScanner("example-project")
        requested_urls = []

        def fake_urlopen(req, timeout=5, context=None):
            del timeout, context
            url = req.full_url if hasattr(req, "full_url") else str(req)
            requested_urls.append(url)
            raise urllib.error.HTTPError(
                url=url,
                code=403,
                msg="Forbidden",
                hdrs=message.Message(),
                fp=io.BytesIO(b"PERMISSION_DENIED"),
            )

        fake_proc = subprocess.CompletedProcess(
            args=["gcloud", "auth", "print-access-token"],
            returncode=0,
            stdout="fake-token\n",
            stderr="",
        )
        with (
            mock.patch.object(
                gcp_scan,
                "_run_gcloud_json",
                autospec=True,
                return_value=(
                    False,
                    None,
                    "ERROR: Invalid choice: 'model-armor'",
                ),
            ),
            mock.patch.object(
                subprocess, "run", autospec=True, return_value=fake_proc
            ),
            mock.patch.object(
                urllib.request,
                "urlopen",
                autospec=True,
                side_effect=fake_urlopen,
            ),
        ):
            scanner.fetch_model_armor()
            scanner.compress_and_evaluate()

        self.assertIn(
            "https://modelarmor.googleapis.com/v1/projects/example-project/locations/global/floorSetting",
            requested_urls,
        )
        self.assertIn(
            "https://modelarmor.us-central1.rep.googleapis.com/v1/projects/example-project/locations/us-central1/templates",
            requested_urls,
        )
        self.assertIn(
            "GCP_AUDIT_VISIBILITY_GAP", {f.rule_id for f in scanner.findings}
        )
        self.assertNotIn(
            "GCP_MODEL_ARMOR_MISSING", {f.rule_id for f in scanner.findings}
        )

    def test_storage_fallback_cmek_psc_disabled_iam_gap_and_incomplete_report(
        self,
    ):
        scanner = GCPProjectScanner("example-project")
        scanner.raw_resources = [
            {
                "name": "//storage.googleapis.com/example-cmek-bucket",
                "assetType": "storage.googleapis.com/Bucket",
                "location": "us",
                "versionedResources": [
                    {
                        "resource": {
                            "name": "example-cmek-bucket",
                            "default_kms_key": "projects/p/locations/us/keyRings/r/cryptoKeys/k",
                        }
                    }
                ],
            },
            {
                "name": "//storage.googleapis.com/example-cloudbuild-logs",
                "assetType": "storage.googleapis.com/Bucket",
                "location": "us",
                "resource": {"data": {"name": "example-cloudbuild-logs"}},
            },
            {
                "assetType": "compute.googleapis.com/BackendService",
                "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/reg-gw",
                "location": "europe-west1",
                "resource": {
                    "data": {
                        "name": "reg-gw",
                        "loadBalancingScheme": "EXTERNAL_MANAGED",
                    }
                },
            },
            {
                "assetType": "aiplatform.googleapis.com/Endpoint",
                "name": "//aiplatform.googleapis.com/projects/example-project/locations/us-central1/endpoints/3003",
                "resource": {
                    "data": {
                        "displayName": "psc-disabled-endpoint",
                        "privateServiceConnectConfig": {
                            "enablePrivateServiceConnect": False
                        },
                    }
                },
            },
        ]
        scanner.model_armor_visibility_gap = True
        scanner.compress_and_evaluate()

        cmek = [f for f in scanner.findings if f.rule_id == "GCP_CMEK_MISSING"]
        self.assertEqual(len(cmek), 1)
        self.assertEqual(cmek[0].severity, "MEDIUM")
        armor = [
            f
            for f in scanner.findings
            if f.rule_id == "GCP_CLOUD_ARMOR_MISSING"
        ]
        self.assertEqual(len(armor), 1)
        self.assertIn("--region=europe-west1", armor[0].remediation)
        self.assertIn(
            "GCP_VERTEX_PUBLIC_ENDPOINT", {f.rule_id for f in scanner.findings}
        )

        iam_scanner = GCPProjectScanner("example-project")

        def fake_iam_gcloud(args, timeout=30, extra_env=None):
            del timeout, extra_env
            if args[:2] == ["asset", "search-all-iam-policies"]:
                return False, None, "PERMISSION_DENIED"
            return True, {"bindings": []}, ""

        with (
            mock.patch.dict("os.environ", {"SAIFGUARD_FORCE_GCLOUD": "1"}),
            mock.patch.object(
                gcp_scan,
                "_run_gcloud_json",
                autospec=True,
                side_effect=fake_iam_gcloud,
            ),
        ):
            iam_scanner.fetch_iam_policies()
        self.assertIn(
            "GCP_AUDIT_VISIBILITY_GAP",
            {f.rule_id for f in iam_scanner.findings},
        )

        report = format_gcp_markdown_report({
            "project_id": "example-project",
            "timestamp": "2026-12-01T00:00:00Z",
            "coverage": {
                "Cloud Asset Inventory (Resources)": "❌ Not scanned",
                "Cloud Asset Inventory (IAM Policies)": "❌ Not scanned",
                "Model Armor Guardrails API": "❌ Not scanned",
            },
            "stats": {"raw_resources_count": 0, "compression_reduction_pct": 0.0},
            "findings": [],
        })
        self.assertIn("INCOMPLETE / NOT SCANNED", report)
        self.assertNotIn("🟢 Compliant", report)
        self.assertIn("⚪ Not Assessed", report)

    def test_build_console_url_routes(self):
        self.assertEqual(
            gcp_scan.build_console_url(
                "compute.googleapis.com/BackendService",
                "//compute.googleapis.com/projects/example-project/global/backendServices/ai-gateway",
                "example-project",
            ),
            "https://console.cloud.google.com/net-services/loadbalancing/backends/details/backendService/ai-gateway/details?project=example-project",
        )
        self.assertEqual(
            gcp_scan.build_console_url(
                "compute.googleapis.com/BackendService",
                "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/ai-gateway",
                "example-project",
            ),
            "https://console.cloud.google.com/net-services/loadbalancing/backends/details/regionalBackendService/europe-west1/ai-gateway/details?project=example-project",
        )
        self.assertEqual(
            gcp_scan.build_console_url(
                "compute.googleapis.com/SecurityPolicy",
                "//compute.googleapis.com/projects/example-project/regions/europe-west1/securityPolicies/waf-policy",
                "example-project",
            ),
            "https://console.cloud.google.com/net-security/securitypolicies/details/regions/europe-west1/waf-policy?project=example-project",
        )
        self.assertEqual(
            gcp_scan.build_console_url(
                "run.googleapis.com/Service",
                "//run.googleapis.com/projects/example-project/locations/europe-west1/services/demo-agent",
                "example-project",
            ),
            "https://console.cloud.google.com/run/detail/europe-west1/demo-agent/observability/metrics?project=example-project",
        )
        self.assertEqual(
            gcp_scan.build_console_url(
                "aiplatform.googleapis.com/Endpoint",
                "//aiplatform.googleapis.com/projects/example-project/locations/us-central1/endpoints/1",
                "example-project",
            ),
            "https://console.cloud.google.com/vertex-ai/online-prediction/locations/us-central1/endpoints/1?project=example-project",
        )
        self.assertEqual(
            gcp_scan.build_console_url(
                "aiplatform.googleapis.com/ReasoningEngine",
                "//aiplatform.googleapis.com/projects/12345/locations/europe-west1/reasoningEngines/999",
                "example-project",
            ),
            "https://console.cloud.google.com/agent-platform/runtimes/locations/europe-west1/agent-engines/999/dashboard?project=example-project",
        )


if __name__ == "__main__":
    unittest.main()
