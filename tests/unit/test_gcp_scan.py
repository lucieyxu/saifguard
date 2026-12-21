from email import message
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import urllib.error
import urllib.request

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "src" / "saifguard" / "skills" / "saifguard" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from gcp_scan import (
    GCPProjectScanner,
    format_gcp_markdown_report,
    format_sarif,
    scan_gcp_project,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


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

        # Verify markdown report rendering including Low column
        md = format_gcp_markdown_report(result)
        self.assertIn("SAIFGuard Security Audit Report", md)
        self.assertIn("gcp-project", md)
        self.assertIn("Executive Summary Scorecard", md)
        self.assertIn("| SAIF Pillar | Critical | High | Medium | Low | Status |", md)
        self.assertIn("Audit Coverage & API Visibility", md)

        # Verify SARIF 2.1.0 valid JSON export
        sarif_str = format_sarif(result)
        sarif_obj = json.loads(sarif_str)
        self.assertEqual(sarif_obj["version"], "2.1.0")
        self.assertGreater(len(sarif_obj["runs"][0]["results"]), 0)

    def test_compliant_resource_data_assets_produce_no_false_positives(self):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_ok_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "compliant_assets.json"
            iam_path = tmp_dir / "compliant_iam.json"
            ma_path = tmp_dir / "compliant_model_armor.json"

            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/BackendService",
                            "name": "//compute.googleapis.com/projects/example-project/global/backendServices/ai-gateway",
                            "resource": {
                                "data": {
                                    "name": "ai-gateway",
                                    "loadBalancingScheme": "EXTERNAL_MANAGED",
                                    "securityPolicy": "projects/example-project/global/securityPolicies/ai-waf",
                                }
                            },
                        },
                        {
                            "assetType": "storage.googleapis.com/Bucket",
                            "name": "//storage.googleapis.com/example-data-bucket",
                            "resource": {
                                "data": {
                                    "name": "example-data-bucket",
                                    "encryption": {
                                        "defaultKmsKeyName": "projects/example-project/locations/us/keyRings/kr/cryptoKeys/k"
                                    },
                                }
                            },
                        },
                        {
                            "assetType": "iam.googleapis.com/ServiceAccountKey",
                            "name": "//iam.googleapis.com/projects/example-project/serviceAccounts/ai-sa@example-project.iam.gserviceaccount.com/keys/5678",
                            "resource": {"data": {"keyType": "SYSTEM_MANAGED"}},
                        },
                        {
                            "assetType": "aiplatform.googleapis.com/Endpoint",
                            "name": "//aiplatform.googleapis.com/projects/example-project/locations/us-central1/endpoints/2002",
                            "resource": {
                                "data": {
                                    "displayName": "private-llm-endpoint",
                                    "privateServiceConnectConfig": {
                                        "enablePrivateServiceConnect": True
                                    },
                                }
                            },
                        },
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text(
                json.dumps(
                    [
                        {
                            "resource": "//cloudresourcemanager.googleapis.com/projects/example-project",
                            "policy": {
                                "bindings": [
                                    {
                                        "role": "roles/aiplatform.user",
                                        "members": [
                                            "serviceAccount:ai-sa@example-project.iam.gserviceaccount.com"
                                        ],
                                    }
                                ]
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [
                            {
                                "name": "projects/example-project/locations/global/templates/default"
                            }
                        ],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )

            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            self.assertEqual(result["findings"], [])

    def test_bucket_public_iam_remediation_matches_resource_and_principal(self):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_iam_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            assets_path.write_text("[]", encoding="utf-8")
            iam_path.write_text(
                json.dumps(
                    [
                        {
                            "resource": "//storage.googleapis.com/example-data-bucket",
                            "policy": {
                                "bindings": [
                                    {
                                        "role": "roles/storage.objectViewer",
                                        "members": ["allAuthenticatedUsers"],
                                    }
                                ]
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
            )
            bucket_iam = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_IAM_PRIMITIVE_OR_PUBLIC"
                and "example-data-bucket" in f["location"]
            ]
            self.assertEqual(len(bucket_iam), 1)
            self.assertIn(
                "gcloud storage buckets remove-iam-policy-binding gs://example-data-bucket",
                bucket_iam[0]["remediation"],
            )
            self.assertIn(
                "--member='allAuthenticatedUsers'",
                bucket_iam[0]["remediation"],
            )

    def test_fetch_model_armor_403_records_visibility_gap_and_singular_url(
        self,
    ):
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
            mock.patch.object(subprocess, "run", autospec=True, return_value=fake_proc),
            mock.patch.object(
                urllib.request,
                "urlopen",
                autospec=True,
                side_effect=fake_urlopen,
            ),
        ):
            scanner.fetch_model_armor()
            scanner.compress_and_evaluate()

        self.assertTrue(any(u.endswith("/floorSetting") for u in requested_urls))
        self.assertFalse(any(u.endswith("/floorSettings") for u in requested_urls))

        rule_ids = {f.rule_id for f in scanner.findings}
        self.assertIn("GCP_AUDIT_VISIBILITY_GAP", rule_ids)
        self.assertNotIn("GCP_MODEL_ARMOR_MISSING", rule_ids)

    def test_scorecard_marks_medium_finding_as_review_recommended(self):
        report = format_gcp_markdown_report(
            {
                "project_id": "example-project",
                "timestamp": "2026-11-27T00:00:00Z",
                "coverage": {},
                "stats": {"raw_resources_count": 1, "compression_reduction_pct": 0},
                "findings": [
                    {
                        "rule_id": "GCP_CMEK_MISSING",
                        "severity": "MEDIUM",
                        "saif_pillar": "Pillar 1: Strong Foundations",
                        "owasp_category": "LLM08: Vector and Embedding Weaknesses",
                        "title": "Dataset missing CMEK",
                        "description": "Missing CMEK",
                        "remediation": "Set CMEK",
                        "location": "ds",
                        "url": "https://console.cloud.google.com/bigquery?project=example-project",
                    }
                ],
            }
        )
        self.assertIn(
            "| **Pillar 1: Strong Foundations** | 0 | 0 | 1 | 0 | 🟡 Review Recommended |",
            report,
        )

    def test_gcp_scan_flags_outdated_cloud_armor_crs(self):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_crs_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            ma_path = tmp_dir / "ma.json"
            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/old-waf",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "old-waf",
                                    "rules": [
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": (
                                                        "request.path.startsWith('/api') &&"
                                                        " (evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 2, 'opt_out_rule_ids': ['owasp-crs-v030301-id942100-sqli']})"
                                                        " || evaluatePreconfiguredExpr('xss-v33-stable'))"
                                                    )
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1005,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredExpr('cve-canary')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1010,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
                                                }
                                            },
                                        },
                                    ],
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/securityPolicies/regional-old-waf",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "regional-old-waf",
                                    "rules": [
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredExpr('rce-v30-stable')"
                                                }
                                            },
                                        }
                                    ],
                                }
                            },
                        },
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text("[]", encoding="utf-8")
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [{"name": "t1"}],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )

            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            crs_findings = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_CLOUD_ARMOR_OUTDATED_CRS"
            ]
            # Compound rule 1000 emits ONE finding (not two), plus rule 1005 (legacy fn), plus regional rule 1000
            self.assertEqual(len(crs_findings), 3)
            global_1000 = [
                f
                for f in crs_findings
                if "old-waf" in f["location"]
                and "regional" not in f["location"]
                and "priority 1000" in f["description"]
            ][0]
            global_1005 = [
                f
                for f in crs_findings
                if "old-waf" in f["location"] and "priority 1005" in f["description"]
            ][0]
            regional_f = [
                f for f in crs_findings if "regional-old-waf" in f["location"]
            ][0]
            self.assertIn(
                "request.path.startsWith('/api') &&",
                global_1000["remediation"],
            )
            self.assertIn(
                "evaluatePreconfiguredWaf('sqli-v422-stable'",
                global_1000["remediation"],
            )
            self.assertIn(
                "evaluatePreconfiguredWaf('xss-v422-stable')",
                global_1000["remediation"],
            )
            self.assertIn("opt_out_rule_ids", global_1000["remediation"])
            self.assertNotIn("--global", global_1000["remediation"])
            self.assertIn(
                "evaluatePreconfiguredWaf('cve-canary')",
                global_1005["remediation"],
            )
            self.assertIn(
                "evaluatePreconfiguredWaf('rce-v422-stable')",
                regional_f["remediation"],
            )
            self.assertIn("--region=europe-west1", regional_f["remediation"])

    def test_gcp_scan_flags_internal_alb_without_cloud_armor_using_regional_cmd(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_ilb_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            ma_path = tmp_dir / "ma.json"
            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/BackendService",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/apigee-ilb-backend",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "apigee-ilb-backend",
                                    "loadBalancingScheme": "INTERNAL_MANAGED",
                                    "protocol": "HTTPS",
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/BackendService",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/regional-ext-alb",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "regional-ext-alb",
                                    "loadBalancingScheme": "EXTERNAL_MANAGED",
                                    "protocol": "HTTPS",
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/BackendService",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/l4-passthrough-nlb",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "l4-passthrough-nlb",
                                    "loadBalancingScheme": "INTERNAL",
                                    "protocol": "TCP",
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/BackendService",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/l4-external-nlb",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "l4-external-nlb",
                                    "loadBalancingScheme": "EXTERNAL",
                                    "protocol": "TCP",
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/BackendService",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/backendServices/protected-ilb",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "protected-ilb",
                                    "loadBalancingScheme": "INTERNAL_MANAGED",
                                    "protocol": "HTTPS",
                                    "securityPolicy": "projects/example-project/regions/europe-west1/securityPolicies/internal-waf",
                                }
                            },
                        },
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text("[]", encoding="utf-8")
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [{"name": "t1"}],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )

            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            armor_findings = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_CLOUD_ARMOR_MISSING"
            ]
            # Only INTERNAL_MANAGED and EXTERNAL_MANAGED regional ALBs are flagged for L7 CLOUD_ARMOR;
            # regional L4 passthrough EXTERNAL and INTERNAL NLBs are excluded.
            self.assertEqual(len(armor_findings), 2)
            by_name = {f["location"].split("/")[-1]: f for f in armor_findings}
            self.assertIn("apigee-ilb-backend", by_name)
            self.assertIn("regional-ext-alb", by_name)
            self.assertNotIn("l4-external-nlb", by_name)
            self.assertNotIn("l4-passthrough-nlb", by_name)
            self.assertEqual(by_name["apigee-ilb-backend"]["severity"], "HIGH")
            self.assertEqual(by_name["regional-ext-alb"]["severity"], "CRITICAL")
            for finding in armor_findings:
                self.assertIn("--region=europe-west1", finding["remediation"])
                self.assertIn("--type=CLOUD_ARMOR", finding["remediation"])
                self.assertNotIn("--global", finding["remediation"])

    def test_gcp_scan_flags_cloud_armor_priority_ordering_issues(self):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_prio_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            ma_path = tmp_dir / "ma.json"
            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/short-circuit-policy",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "short-circuit-policy",
                                    "rules": [
                                        {
                                            "priority": 900,
                                            "action": "rate_based_ban",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {"srcIpRanges": ["*"]},
                                            },
                                        },
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('sqli-v422-stable')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 2147483647,
                                            "action": "allow",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {"srcIpRanges": ["*"]},
                                            },
                                        },
                                    ],
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/preview-ordering-policy",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "preview-ordering-policy",
                                    "rules": [
                                        {
                                            "priority": 900,
                                            "action": "deny(403)",
                                            "preview": True,
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('xss-v422-stable')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "origin.region_code != 'KW'"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 2147483647,
                                            "action": "allow",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {"srcIpRanges": ["*"]},
                                            },
                                        },
                                    ],
                                }
                            },
                        },
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text("[]", encoding="utf-8")
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [{"name": "t1"}],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )

            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            prio_findings = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_CLOUD_ARMOR_RULE_PRIORITY_ORDER"
            ]
            self.assertEqual(len(prio_findings), 2)
            by_loc = {f["location"].split("/")[-1]: f for f in prio_findings}
            self.assertEqual(by_loc["short-circuit-policy"]["severity"], "HIGH")
            self.assertEqual(by_loc["preview-ordering-policy"]["severity"], "MEDIUM")
            # Sparse rule without rateLimitOptions should not emit a broken incomplete rules create
            sparse_rem = by_loc["short-circuit-policy"]["remediation"]
            self.assertIn("rules describe 900", sparse_rem)
            self.assertNotIn("rules create 5000 --security-policy", sparse_rem)

    def test_gcp_scan_rate_limit_recreate_cmd_populates_flags_and_avoids_collision(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_rl_cmd_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            ma_path = tmp_dir / "ma.json"
            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/regions/europe-west1/securityPolicies/rl-collision-policy",
                            "location": "europe-west1",
                            "resource": {
                                "data": {
                                    "name": "rl-collision-policy",
                                    "rules": [
                                        {
                                            "priority": 900,
                                            "action": "rate_based_ban",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {"srcIpRanges": ["*"]},
                                            },
                                            "rateLimitOptions": {
                                                "conformAction": "allow",
                                                "exceedAction": "deny(429)",
                                                "enforceOnKey": "IP",
                                                "banDurationSec": 600,
                                                "rateLimitThreshold": {
                                                    "count": 100,
                                                    "intervalSec": 60,
                                                },
                                                "banThreshold": {
                                                    "count": 500,
                                                    "intervalSec": 60,
                                                },
                                            },
                                        },
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('sqli-v422-stable')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 5000,
                                            "action": "allow",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {
                                                    "srcIpRanges": ["10.0.0.0/8"]
                                                },
                                            },
                                        },
                                        {
                                            "priority": 2147483647,
                                            "action": "allow",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {"srcIpRanges": ["*"]},
                                            },
                                        },
                                    ],
                                }
                            },
                        }
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text("[]", encoding="utf-8")
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [{"name": "t1"}],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )
            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            prio_findings = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_CLOUD_ARMOR_RULE_PRIORITY_ORDER"
            ]
            self.assertEqual(len(prio_findings), 1)
            rem = prio_findings[0]["remediation"]
            # Priority 5000 is already occupied, so next free priority 5100 is chosen
            self.assertIn("rules create 5100", rem)
            self.assertIn("--region=europe-west1", rem)
            self.assertIn("--action=rate-based-ban", rem)
            self.assertIn('--src-ip-ranges="*"', rem)
            self.assertIn("--rate-limit-threshold-count=100", rem)
            self.assertIn("--rate-limit-threshold-interval-sec=60", rem)
            self.assertIn("--conform-action=allow", rem)
            self.assertIn("--exceed-action=deny-429", rem)
            self.assertIn("--enforce-on-key=ip", rem)
            self.assertIn("--ban-duration-sec=600", rem)
            self.assertIn("--ban-threshold-count=500", rem)
            self.assertIn("--ban-threshold-interval-sec=60", rem)
            self.assertIn("rules delete 900", rem)

    def test_gcp_scan_staged_waf_preview_and_combined_priority_issues(self):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_staged_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            ma_path = tmp_dir / "ma.json"
            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/staged-waf",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "staged-waf",
                                    "rules": [
                                        {
                                            "priority": 500,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "origin.region_code != 'US'"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('sqli-v422-stable')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1100,
                                            "action": "deny(403)",
                                            "preview": True,
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('xss-v422-stable')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1200,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('rce-v422-stable')"
                                                }
                                            },
                                        },
                                    ],
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/combined-bad",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "combined-bad",
                                    "rules": [
                                        {
                                            "priority": 800,
                                            "action": "rate_based_ban",
                                            "match": {
                                                "versionedExpr": "SRC_IPS_V1",
                                                "config": {"srcIpRanges": ["*"]},
                                            },
                                        },
                                        {
                                            "priority": 900,
                                            "action": "deny(403)",
                                            "preview": True,
                                            "match": {
                                                "expr": {
                                                    "expression": "evaluatePreconfiguredWaf('xss-v422-stable')"
                                                }
                                            },
                                        },
                                        {
                                            "priority": 1000,
                                            "action": "deny(403)",
                                            "match": {
                                                "expr": {
                                                    "expression": "origin.region_code != 'US'"
                                                }
                                            },
                                        },
                                    ],
                                }
                            },
                        },
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text("[]", encoding="utf-8")
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [{"name": "t1"}],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )
            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            prio_findings = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_CLOUD_ARMOR_RULE_PRIORITY_ORDER"
            ]
            # Zero findings on staged-waf; BOTH HIGH and MEDIUM on combined-bad
            self.assertEqual(len(prio_findings), 2)
            self.assertEqual({f["severity"] for f in prio_findings}, {"HIGH", "MEDIUM"})
            for finding in prio_findings:
                self.assertIn("combined-bad", finding["location"])

    def test_gcp_scan_flags_cloud_armor_verbose_logging_as_low(self):
        with tempfile.TemporaryDirectory(prefix="saif_gcp_log_") as tmp:
            tmp_dir = Path(tmp)
            assets_path = tmp_dir / "assets.json"
            iam_path = tmp_dir / "iam.json"
            ma_path = tmp_dir / "ma.json"
            assets_path.write_text(
                json.dumps(
                    [
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/verbose-waf",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "verbose-waf",
                                    "advancedOptionsConfig": {"logLevel": "VERBOSE"},
                                }
                            },
                        },
                        {
                            "assetType": "compute.googleapis.com/SecurityPolicy",
                            "name": "//compute.googleapis.com/projects/example-project/global/securityPolicies/normal-waf",
                            "location": "global",
                            "resource": {
                                "data": {
                                    "name": "normal-waf",
                                    "advancedOptionsConfig": {"logLevel": "NORMAL"},
                                }
                            },
                        },
                    ]
                ),
                encoding="utf-8",
            )
            iam_path.write_text("[]", encoding="utf-8")
            ma_path.write_text(
                json.dumps(
                    {
                        "templates": [{"name": "t1"}],
                        "floor_settings": [{"enableFloorSettingEnforcement": True}],
                    }
                ),
                encoding="utf-8",
            )

            result = scan_gcp_project(
                project_id="example-project",
                mock_assets_path=str(assets_path),
                mock_iam_path=str(iam_path),
                mock_model_armor_path=str(ma_path),
            )
            log_findings = [
                f
                for f in result["findings"]
                if f["rule_id"] == "GCP_CLOUD_ARMOR_VERBOSE_LOGGING"
            ]
            self.assertEqual(len(log_findings), 1)
            self.assertEqual(log_findings[0]["severity"], "LOW")
            self.assertIn("--log-level=NORMAL", log_findings[0]["remediation"])


if __name__ == "__main__":
    unittest.main()
