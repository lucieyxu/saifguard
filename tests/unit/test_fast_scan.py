import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "src" / "saifguard" / "skills" / "saifguard" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from fast_scan import SAIFScanner, select_context_files


class TestSAIFScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures"

    def test_terraform_cmek_missing(self):
        tf_file = self.fixtures_dir / "terraform" / "storage_no_cmek.tf"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_terraform(tf_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("TF_CMEK_MISSING", rule_ids)

    def test_terraform_cloud_armor_missing(self):
        tf_file = self.fixtures_dir / "terraform" / "lb_no_cloud_armor.tf"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_terraform(tf_file)
        armor_findings = [
            f for f in scanner.findings if f.rule_id == "TF_CLOUD_ARMOR_MISSING"
        ]
        self.assertTrue(armor_findings)
        self.assertEqual(
            armor_findings[0].owasp_category,
            "LLM04: Model Denial of Service / WAF",
        )

    def test_terraform_cloud_armor_outdated_crs_flagged(self):
        with tempfile.TemporaryDirectory(prefix="saif_ca_crs_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "waf.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_security_policy" "legacy_waf" {
                      name = "legacy-waf"

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sqli-v33-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1010
                        match {
                          expr {
                            expression = "evaluatePreconfiguredExpr('xss-stable')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1020
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('rce-v30-stable')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1025
                        match {
                          expr {
                            expression = "evaluatePreconfiguredExpr('sqli-v422-stable')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1026
                        match {
                          expr {
                            expression = "evaluatePreconfiguredExpr('cve-canary')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1030
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "allow"
                        priority = 1040
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sourceiplist-fastly')"
                          }
                        }
                      }
                    }

                    resource "google_compute_region_security_policy_rule" "regional_legacy" {
                      region          = "europe-west1"
                      security_policy = "internal-waf"
                      priority        = 1000
                      action          = "deny(403)"
                      match {
                        expr {
                          expression = "evaluatePreconfiguredWaf('nodejs-v33-stable')"
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            crs_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_OUTDATED_CRS"
            ]
            self.assertEqual(len(crs_findings), 6)
            for finding in crs_findings:
                self.assertEqual(
                    finding.owasp_category,
                    "LLM04: Model Denial of Service / WAF",
                )
            combined_msgs = "\n".join(
                f.message + " " + f.remediation for f in crs_findings
            )
            self.assertIn("sqli-v33-stable", combined_msgs)
            self.assertIn("xss-stable", combined_msgs)
            self.assertIn("rce-v30-stable", combined_msgs)
            self.assertIn("nodejs-v33-stable", combined_msgs)
            self.assertIn("cve-canary", combined_msgs)
            self.assertIn("evaluatePreconfiguredWaf('cve-canary')", combined_msgs)
            self.assertIn("v422-stable", combined_msgs)
            self.assertIn("generic-v422-stable", combined_msgs)
            self.assertNotIn("sourceiplist-fastly", combined_msgs)

    def test_terraform_regional_internal_alb_cloud_armor_checked(self):
        with tempfile.TemporaryDirectory(prefix="saif_ilb_waf_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "ilb.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_region_backend_service" "apigee_internal_alb" {
                      name                  = "apigee-internal-alb"
                      region                = "europe-west1"
                      load_balancing_scheme = "INTERNAL_MANAGED"
                      protocol              = "HTTPS"
                    }

                    resource "google_compute_region_backend_service" "regional_external_alb" {
                      name                  = "regional-external-alb"
                      region                = "europe-west1"
                      load_balancing_scheme = "EXTERNAL_MANAGED"
                      protocol              = "HTTPS"
                    }

                    resource "google_compute_region_backend_service" "protected_internal_alb" {
                      name                  = "protected-internal-alb"
                      region                = "europe-west1"
                      load_balancing_scheme = "INTERNAL_MANAGED"
                      protocol              = "HTTPS"
                      security_policy       = google_compute_region_security_policy.internal_waf.id
                    }

                    resource "google_compute_region_backend_service" "l4_internal_nlb" {
                      name                  = "l4-internal-nlb"
                      region                = "europe-west1"
                      load_balancing_scheme = "INTERNAL"
                      protocol              = "TCP"
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            armor_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_MISSING"
            ]
            self.assertEqual(len(armor_findings), 2)
            flagged_snippets = {f.snippet for f in armor_findings}
            self.assertIn(
                'resource "google_compute_region_backend_service" "apigee_internal_alb"',
                flagged_snippets,
            )
            self.assertIn(
                'resource "google_compute_region_backend_service" "regional_external_alb"',
                flagged_snippets,
            )
            self.assertNotIn(
                'resource "google_compute_region_backend_service" "protected_internal_alb"',
                flagged_snippets,
            )
            self.assertNotIn(
                'resource "google_compute_region_backend_service" "l4_internal_nlb"',
                flagged_snippets,
            )
            for finding in armor_findings:
                self.assertIn(
                    "google_compute_region_security_policy", finding.remediation
                )

    def test_terraform_cloud_armor_priority_ordering_bugs_flagged(self):
        with tempfile.TemporaryDirectory(prefix="saif_ca_prio_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "priority_bugs.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_security_policy" "bad_rate_limit_order" {
                      name = "bad-rate-limit-order"

                      rule {
                        action   = "rate_based_ban"
                        priority = 900
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                        rate_limit_options {
                          conform_action = "allow"
                          exceed_action  = "deny(429)"
                          rate_limit_threshold {
                            count        = 100
                            interval_sec = 60
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "allow"
                        priority = 2147483647
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                      }
                    }

                    resource "google_compute_security_policy" "preview_before_deny" {
                      name = "preview-before-deny"

                      rule {
                        action   = "deny(403)"
                        priority = 900
                        preview  = true
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "origin.region_code != 'US'"
                          }
                        }
                      }

                      rule {
                        action   = "allow"
                        priority = 2147483647
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                      }
                    }

                    resource "google_compute_security_policy" "compliant_order" {
                      name = "compliant-order"

                      rule {
                        action   = "deny(403)"
                        priority = 500
                        match {
                          expr {
                            expression = "origin.region_code != 'US'"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 2000
                        preview  = true
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "rate_based_ban"
                        priority = 5000
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                        rate_limit_options {
                          conform_action = "allow"
                          exceed_action  = "deny(429)"
                          rate_limit_threshold {
                            count        = 100
                            interval_sec = 60
                          }
                        }
                      }

                      rule {
                        action   = "allow"
                        priority = 2147483647
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            prio_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER"
            ]
            self.assertEqual(len(prio_findings), 2)
            by_snippet = {f.snippet: f for f in prio_findings}
            self.assertIn(
                'resource "google_compute_security_policy" "bad_rate_limit_order"',
                by_snippet,
            )
            self.assertEqual(
                by_snippet[
                    'resource "google_compute_security_policy" "bad_rate_limit_order"'
                ].severity,
                "HIGH",
            )
            self.assertIn(
                'resource "google_compute_security_policy" "preview_before_deny"',
                by_snippet,
            )
            self.assertEqual(
                by_snippet[
                    'resource "google_compute_security_policy" "preview_before_deny"'
                ].severity,
                "MEDIUM",
            )
            self.assertNotIn(
                'resource "google_compute_security_policy" "compliant_order"',
                by_snippet,
            )

    def test_terraform_cloud_armor_staged_waf_preview_and_combined_issues(self):
        with tempfile.TemporaryDirectory(prefix="saif_ca_staged_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "staged.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_security_policy" "staged_waf_rollout" {
                      name = "staged-waf-rollout"

                      rule {
                        action   = "deny(403)"
                        priority = 500
                        match {
                          expr {
                            expression = "origin.region_code != 'US'"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1100
                        preview  = true
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1200
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('rce-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }
                    }

                    resource "google_compute_security_policy" "both_rl_and_preview" {
                      name = "both-rl-and-preview"

                      rule {
                        action   = "rate_based_ban"
                        priority = 800
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 900
                        preview  = true
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "origin.region_code != 'US'"
                          }
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            prio_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER"
            ]
            # Zero findings on staged_waf_rollout; BOTH HIGH + MEDIUM on both_rl_and_preview
            self.assertEqual(len(prio_findings), 2)
            self.assertEqual({f.severity for f in prio_findings}, {"HIGH", "MEDIUM"})
            for finding in prio_findings:
                self.assertIn("both_rl_and_preview", finding.snippet)

    def test_terraform_cloud_armor_regional_inline_and_cross_file_rules(self):
        with tempfile.TemporaryDirectory(prefix="saif_ca_cross_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "regional_inline.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_region_security_policy" "regional_inline_bad" {
                      name   = "regional-inline-bad"
                      region = "europe-west1"
                      type   = "CLOUD_ARMOR"

                      rules {
                        action   = "rate_based_ban"
                        priority = 900
                        match {
                          versioned_expr = "SRC_IPS_V1"
                          config {
                            src_ip_ranges = ["*"]
                          }
                        }
                      }

                      rules {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2})"
                          }
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            (root / "policy_a.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_region_security_policy" "split_policy" {
                      name   = "split-policy"
                      region = "europe-west1"
                      type   = "CLOUD_ARMOR"
                    }

                    resource "google_compute_region_security_policy_rule" "ip_block" {
                      region          = "europe-west1"
                      security_policy = google_compute_region_security_policy.split_policy.name
                      priority        = 1000
                      action          = "deny(403)"
                      match {
                        versioned_expr = "SRC_IPS_V1"
                        config {
                          src_ip_ranges = ["203.0.113.0/24"]
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            (root / "rules_b.tf").write_text(
                textwrap.dedent("""\
                    # Offending standalone rule in a separate file
                    resource "google_compute_region_security_policy_rule" "bad_preview" {
                      region          = "europe-west1"
                      security_policy = google_compute_region_security_policy.split_policy.name
                      priority        = 900
                      preview         = true
                      action          = "deny(403)"
                      match {
                        expr {
                          expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
                        }
                      }
                    }

                    # saifguard:ignore TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER
                    resource "google_compute_region_security_policy_rule" "suppressed_rl" {
                      region          = "europe-west1"
                      security_policy = google_compute_region_security_policy.split_policy.name
                      priority        = 800
                      action          = "rate_based_ban"
                      match {
                        versioned_expr = "SRC_IPS_V1"
                        config {
                          src_ip_ranges = ["*"]
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            prio_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER"
            ]
            # 1 for regional_inline_bad + 1 for bad_preview (suppressed_rl is suppressed on its own line)
            self.assertEqual(len(prio_findings), 2)
            by_file = {f.file_path: f for f in prio_findings}
            self.assertIn("regional_inline.tf", by_file)
            self.assertEqual(by_file["regional_inline.tf"].severity, "HIGH")
            self.assertIn("rules_b.tf", by_file)
            self.assertEqual(by_file["rules_b.tf"].severity, "MEDIUM")
            self.assertEqual(by_file["rules_b.tf"].line_number, 2)
            self.assertIn("bad_preview", by_file["rules_b.tf"].snippet)

    def test_terraform_cloud_armor_re2_capturing_groups_flagged(self):
        with tempfile.TemporaryDirectory(prefix="saif_ca_re2_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "re2.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_security_policy" "regex_checks" {
                      name = "regex-checks"

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "request.path.matches('^/(admin|internal)/secret')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1010
                        match {
                          expr {
                            expression = "request.path.matches('^/(?P<env>dev|staging)/debug')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1020
                        match {
                          expr {
                            expression = "request.path.matches('^/api/(?!health)')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1030
                        match {
                          expr {
                            expression = "request.path.matches('^/(?:admin|internal)/secret')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1040
                        match {
                          expr {
                            expression = "request.headers['host'].matches('(?i:(?:sub\\\\.)?example\\\\.com)')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1050
                        match {
                          expr {
                            expression = "request.path.matches('^/items/[()a-z]+$')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1060
                        match {
                          expr {
                            expression = "request.path.matches('^/literal/\\\\(ok\\\\)$')"
                          }
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            re2_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_INVALID_REGEX"
            ]
            self.assertEqual(len(re2_findings), 3)
            combined = "\n".join(f.message + " " + f.remediation for f in re2_findings)
            self.assertIn("(?:...)", combined)
            self.assertIn("capturing", combined.lower())
            self.assertIn("lookaround", combined.lower())

    def test_terraform_cloud_armor_re2_edge_cases_posix_backrefs_js_delimiters(
        self,
    ):
        with tempfile.TemporaryDirectory(prefix="saif_ca_re2_edge_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "re2_edge.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_security_policy" "re2_edge_cases" {
                      name = "re2-edge-cases"

                      rule {
                        action   = "deny(403)"
                        priority = 1000
                        match {
                          expr {
                            expression = "request.path.matches('^[[:alpha:]()]+/[[:digit:]()]+$')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1010
                        match {
                          expr {
                            expression = "request.path.matches('/admin/')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1020
                        match {
                          expr {
                            expression = "request.path.matches('(?:a)\\\\1.*\\\\2')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1030
                        match {
                          expr {
                            expression = "request.path.matches('/^\\\\/admin/i')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1040
                        match {
                          expr {
                            expression = "request.path.matches('/\\\\.php$/')"
                          }
                        }
                      }

                      rule {
                        action   = "deny(403)"
                        priority = 1050
                        match {
                          expr {
                            expression = "request.path.matches('/v1\\\\/admin/')"
                          }
                        }
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            re2_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_INVALID_REGEX"
            ]
            # 1000 (POSIX class) and 1010 ('/admin/') are valid; 1020, 1030, 1040, 1050 are invalid
            self.assertEqual(len(re2_findings), 4)
            backref_f = [f for f in re2_findings if "\\1" in f.snippet][0]
            self.assertEqual(backref_f.message.count("backreferences"), 1)
            js_findings = [f for f in re2_findings if "delimiter" in f.message.lower()]
            self.assertEqual(len(js_findings), 3)

    def test_terraform_cloud_armor_verbose_logging_flagged_as_low(self):
        with tempfile.TemporaryDirectory(prefix="saif_ca_log_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "logging.tf").write_text(
                textwrap.dedent("""\
                    resource "google_compute_security_policy" "verbose_policy" {
                      name = "verbose-policy"
                      advanced_options_config {
                        log_level = "VERBOSE"
                      }
                    }

                    resource "google_compute_region_security_policy" "regional_verbose" {
                      name   = "regional-verbose"
                      region = "europe-west1"
                      type   = "CLOUD_ARMOR"
                      advanced_options_config {
                        log_level = "VERBOSE"
                      }
                    }

                    resource "google_compute_security_policy" "normal_policy" {
                      name = "normal-policy"
                      advanced_options_config {
                        log_level = "NORMAL"
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            log_findings = [
                f for f in findings if f.rule_id == "TF_CLOUD_ARMOR_VERBOSE_LOGGING"
            ]
            self.assertEqual(len(log_findings), 2)
            for finding in log_findings:
                self.assertEqual(finding.severity, "LOW")
                self.assertIn("NORMAL", finding.remediation)

    def test_terraform_iam_overprivileged(self):
        tf_file = self.fixtures_dir / "terraform" / "iam_editor_binding.tf"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_terraform(tf_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("TF_IAM_OVERPRIVILEGED", rule_ids)

    def test_terraform_iam_public_binding_and_multiline_list(self):
        with tempfile.TemporaryDirectory(prefix="saif_iam_pub_") as tmp_dir:
            root = Path(tmp_dir)
            tf_single = root / "single.tf"
            tf_single.write_text(
                textwrap.dedent("""\
                    resource "google_storage_bucket_iam_binding" "pub" {
                      bucket  = "example-data-bucket"
                      role    = "roles/storage.objectViewer"
                      members = ["allUsers"]
                    }
                """),
                encoding="utf-8",
            )
            tf_multi = root / "multi.tf"
            tf_multi.write_text(
                textwrap.dedent("""\
                    resource "google_storage_bucket_iam_binding" "pub2" {
                      bucket = "example-data-bucket"
                      role   = "roles/storage.objectViewer"
                      members = [
                        "allAuthenticatedUsers",
                      ]
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            pub_findings = [f for f in findings if f.rule_id == "TF_IAM_PUBLIC_ACCESS"]
            self.assertEqual(len(pub_findings), 2)

    def test_terraform_comments_and_false_var_not_bypassed(self):
        with tempfile.TemporaryDirectory(prefix="saif_tf_comments_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "terraform.tfvars").write_text(
                "kms_null = null # todo configure key\nkms_false = false\n",
                encoding="utf-8",
            )
            (root / "main.tf").write_text(
                textwrap.dedent("""\
                    # Do not grant "allAuthenticatedUsers" in production.
                    resource "google_storage_bucket" "commented_cmek" {
                      name = "example-bucket-commented"
                      # default_kms_key_name = "projects/p/locations/l/keyRings/r/cryptoKeys/k"
                    }

                    resource "google_storage_bucket" "tfvars_null" {
                      name = "example-bucket-tfvars-null"
                      encryption {
                        default_kms_key_name = var.kms_null
                      }
                    }

                    resource "google_storage_bucket" "tfvars_false" {
                      name = "example-bucket-tfvars-false"
                      encryption {
                        default_kms_key_name = var.kms_false
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            rule_ids = [f.rule_id for f in findings]
            snippets = [f.snippet for f in findings]
            self.assertNotIn("TF_IAM_PUBLIC_ACCESS", rule_ids)
            self.assertIn('resource "google_storage_bucket" "commented_cmek"', snippets)
            self.assertIn('resource "google_storage_bucket" "tfvars_null"', snippets)
            self.assertIn('resource "google_storage_bucket" "tfvars_false"', snippets)

    def test_scan_tf_plan_handles_sql_and_bigquery_cmek(self):
        with tempfile.TemporaryDirectory(prefix="saif_tf_plan_") as tmp_dir:
            root = Path(tmp_dir)
            plan_path = root / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "planned_values": {
                            "root_module": {
                                "resources": [
                                    {
                                        "type": "google_sql_database_instance",
                                        "name": "sql_encrypted",
                                        "address": "google_sql_database_instance.sql_encrypted",
                                        "values": {
                                            "encryption_key_name": "projects/p/locations/l/keyRings/r/cryptoKeys/k"
                                        },
                                    },
                                    {
                                        "type": "google_bigquery_dataset",
                                        "name": "bq_encrypted",
                                        "address": "google_bigquery_dataset.bq_encrypted",
                                        "values": {
                                            "default_encryption_configuration": [
                                                {
                                                    "kms_key_name": "projects/p/locations/l/keyRings/r/cryptoKeys/k"
                                                }
                                            ]
                                        },
                                    },
                                    {
                                        "type": "google_bigquery_dataset",
                                        "name": "bq_unencrypted",
                                        "address": "google_bigquery_dataset.bq_unencrypted",
                                        "values": {},
                                    },
                                ]
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan_tf_plan(plan_path)
            self.assertEqual(len(findings), 1)
            self.assertEqual(
                findings[0].snippet, "google_bigquery_dataset.bq_unencrypted"
            )
            self.assertTrue(
                findings[0].url.startswith(f"file://{plan_path.resolve()}#L1")
            )

    def test_python_unfiltered_vector_search(self):
        py_file = self.fixtures_dir / "python" / "unfiltered_vector_search.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("PY_RAG_NO_TENANT_FILTER", rule_ids)

    def test_python_unvalidated_agent_tool(self):
        py_file = self.fixtures_dir / "python" / "unvalidated_agent_tool.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("PY_AGENT_EXCESSIVE_AGENCY", rule_ids)

    def test_python_async_agent_tool_kwonly_untyped(self):
        with tempfile.TemporaryDirectory(prefix="saif_async_tool_") as tmp_dir:
            root = Path(tmp_dir)
            py_file = root / "async_tools.py"
            py_file.write_text(
                textwrap.dedent("""\
                    from google.adk.tools import tool

                    @tool
                    async def delete_records(table: str, *, confirm):
                        return await db.drop(table, confirm)
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            scanner.scan_python(py_file)
            rule_ids = [f.rule_id for f in scanner.findings]
            self.assertIn("PY_AGENT_EXCESSIVE_AGENCY", rule_ids)

    def test_python_infinite_agent_loop(self):
        py_file = self.fixtures_dir / "python" / "infinite_agent_loop.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("PY_AGENT_NO_MAX_ITER", rule_ids)

    def test_python_unsafe_deserialization(self):
        py_file = self.fixtures_dir / "python" / "unsafe_pickle_load.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("PY_UNSAFE_DESERIALIZATION", rule_ids)

    def test_python_hardcoded_gemini_key_and_raw_env_redacted(self):
        # Assemble synthetic key at runtime so static secret scanners do not flag the repo fixture.
        synthetic_key = "AIza" + "Sy" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
        with tempfile.TemporaryDirectory(prefix="saif_secret_test_") as tmp_dir:
            py_file = Path(tmp_dir) / "hardcoded_gemini_key.py"
            py_file.write_text(
                f'import os\nos.environ["GEMINI_API_KEY"] = "{synthetic_key}"\n',
                encoding="utf-8",
            )
            scanner = SAIFScanner(Path(tmp_dir))
            scanner.scan_python(py_file)
            rule_ids = {f.rule_id for f in scanner.findings}
            self.assertIn("SECRET_HARDCODED_API_KEY", rule_ids)
            self.assertIn("SECRET_RAW_API_KEY_ENV", rule_ids)
            for finding in scanner.findings:
                self.assertNotIn(synthetic_key, finding.snippet)

    def test_dockerfile_root_user(self):
        df_file = self.fixtures_dir / "docker" / "Dockerfile.root_user"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_dockerfile(df_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("DOCKER_ROOT_EXECUTION", rule_ids)

    def test_dockerfile_unpinned_tag(self):
        df_file = self.fixtures_dir / "docker" / "Dockerfile.latest_tag"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_dockerfile(df_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("DOCKER_UNPINNED_TAG", rule_ids)

    def test_dockerfile_edge_cases_platform_multistage_and_root_switchback(self):
        cases = [
            (
                "user_zero_colon_zero",
                'FROM python:3.11-slim\nUSER 0:0\nCMD ["python"]\n',
                "DOCKER_ROOT_EXECUTION",
            ),
            (
                "switch_back_to_root",
                "FROM python:3.11-slim\nUSER appuser\nUSER root\n",
                "DOCKER_ROOT_EXECUTION",
            ),
            (
                "multistage_resets_user",
                "FROM python:3.11-slim AS builder\nUSER appuser\nFROM python:3.11-slim\n",
                "DOCKER_ROOT_EXECUTION",
            ),
            (
                "platform_flag_unpinned",
                "FROM --platform=linux/amd64 python:latest\nUSER appuser\n",
                "DOCKER_UNPINNED_TAG",
            ),
        ]
        for name, content, expected_rule in cases:
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory(prefix="saif_df_") as tmp_dir:
                    root = Path(tmp_dir)
                    df_file = root / "Dockerfile"
                    df_file.write_text(content, encoding="utf-8")
                    scanner = SAIFScanner(root)
                    scanner.scan_dockerfile(df_file)
                    self.assertIn(expected_rule, [f.rule_id for f in scanner.findings])

        with tempfile.TemporaryDirectory(prefix="saif_df_ok_") as tmp_dir:
            root = Path(tmp_dir)
            df_file = root / "Dockerfile"
            df_file.write_text(
                "FROM --platform=linux/amd64 python:3.11-slim@sha256:abcdef123456\n"
                "USER appuser:appgroup\n"
                'CMD ["python", "app.py"]\n',
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            scanner.scan_dockerfile(df_file)
            self.assertEqual(scanner.findings, [])

    def test_finding_url_resolves_against_root_dir(self):
        with tempfile.TemporaryDirectory(prefix="saif_url_") as tmp_dir:
            root = Path(tmp_dir)
            sub = root / "infra"
            sub.mkdir()
            target = sub / "storage.tf"
            target.write_text(
                'resource "google_storage_bucket" "b" {\n  name = "ex"\n}\n',
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            self.assertTrue(findings)
            self.assertTrue(findings[0].url.startswith(f"file://{target.resolve()}#L"))

    def test_symlink_outside_root_is_ignored(self):
        with (
            tempfile.TemporaryDirectory(prefix="saif_outside_") as out_tmp,
            tempfile.TemporaryDirectory(prefix="saif_repo_") as repo_tmp,
        ):
            secret_file = Path(out_tmp) / "external.tf"
            secret_file.write_text(
                'resource "google_storage_bucket" "ext" {\n  name = "ext"\n}\n',
                encoding="utf-8",
            )
            repo_dir = Path(repo_tmp)
            (repo_dir / "linked.tf").symlink_to(secret_file)

            scanner = SAIFScanner(repo_dir)
            self.assertEqual(scanner.scan(), [])

            ctx = select_context_files(repo_dir)
            tier1_paths = [entry["path"] for entry in ctx["tier1_files"]]
            self.assertNotIn("linked.tf", tier1_paths)

    def test_inline_suppression(self):
        py_file = self.fixtures_dir / "python" / "suppressed_fixture.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertNotIn("PY_UNSAFE_DESERIALIZATION", rule_ids)


if __name__ == "__main__":
    unittest.main()
