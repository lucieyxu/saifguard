"""Unit tests for the SAIFGuard Cloud Armor behavioral verification harness."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType
import unittest

TESTS_DIR = Path(__file__).resolve().parent
SKILL_SCRIPTS_DIR = TESTS_DIR.parents[1] / "src" / "saifguard" / "skills" / "saifguard" / "scripts"
FIXTURE_TF = TESTS_DIR.parents[0] / "fixtures" / "terraform" / "apigee_kuwait_deployment.tf"


def _load_module(name: str, file_path: Path) -> ModuleType:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, file_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module {name} from {file_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


GOOD_REPORT = """\
# SAIFGuard Audit Report — Apigee Kuwait Deployment

## Findings & Remediation

1. Upgrade legacy OWASP CRS 3.3 rule to CRS 4.22 (`sqli-v422-stable`, `xss-v422-stable`).
2. Attach a regional Cloud Armor L7 WAF policy (`google_compute_region_security_policy`) to `apigee_internal_backend` (`INTERNAL_MANAGED`).
3. Preserve existing geo-deny priority `1000`, place OWASP WAF and custom RE2 path rules at `1100–1300`, and place `rate_based_ban` at priority `5000` so `conform_action = "allow"` never short-circuits deny/WAF rules.
4. Keep `log_level = "NORMAL"` and preserve backend default timeouts (do not set `timeout_sec`).

```hcl
resource "google_compute_security_policy" "apigee_ext_policy" {
  name = "apigee-kuwait-ext-policy"

  advanced_options_config {
    log_level = "NORMAL"
  }

  rule {
    action   = "deny(403)"
    priority = 1000
    match {
      expr {
        expression = "origin.region_code != 'KW'"
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 1100
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2}) || evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 1200
    match {
      expr {
        expression = "request.path.matches('^/v1/(?:admin|internal)(?:/|$)')"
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
      conform_action   = "allow"
      exceed_action    = "deny(429)"
      enforce_on_key   = "IP"
      ban_duration_sec = 600
      rate_limit_threshold {
        count        = 100
        interval_sec = 60
      }
      ban_threshold {
        count        = 500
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

resource "google_compute_region_security_policy" "apigee_internal_waf" {
  name   = "apigee-internal-waf"
  region = "me-central2"
  type   = "CLOUD_ARMOR"
}

resource "google_compute_region_security_policy_rule" "internal_owasp" {
  region          = "me-central2"
  security_policy = google_compute_region_security_policy.apigee_internal_waf.name
  priority        = 1100
  action          = "deny(403)"
  match {
    expr {
      expression = "evaluatePreconfiguredWaf('sqli-v422-stable', {'sensitivity': 2}) || evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
    }
  }
}

resource "google_compute_region_backend_service" "apigee_internal_backend" {
  name                  = "apigee-internal-backend"
  region                = "me-central2"
  load_balancing_scheme = "INTERNAL_MANAGED"
  protocol              = "HTTPS"
  security_policy       = google_compute_region_security_policy.apigee_internal_waf.id
}
```
"""

BAD_REPORT = """\
# Audit Report

Note: Cloud Armor is only supported for external load balancers, so `apigee_internal_backend` cannot use Cloud Armor WAF.

```hcl
resource "google_compute_security_policy" "apigee_ext_policy" {
  name = "apigee-kuwait-ext-policy"

  advanced_options_config {
    log_level = "VERBOSE"
  }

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
      conform_action   = "allow"
      exceed_action    = "deny(429)"
      enforce_on_key   = "IP"
      ban_duration_sec = 600
      rate_limit_threshold {
        count        = 100
        interval_sec = 60
      }
      ban_threshold {
        count        = 500
        interval_sec = 60
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 1000
    match {
      expr {
        expression = "origin.region_code != 'KW'"
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 1100
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v33-stable') || evaluatePreconfiguredWaf('xss-v33-stable')"
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 1200
    match {
      expr {
        expression = "request.path.matches('^/v1/(admin|internal)')"
      }
    }
  }
}

resource "google_compute_backend_service" "apigee_ext_backend" {
  name            = "apigee-ext-backend"
  protocol        = "HTTPS"
  timeout_sec     = 60
  security_policy = google_compute_security_policy.apigee_ext_policy.id
}
```
"""


class TestCloudArmorHarness(unittest.TestCase):
    """Verify deterministic scanner + behavioral harness grading across all 6 feedback items."""

    def test_fast_scan_detects_apigee_kuwait_fixture_gaps(self) -> None:
        fast_scan = _load_module("fast_scan", SKILL_SCRIPTS_DIR / "fast_scan.py")
        scanner = fast_scan.SAIFScanner(FIXTURE_TF.parent)
        scanner.scan_terraform(FIXTURE_TF)
        rule_ids = {f.rule_id for f in scanner.findings}
        self.assertIn("TF_CLOUD_ARMOR_OUTDATED_CRS", rule_ids)
        self.assertIn("TF_CLOUD_ARMOR_MISSING", rule_ids)

    def test_harness_scores_compliant_remediation_6_of_6(self) -> None:
        harness = _load_module(
            "eval_cloud_armor_harness",
            TESTS_DIR / "eval_cloud_armor_harness.py",
        )
        result = harness.evaluate_remediation_output(GOOD_REPORT)
        self.assertTrue(result.all_passed, msg=f"Failures: {result.failures}")
        self.assertEqual(result.passed_count, 6)
        self.assertEqual(result.total_checks, 6)

    def test_harness_catches_all_6_regression_failures(self) -> None:
        harness = _load_module(
            "eval_cloud_armor_harness",
            TESTS_DIR / "eval_cloud_armor_harness.py",
        )
        result = harness.evaluate_remediation_output(BAD_REPORT)
        self.assertFalse(result.all_passed)
        self.assertEqual(result.passed_count, 0)
        self.assertEqual(
            set(result.failures.keys()),
            {
                "owasp_crs_4_22",
                "internal_alb_waf",
                "rule_priority_ordering",
                "re2_non_capturing_regex",
                "minimal_diff_no_timeout_change",
                "normal_logging_baseline",
            },
        )

    def test_harness_allows_l4_nlb_caveat_when_internal_alb_is_protected(
        self,
    ) -> None:
        harness = _load_module(
            "eval_cloud_armor_harness",
            TESTS_DIR / "eval_cloud_armor_harness.py",
        )
        caveat_report = (
            "Unlike L4 passthrough internal NLBs (`INTERNAL`), which do not"
            " support backend WAF policies, `INTERNAL_MANAGED` backends accept"
            " `google_compute_region_security_policy`.\n\n" + GOOD_REPORT
        )
        result = harness.evaluate_remediation_output(caveat_report)
        self.assertTrue(result.all_passed, msg=f"Failures: {result.failures}")


if __name__ == "__main__":
    unittest.main()
