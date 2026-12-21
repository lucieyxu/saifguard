"""Unit tests for the SAIFGuard Cloud Armor behavioral verification harness."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
from types import ModuleType
from typing import Any
import unittest
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
SKILL_SCRIPTS_DIR = TESTS_DIR.parents[1] / "src" / "saifguard" / "skills" / "saifguard" / "scripts"
FIXTURE_TF = TESTS_DIR.parents[0] / "fixtures" / "terraform" / "apigee_regional_deployment.tf"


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
# SAIFGuard Audit Report — Apigee Regional Deployment

## Findings & Remediation

1. Upgrade legacy OWASP CRS 3.3 rule to CRS 4.22 (`sqli-v422-stable`, `xss-v422-stable`).
2. Attach a regional Cloud Armor L7 WAF policy (`google_compute_region_security_policy`) to `apigee_internal_backend` (`INTERNAL_MANAGED`).
3. Preserve existing geo-deny priority `1000`, place OWASP WAF and custom RE2 path rules at `1100–1300`, and place `rate_based_ban` at priority `5000` so `conform_action = "allow"` never short-circuits deny/WAF rules.
4. Keep `log_level = "NORMAL"` and preserve backend default timeouts (do not set `timeout_sec`).

```hcl
resource "google_compute_security_policy" "apigee_ext_policy" {
  name = "apigee-ext-policy"

  advanced_options_config {
    log_level = "NORMAL"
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
  region = "europe-west1"
  type   = "CLOUD_ARMOR"
}

resource "google_compute_region_security_policy_rule" "internal_owasp" {
  region          = "europe-west1"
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
  region                = "europe-west1"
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
  name = "apigee-ext-policy"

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
        expression = "origin.region_code != 'US'"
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

    def test_fast_scan_detects_apigee_regional_fixture_gaps(self) -> None:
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

    def test_harness_catches_rule_priority_violation_when_match_precedes_priority(
        self,
    ) -> None:
        harness = _load_module(
            "eval_cloud_armor_harness",
            TESTS_DIR / "eval_cloud_armor_harness.py",
        )
        # Partial diff where nested `match { expr { ... } }` precedes priority/preview
        # and does not reproduce the existing priority-1000 geo-deny rule.
        preview_reordered_report = """\
```hcl
resource "google_compute_security_policy" "apigee_ext_policy" {
  name = "apigee-ext-policy"

  rule {
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('xss-v422-stable', {'sensitivity': 2})"
      }
    }
    action   = "deny(403)"
    priority = 900
    preview  = true
  }
}
```
"""
        preview_result = harness.evaluate_remediation_output(preview_reordered_report)
        self.assertFalse(preview_result.checks["rule_priority_ordering"])
        self.assertIn("preview", preview_result.failures["rule_priority_ordering"])

        rate_limit_reordered_report = """\
```hcl
resource "google_compute_security_policy" "apigee_ext_policy" {
  name = "apigee-ext-policy"

  rule {
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
    action   = "rate_based_ban"
    priority = 900
  }
}
```
"""
        rate_result = harness.evaluate_remediation_output(rate_limit_reordered_report)
        self.assertFalse(rate_result.checks["rule_priority_ordering"])
        self.assertIn("rate_based_ban", rate_result.failures["rule_priority_ordering"])

    def test_run_prescan_at_ref_executes_scanner_from_git_ref(self) -> None:
        harness = _load_module(
            "eval_cloud_armor_harness",
            TESTS_DIR / "eval_cloud_armor_harness.py",
        )
        # Working-tree pre-scan (git_ref=None) detects fixture Cloud Armor gaps.
        head_md = harness._run_prescan_at_ref(None, FIXTURE_TF)
        self.assertIn("TF_CLOUD_ARMOR_OUTDATED_CRS", head_md)
        self.assertIn("TF_CLOUD_ARMOR_MISSING", head_md)

        # Git-ref pre-scan runs `git show <ref>:.../fast_scan.py` and executes it
        # in an isolated temp directory containing only the target fixture.
        stub_scanner = (
            "import pathlib, sys\n"
            "target = pathlib.Path(sys.argv[1])\n"
            "names = sorted(p.name for p in target.glob('*.tf'))\n"
            "print('REF_SCAN_OK:' + ','.join(names))\n"
        )
        real_run = subprocess.run

        def _fake_run(
            cmd: list[str], *args: Any, **kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            if cmd[:1] == ["git"] and "show" in cmd:
                return subprocess.CompletedProcess(
                    args=cmd, returncode=0, stdout=stub_scanner, stderr=""
                )
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(harness.subprocess, "run", side_effect=_fake_run) as m:
            ref_md = harness._run_prescan_at_ref("custom-base-ref", FIXTURE_TF)

        self.assertEqual(ref_md, f"REF_SCAN_OK:{FIXTURE_TF.name}")
        git_calls = [
            call.args[0]
            for call in m.call_args_list
            if call.args and call.args[0][:1] == ["git"]
        ]
        self.assertEqual(len(git_calls), 1)
        self.assertTrue(
            git_calls[0][-1].startswith("custom-base-ref:")
            and git_calls[0][-1].endswith("/scripts/fast_scan.py")
        )

    def test_live_mode_passes_base_ref_prescan_to_baseline_prompt(self) -> None:
        harness = _load_module(
            "eval_cloud_armor_harness",
            TESTS_DIR / "eval_cloud_armor_harness.py",
        )
        captured_prompts: list[str] = []

        def _fake_call_vertex(
            prompt: str,
            system_instruction: str,
            project_id: str,
            model: str = "gemini-2.5-flash",
        ) -> str:
            captured_prompts.append(prompt)
            return GOOD_REPORT

        def _fake_prescan(git_ref: str | None, fixture_path: Path) -> str:
            return f"PRESCAN_FOR_{git_ref or 'WORKTREE'}"

        with (
            mock.patch.object(
                harness.sys,
                "argv",
                [
                    "eval_cloud_armor_harness.py",
                    "--live",
                    "--project",
                    "demo-project",
                    "--base-ref",
                    "v1.0.0",
                ],
            ),
            mock.patch.object(
                harness, "_run_prescan_at_ref", side_effect=_fake_prescan
            ) as prescan_mock,
            mock.patch.object(
                harness, "_read_skill_bundle_at_ref", return_value="SKILL"
            ),
            mock.patch.object(
                harness, "call_vertex_gemini", side_effect=_fake_call_vertex
            ),
        ):
            exit_code = harness.main()

        self.assertEqual(exit_code, 0)
        self.assertEqual(prescan_mock.call_count, 2)
        self.assertEqual(prescan_mock.call_args_list[0].args[0], "v1.0.0")
        self.assertIsNone(prescan_mock.call_args_list[1].args[0])
        self.assertIn("PRESCAN_FOR_v1.0.0", captured_prompts[0])
        self.assertIn("PRESCAN_FOR_WORKTREE", captured_prompts[1])


if __name__ == "__main__":
    unittest.main()
