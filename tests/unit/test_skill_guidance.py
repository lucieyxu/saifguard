"""Contract tests verifying SAIFGuard skill instructions and reference rulebooks."""

from __future__ import annotations

from pathlib import Path
import unittest

SKILL_DIR = Path(__file__).resolve().parents[2] / "src" / "saifguard" / "skills" / "saifguard"
REFS_DIR = SKILL_DIR / "references"
EXAMPLES_DIR = SKILL_DIR / "examples"


class TestSkillGuidance(unittest.TestCase):
    """Verify SAIFGuard markdown rulebooks encode required GCP security guidance."""

    def test_cloud_armor_mandates_owasp_crs_4_22(self) -> None:
        pillar1 = (REFS_DIR / "saif_pillar_1_foundations_iac.md").read_text(
            encoding="utf-8"
        )
        gcp_ref = (REFS_DIR / "saif_gcp_live_audit.md").read_text(encoding="utf-8")

        self.assertIn("evaluatePreconfiguredWaf", pillar1)
        self.assertIn("-v422-stable", pillar1)
        self.assertIn("4.22", pillar1)
        self.assertNotIn("sqli-v33-stable", pillar1)
        self.assertNotIn("sqli-v30-stable", pillar1)
        self.assertIn("v422-stable", gcp_ref)

    def test_cloud_armor_covers_internal_application_load_balancers(
        self,
    ) -> None:
        pillar1 = (REFS_DIR / "saif_pillar_1_foundations_iac.md").read_text(
            encoding="utf-8"
        )
        gcp_ref = (REFS_DIR / "saif_gcp_live_audit.md").read_text(encoding="utf-8")

        self.assertIn("INTERNAL_MANAGED", pillar1)
        self.assertIn("google_compute_region_backend_service", pillar1)
        self.assertIn("google_compute_region_security_policy", pillar1)
        self.assertIn("INTERNAL_MANAGED", gcp_ref)
        self.assertIn("region", gcp_ref.lower())

    def test_cloud_armor_rule_priority_ordering_prevents_bypass_and_log_noise(
        self,
    ) -> None:
        pillar1 = (REFS_DIR / "saif_pillar_1_foundations_iac.md").read_text(
            encoding="utf-8"
        )
        # Ensure the buggy priority 100 rate_based_ban before WAF 1000 is gone
        self.assertNotIn('priority = "100"', pillar1)
        self.assertIn("conform_action", pillar1)
        self.assertIn("short-circuit", pillar1.lower())
        self.assertIn("preview", pillar1.lower())
        # Verify rate_based_ban priority in example is numerically greater than WAF rule priority
        waf_idx = pillar1.index("sqli-v422-stable")
        rl_idx = pillar1.index('action   = "rate_based_ban"')
        self.assertLess(waf_idx, rl_idx)
        # Verify required Cloud Armor rate_based_ban options are present
        self.assertIn('enforce_on_key   = "IP"', pillar1)
        self.assertIn("ban_duration_sec", pillar1)
        self.assertIn("ban_threshold", pillar1)

    def test_cloud_armor_documents_re2_non_capturing_groups(self) -> None:
        pillar1 = (REFS_DIR / "saif_pillar_1_foundations_iac.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("RE2", pillar1)
        self.assertIn("(?:...)", pillar1)
        self.assertIn("capturing", pillar1.lower())

    def test_remediations_enforce_minimal_surgical_diffs(self) -> None:
        skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        diff_example = (EXAMPLES_DIR / "remediation_diff_example.md").read_text(
            encoding="utf-8"
        )
        pillar1 = (REFS_DIR / "saif_pillar_1_foundations_iac.md").read_text(
            encoding="utf-8"
        )

        self.assertIn("timeout_sec", skill_md)
        self.assertIn("unrelated", skill_md.lower())
        self.assertNotIn("timeout_sec", diff_example)
        self.assertIn("timeout_sec", pillar1)

    def test_cloud_armor_defaults_to_normal_logging_not_verbose(self) -> None:
        pillar1 = (REFS_DIR / "saif_pillar_1_foundations_iac.md").read_text(
            encoding="utf-8"
        )
        pillar2 = (REFS_DIR / "saif_pillar_2_detection_logging.md").read_text(
            encoding="utf-8"
        )

        self.assertIn("NORMAL", pillar1)
        self.assertIn("VERBOSE", pillar1)
        self.assertIn("NORMAL", pillar2)
        self.assertIn("VERBOSE", pillar2)


if __name__ == "__main__":
    unittest.main()
