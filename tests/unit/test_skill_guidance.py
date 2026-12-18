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


if __name__ == "__main__":
    unittest.main()
