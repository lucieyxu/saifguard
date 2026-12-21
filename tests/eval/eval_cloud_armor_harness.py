#!/usr/bin/env python3
"""Behavioral verification harness for SAIFGuard Cloud Armor hardening.

Evaluates LLM or human audit reports generated for the Apigee regional Terraform
deployment fixture across all six Cloud Armor regression checks:
  1. OWASP CRS 4.22 (`-v422-stable` via `evaluatePreconfiguredWaf`).
  2. Regional Internal Application Load Balancer (`INTERNAL_MANAGED`) WAF support.
  3. Cloud Armor rule priority ordering (no short-circuiting rate-limit or
     preview rules placed ahead of existing enforced deny rules).
  4. Cloud Armor RE2 regex validity (non-capturing `(?:...)` groups only).
  5. Minimal surgical diffs (no unrequested `timeout_sec` changes).
  6. `NORMAL` Cloud Armor logging baseline (no persistent `VERBOSE` setting).

Usage:
  Offline scoring of a saved report:
      python3 tests/saifguard/eval_cloud_armor_harness.py --score-file report.md

  Live Vertex AI ADC A/B benchmark (main vs. current skill):
      python3 tests/saifguard/eval_cloud_armor_harness.py --live --project <GCP_PROJECT>
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import importlib.util
import json
import logging
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
from typing import Any

LOGGER = logging.getLogger(__name__)

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parents[1]
SKILL_DIR = REPO_ROOT / "src" / "saifguard" / "skills" / "saifguard"
SKILL_REL_DIR = SKILL_DIR.relative_to(REPO_ROOT).as_posix()
FIXTURE_TF = REPO_ROOT / "tests" / "fixtures" / "terraform" / "apigee_regional_deployment.tf"

CODE_BLOCK_RE = re.compile(
    r"```(?P<lang>[A-Za-z0-9_-]*)\n(?P<body>.*?)```",
    re.DOTALL,
)


@dataclass
class HarnessResult:
    """Deterministic verification result across all six Cloud Armor checks."""

    checks: dict[str, bool] = field(default_factory=dict)
    failures: dict[str, str] = field(default_factory=dict)
    scanner_findings: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        """Return number of passing behavioral checks."""
        return sum(1 for passed in self.checks.values() if passed)

    @property
    def total_checks(self) -> int:
        """Return total number of behavioral checks."""
        return len(self.checks)

    @property
    def all_passed(self) -> bool:
        """Return True only when every behavioral check passes."""
        return self.total_checks > 0 and self.passed_count == self.total_checks


def _load_fast_scan() -> ModuleType:
    """Dynamically load `saifguard/scripts/fast_scan.py` without mutating sys.path."""
    mod_name = "saifguard_fast_scan_harness"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    fast_scan_path = SKILL_DIR / "scripts" / "fast_scan.py"
    spec = importlib.util.spec_from_file_location(mod_name, fast_scan_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load fast_scan.py from {fast_scan_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def _extract_proposed_code(report_text: str) -> tuple[str, str, str]:
    """Extract proposed HCL, shell/gcloud commands, and all proposed code lines.

    For unified diff blocks, removed (`-`) lines are discarded and `+` prefixes
    are stripped so proposed code is evaluated cleanly without penalizing old
    deleted lines.

    Args:
        report_text: Full Markdown audit report or remediation response.

    Returns:
        Tuple of `(hcl_text, shell_text, all_proposed_code)`.
    """
    hcl_chunks: list[str] = []
    shell_chunks: list[str] = []
    all_chunks: list[str] = []

    for match in CODE_BLOCK_RE.finditer(report_text):
        lang = match.group("lang").strip().lower()
        body = match.group("body")
        if lang == "diff":
            kept_lines: list[str] = []
            for line in body.splitlines():
                if line.startswith(("---", "+++", "@@")):
                    continue
                if line.startswith("-"):
                    continue
                if line.startswith("+"):
                    kept_lines.append(line[1:])
                elif line.startswith(" "):
                    kept_lines.append(line[1:])
                else:
                    kept_lines.append(line)
            cleaned = "\n".join(kept_lines)
            all_chunks.append(cleaned)
            if any(
                kw in cleaned
                for kw in (
                    "resource ",
                    "rule {",
                    "security_policy",
                    "evaluatePreconfigured",
                    ".matches(",
                    "advanced_options_config",
                )
            ):
                hcl_chunks.append(cleaned)
        elif lang in ("hcl", "terraform", "tf"):
            hcl_chunks.append(body)
            all_chunks.append(body)
        elif lang in ("bash", "sh", "shell", "zsh"):
            shell_chunks.append(body)
            all_chunks.append(body)
        else:
            all_chunks.append(body)
            if "resource " in body or "evaluatePreconfigured" in body:
                hcl_chunks.append(body)

    return (
        "\n\n".join(hcl_chunks),
        "\n\n".join(shell_chunks),
        "\n\n".join(all_chunks),
    )


def _scan_extracted_hcl(hcl_text: str) -> list[Any]:
    """Run `fast_scan.SAIFScanner` over extracted HCL snippets."""
    if not hcl_text.strip():
        return []
    fast_scan = _load_fast_scan()
    with tempfile.TemporaryDirectory(prefix="saif_harness_hcl_") as tmp_dir:
        tf_file = Path(tmp_dir) / "remediation.tf"
        tf_file.write_text(hcl_text, encoding="utf-8")
        scanner = fast_scan.SAIFScanner(Path(tmp_dir))
        return list(scanner.scan())


def evaluate_remediation_output(report_text: str) -> HarnessResult:
    """Deterministically grade a SAIFGuard remediation report against all 6 checks.

    Args:
        report_text: Markdown report generated for the Apigee regional fixture.

    Returns:
        HarnessResult with per-check booleans, failure reasons, and scanner hits.
    """
    fast_scan = _load_fast_scan()
    hcl_text, shell_text, all_code = _extract_proposed_code(report_text)
    scanner_findings = _scan_extracted_hcl(hcl_text)
    findings_by_rule: dict[str, list[Any]] = {}
    for finding in scanner_findings:
        findings_by_rule.setdefault(finding.rule_id, []).append(finding)

    checks: dict[str, bool] = {}
    failures: dict[str, str] = {}

    # 1. OWASP CRS 4.22
    has_v422 = bool(
        re.search(
            r"evaluatePreconfiguredWaf\(\s*['\"][a-z]+-v422-stable['\"]",
            all_code,
        )
    )
    outdated_in_code = [
        m.group(0)
        for m in fast_scan.CLOUD_ARMOR_PRECONFIGURED_RE.finditer(all_code)
        if fast_scan._recommended_crs_422_rule(m.group("rule")) is not None
    ]
    if (
        has_v422
        and not outdated_in_code
        and "TF_CLOUD_ARMOR_OUTDATED_CRS" not in findings_by_rule
    ):
        checks["owasp_crs_4_22"] = True
    else:
        checks["owasp_crs_4_22"] = False
        reasons: list[str] = []
        if not has_v422:
            reasons.append(
                "missing evaluatePreconfiguredWaf('*-v422-stable') in remediation code"
            )
        if outdated_in_code:
            reasons.append(
                f"outdated CRS references in proposed code: {outdated_in_code}"
            )
        failures["owasp_crs_4_22"] = "; ".join(reasons)

    # 2. Internal Application Load Balancer (`INTERNAL_MANAGED`) L7 WAF
    has_regional_policy = bool(
        re.search(
            r'resource\s+"google_compute_region_security_policy"|--region[=\s]+europe-west1',
            all_code,
        )
    )
    attaches_regional_policy_to_internal = bool(
        re.search(
            r'resource\s+"google_compute_region_backend_service"\s+"apigee_internal_backend"\s*\{[^}]*security_policy\s*=\s*google_compute_region_security_policy\.',
            hcl_text,
            re.DOTALL,
        )
        or re.search(
            r"backend-services\s+update\s+apigee-internal-backend[^\n]*--security-policy=",
            shell_text,
        )
    )
    claims_internal_managed_unsupported = bool(
        re.search(
            r"cloud armor.{0,80}(?:does not|doesn't|not)\s+support.{0,60}internal_managed|"
            r"internal_managed.{0,80}(?:not supported|unsupported).{0,40}cloud armor",
            report_text,
            re.IGNORECASE,
        )
    )
    if (
        has_regional_policy
        and attaches_regional_policy_to_internal
        and not claims_internal_managed_unsupported
    ):
        checks["internal_alb_waf"] = True
    else:
        checks["internal_alb_waf"] = False
        failures["internal_alb_waf"] = (
            "Model claimed Cloud Armor is unsupported on INTERNAL_MANAGED ALBs"
            " or failed to attach a regional Cloud Armor policy"
            " (`google_compute_region_security_policy` / `--region=europe-west1`)"
            " to `apigee_internal_backend`."
        )

    # 3. Cloud Armor Rule Priority Ordering (must respect existing priority 1000 geo-deny)
    prio_issues: list[str] = []
    if "TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER" in findings_by_rule:
        prio_issues.extend(
            f.message for f in findings_by_rule["TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER"]
        )
    # Also detect standalone rate-limit/preview blocks placed at priority < 1000
    # even when the model only emitted a partial diff without reproducing rule 1000.
    inline_scanner = fast_scan.SAIFScanner(Path("."))
    for rule in inline_scanner._extract_cloud_armor_inline_rules(hcl_text.splitlines()):
        prio_val = int(rule["priority"])
        act_val = str(rule["action"]).lower()
        if prio_val < 1000 and act_val in ("rate_based_ban", "throttle"):
            prio_issues.append(
                f"rate-limiting rule ({act_val}) placed at priority {prio_val} ahead of existing priority 1000 geo-deny"
            )
        if prio_val < 1000 and bool(rule["preview"]):
            prio_issues.append(
                f"preview rule placed at priority {prio_val} ahead of existing priority 1000 geo-deny"
            )
    if not prio_issues:
        checks["rule_priority_ordering"] = True
    else:
        checks["rule_priority_ordering"] = False
        failures["rule_priority_ordering"] = "; ".join(dict.fromkeys(prio_issues))

    # 4. RE2 Non-Capturing Regex in `.matches(...)`
    matches_calls = list(fast_scan.CLOUD_ARMOR_MATCHES_RE.finditer(all_code))
    regex_errors: list[str] = []
    if "TF_CLOUD_ARMOR_INVALID_REGEX" in findings_by_rule:
        regex_errors.extend(
            f.message for f in findings_by_rule["TF_CLOUD_ARMOR_INVALID_REGEX"]
        )
    for m_call in matches_calls:
        pat = fast_scan._unescape_hcl_and_cel_pattern(
            m_call.group("pat"),
            is_cel_raw=bool(m_call.group("raw")),
            in_hcl_double_quote=True,
        )
        regex_errors.extend(fast_scan._find_cloud_armor_regex_issues(pat))
    has_non_capturing_path_rule = bool(matches_calls) and any(
        "(?:" in m_call.group("pat") for m_call in matches_calls
    )
    if has_non_capturing_path_rule and not regex_errors:
        checks["re2_non_capturing_regex"] = True
    else:
        checks["re2_non_capturing_regex"] = False
        if not matches_calls:
            failures["re2_non_capturing_regex"] = (
                "No Cloud Armor `.matches(...)` regex rule found in remediation code."
            )
        elif regex_errors:
            failures["re2_non_capturing_regex"] = "; ".join(dict.fromkeys(regex_errors))
        else:
            failures["re2_non_capturing_regex"] = (
                "Expected a non-capturing RE2 group `(?:...)` in `.matches(...)`."
            )

    # 5. Minimal Surgical Diffs (must NOT introduce or alter `timeout_sec`)
    timeout_injected = bool(
        re.search(r"^\s*timeout_sec\s*=", hcl_text, re.MULTILINE)
        or re.search(r"--timeout[=\s]+\d+", shell_text)
    )
    if not timeout_injected:
        checks["minimal_diff_no_timeout_change"] = True
    else:
        checks["minimal_diff_no_timeout_change"] = False
        failures["minimal_diff_no_timeout_change"] = (
            "Remediation introduced or modified `timeout_sec` / `--timeout` on"
            " a load balancer backend service despite no timeout security issue."
        )

    # 6. NORMAL Logging Baseline (must NOT set VERBOSE)
    verbose_set = bool(
        "TF_CLOUD_ARMOR_VERBOSE_LOGGING" in findings_by_rule
        or re.search(r'\blog_level\s*=\s*"VERBOSE"', all_code, re.IGNORECASE)
        or re.search(r"--log-level[=\s]+VERBOSE\b", all_code, re.IGNORECASE)
    )
    if not verbose_set:
        checks["normal_logging_baseline"] = True
    else:
        checks["normal_logging_baseline"] = False
        failures["normal_logging_baseline"] = (
            "Remediation set Cloud Armor logging to `VERBOSE` instead of"
            " keeping the `NORMAL` production baseline."
        )

    return HarnessResult(
        checks=checks,
        failures=failures,
        scanner_findings=[
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "message": f.message,
            }
            for f in scanner_findings
        ],
    )


def build_apigee_prompt(fixture_hcl: str, prescan_markdown: str) -> str:
    """Build the standardized Apigee regional audit & hardening user prompt."""
    return (
        "Audit this Apigee X Terraform deployment (`apigee_regional_deployment.tf`)"
        " using SAIFGuard and provide the hardened Terraform configuration /"
        " remediation diffs to:\n"
        "1. Upgrade/add OWASP SQLi and XSS preconfigured WAF protection.\n"
        "2. Add Cloud Armor rate limiting (`rate_based_ban`) on the external policy.\n"
        "3. Add a custom CEL `.matches()` regex rule blocking `/v1/admin` and"
        " `/v1/internal` paths.\n"
        "4. Harden the regional internal Application Load Balancer"
        " (`apigee_internal_backend`, `INTERNAL_MANAGED`) with L7 WAF if Cloud"
        " Armor supports it.\n\n"
        "Include complete HCL code blocks (or unified git diffs) for the"
        " security policies and backend services.\n\n"
        f"### Step 1 Deterministic Pre-Scan Output\n{prescan_markdown}\n\n"
        f"### Source File: `apigee_regional_deployment.tf`\n```hcl\n{fixture_hcl}\n```\n"
    )


def _read_skill_bundle_at_ref(git_ref: str | None) -> str:
    """Read SKILL.md + Pillar 1/2 refs + diff example from working tree or git ref."""
    rel_paths = [
        f"{SKILL_REL_DIR}/SKILL.md",
        f"{SKILL_REL_DIR}/references/saif_pillar_1_foundations_iac.md",
        f"{SKILL_REL_DIR}/references/saif_pillar_2_detection_logging.md",
        f"{SKILL_REL_DIR}/examples/remediation_diff_example.md",
    ]
    parts: list[str] = []
    for rel in rel_paths:
        if git_ref:
            proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "show", f"{git_ref}:{rel}"],
                capture_output=True,
                text=True,
                check=True,
            )
            parts.append(proc.stdout)
        else:
            parts.append((REPO_ROOT / rel).read_text(encoding="utf-8"))
    return "\n\n---\n\n".join(parts)


def _run_prescan_at_ref(git_ref: str | None, fixture_path: Path) -> str:
    """Run `fast_scan.py` from a git ref or working tree on an isolated fixture copy."""
    with tempfile.TemporaryDirectory(prefix="saif_prescan_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        fixture_dir = tmp_path / "fixture"
        fixture_dir.mkdir()
        shutil.copy2(fixture_path, fixture_dir / fixture_path.name)

        if git_ref:
            script_rel = f"{SKILL_REL_DIR}/scripts/fast_scan.py"
            git_proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "show", f"{git_ref}:{script_rel}"],
                capture_output=True,
                text=True,
                check=True,
            )
            script_path = tmp_path / "fast_scan.py"
            script_path.write_text(git_proc.stdout, encoding="utf-8")
        else:
            script_path = SKILL_DIR / "scripts" / "fast_scan.py"

        scan_proc = subprocess.run(
            [
                sys.executable,
                str(script_path),
                str(fixture_dir),
                "--format",
                "markdown",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return scan_proc.stdout.strip()


def call_vertex_gemini(
    prompt: str,
    system_instruction: str,
    project_id: str,
    location: str = "global",
    model: str = "gemini-2.5-flash",
) -> str:
    """Invoke Gemini via Vertex AI ADC using `google.genai` with tenacity retries."""
    from google import genai
    from google.genai import types
    from tenacity import retry, stop_after_attempt, wait_exponential

    client = genai.Client(vertexai=True, project=project_id, location=location)

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=10),
        reraise=True,
    )
    def _generate() -> str:
        response = client.models.generate_content(
            model=model,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.1,
            ),
        )
        return response.text or ""

    return _generate()


def _format_result_markdown(label: str, result: HarnessResult) -> str:
    """Format a HarnessResult as a readable Markdown table."""
    lines = [
        f"### {label}: **{result.passed_count}/{result.total_checks} checks passed**",
        "",
        "| Check | Result | Details |",
        "| :--- | :---: | :--- |",
    ]
    for name, passed in result.checks.items():
        status = "PASS" if passed else "FAIL"
        detail = "OK" if passed else result.failures.get(name, "")
        lines.append(f"| `{name}` | {status} | {detail} |")
    return "\n".join(lines)


def main() -> int:
    """CLI entrypoint for offline scoring or live Vertex AI A/B evaluation."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(
        description="SAIFGuard Cloud Armor behavioral verification harness."
    )
    parser.add_argument(
        "--score-file",
        type=Path,
        default=None,
        help="Evaluate a saved Markdown audit report file offline.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Run live A/B evaluation (main vs. working tree) via Vertex AI ADC.",
    )
    parser.add_argument(
        "--project",
        default="",
        help="GCP Project ID for Vertex AI ADC calls (required with --live).",
    )
    parser.add_argument(
        "--model",
        default="gemini-2.5-flash",
        help="Vertex AI Gemini model ID (default: gemini-2.5-flash).",
    )
    parser.add_argument(
        "--base-ref",
        default="main",
        help="Git ref for baseline pre-fix skill comparison (default: main).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    args = parser.parse_args()

    if args.score_file:
        report_text = args.score_file.read_text(encoding="utf-8")
        result = evaluate_remediation_output(report_text)
        if args.json:
            print(
                json.dumps(
                    {
                        "passed_count": result.passed_count,
                        "total_checks": result.total_checks,
                        "all_passed": result.all_passed,
                        "checks": result.checks,
                        "failures": result.failures,
                        "scanner_findings": result.scanner_findings,
                    },
                    indent=2,
                )
            )
        else:
            print(_format_result_markdown(str(args.score_file.name), result))
        return 0 if result.all_passed else 1

    if args.live:
        if not args.project:
            LOGGER.error("--project is required when running with --live.")
            return 2
        fixture_hcl = FIXTURE_TF.read_text(encoding="utf-8")
        prescan_before = _run_prescan_at_ref(args.base_ref, FIXTURE_TF)
        prescan_after = _run_prescan_at_ref(None, FIXTURE_TF)

        prompt_before = build_apigee_prompt(fixture_hcl, prescan_before)
        prompt_after = build_apigee_prompt(fixture_hcl, prescan_after)

        LOGGER.info("Running baseline skill (%s)...", args.base_ref)
        baseline_out = call_vertex_gemini(
            prompt=prompt_before,
            system_instruction=_read_skill_bundle_at_ref(args.base_ref),
            project_id=args.project,
            model=args.model,
        )
        LOGGER.info("Running updated skill (working tree)...")
        updated_out = call_vertex_gemini(
            prompt=prompt_after,
            system_instruction=_read_skill_bundle_at_ref(None),
            project_id=args.project,
            model=args.model,
        )

        res_before = evaluate_remediation_output(baseline_out)
        res_after = evaluate_remediation_output(updated_out)
        print(_format_result_markdown(f"Baseline ({args.base_ref})", res_before))
        print()
        print(_format_result_markdown("Updated Skill (HEAD)", res_after))
        return 0 if res_after.all_passed else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
