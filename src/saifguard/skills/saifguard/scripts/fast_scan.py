#!/usr/bin/env python3
"""SAIFGuard Fast Pre-Scanner.

Zero-dependency deterministic scanner for Google SAIF & OWASP Top 10 for LLMs.
Audits Terraform, Python GenAI/RAG code, and Dockerfiles.
100% offline, zero telemetry.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import fnmatch
import json
import os
import pathlib
import re
import sys
from typing import Any


@dataclasses.dataclass
class Finding:
  """Single deterministic SAIF security finding."""

  rule_id: str
  severity: str  # CRITICAL, HIGH, MEDIUM, LOW
  saif_pillar: str
  owasp_category: str
  file_path: str
  line_number: int
  message: str
  snippet: str = ""
  remediation: str = ""
  title: str = ""
  category: str = "Application & IaC"
  description: str = ""
  location: str = ""
  url: str = ""

  def __post_init__(self):
    if not self.title:
      self.title = self.message.split(".")[0] if self.message else self.rule_id
    if not self.description:
      self.description = self.message
    if not self.location:
      self.location = f"{self.file_path}:{self.line_number}"
    if not self.url and self.file_path:
      abs_p = pathlib.Path(self.file_path).resolve()
      self.url = f"file://{abs_p}#L{self.line_number}"


# Default directories to ignore during traversal
DEFAULT_IGNORES = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".terraform",
    "dist",
    "build",
}

# Regex patterns for API keys and credentials
API_KEY_PATTERNS = [
    (re.compile(r"AIzaSy[A-Za-z0-9_-]{33}"), "Google API Key (AIzaSy...)"),
    (
        re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
        "OpenAI / Generic Secret Key (sk-...)",
    ),
    (
        re.compile(
            r"""(?:api_key|apiKey|secret_key|private_key)\s*=\s*['"][A-Za-z0-9_\-]{16,}['"]"""
        ),
        "Hardcoded API Key / Secret",
    ),
]

CLOUD_ARMOR_POLICY_RESOURCES = frozenset({
    "google_compute_security_policy",
    "google_compute_security_policy_rule",
    "google_compute_region_security_policy",
    "google_compute_region_security_policy_rule",
})

CLOUD_ARMOR_PRECONFIGURED_RE = re.compile(
    r"""(?P<fn>evaluatePreconfigured(?:Waf|Expr))\(\s*['"](?P<rule>[^'"]+)['"]"""
)

EXPLICIT_IP_GEO_DENY_EXPR_RE = re.compile(
    r"\b(?:origin\.(?:region_code|ip|asn)|inIpRange|evaluateThreatIntelligence)\b"
)

OWASP_CRS_OUTDATED_RULE_RE = re.compile(
    r"^(?P<category>sqli|xss|lfi|rfi|rce|methodenforcement|scannerdetection|"
    r"protocolattack|php|sessionfixation|java|nodejs|generic)"
    r"-(?:v30|v33)?-?(?:stable|canary)$",
    re.IGNORECASE,
)


def _recommended_crs_422_rule(rule_name: str) -> str | None:
  """Return the CRS 4.22 stable rule replacement if rule_name is an outdated OWASP CRS rule."""
  m = OWASP_CRS_OUTDATED_RULE_RE.match(rule_name.strip())
  if not m:
    return None
  category = m.group("category").lower()
  if category == "nodejs":
    return "generic-v422-stable"
  return f"{category}-v422-stable"


CLOUD_ARMOR_MATCHES_RE = re.compile(
    r"""\.matches\(\s*(?P<raw>[rR])?(?P<quote>'|")(?P<pat>(?:\\.|(?!(?P=quote)).)*)(?P=quote)\s*\)"""
)

RE2_FLAG_GROUP_RE = re.compile(r"^[imsU]+(?:-[imsU]+)?[:)]|^-[imsU]+[:)]")
JS_REGEX_DELIMITER_RE = re.compile(r"^/(?P<body>.+)/(?P<flags>[gimsuy]*)$")


def _looks_like_js_delimited_regex(pattern: str) -> bool:
  """Return True when pattern uses JavaScript `/.../` regex delimiters rather than a plain path regex."""
  m = JS_REGEX_DELIMITER_RE.match(pattern)
  if not m:
    return False
  body = m.group("body")
  return body.startswith("^") or body.endswith("$") or r"\/" in body


def _unescape_hcl_and_cel_pattern(
    raw_pat: str, is_cel_raw: bool, in_hcl_double_quote: bool
) -> str:
  """Unescape HCL and CEL string literal layers to obtain the RE2 regex pattern."""
  pat = raw_pat
  if in_hcl_double_quote:
    pat = pat.replace('\\"', '"').replace("\\\\", "\\")
  if not is_cel_raw:
    pat = pat.replace("\\'", "'").replace("\\\\", "\\")
  return pat


def _find_cloud_armor_regex_issues(pattern: str) -> list[str]:
  """Inspect an RE2 pattern for constructs rejected by Cloud Armor (capturing groups, lookarounds, backrefs, JS delimiters)."""
  issues: list[str] = []
  if _looks_like_js_delimited_regex(pattern):
    issues.append(
        "JavaScript-style `/.../` regex delimiters are invalid in Cloud Armor"
        " RE2 (omit outer slashes and use inline flags like `(?i)`)"
    )
  in_char_class = False
  i = 0
  n = len(pattern)
  while i < n:
    ch = pattern[i]
    if ch == "\\":
      if not in_char_class and i + 1 < n and pattern[i + 1] in "123456789":
        msg = "backreferences (\\1-\\9) are unsupported by RE2"
        if msg not in issues:
          issues.append(msg)
      i += 2
      continue
    if in_char_class:
      # Handle POSIX bracket expressions like [:alpha:], [.ch.], [=a=] inside [...].
      if ch == "[" and i + 1 < n and pattern[i + 1] in (":", ".", "="):
        delim = pattern[i + 1]
        close_idx = pattern.find(f"{delim}]", i + 2)
        if close_idx != -1:
          i = close_idx + 2
          continue
      if ch == "]":
        in_char_class = False
      i += 1
      continue
    if ch == "[":
      in_char_class = True
      # Handle leading ']' or '^]' inside a character class as a literal.
      if i + 1 < n and pattern[i + 1] == "^":
        i += 1
      if i + 1 < n and pattern[i + 1] == "]":
        i += 1
      i += 1
      continue
    if ch == "(":
      if i + 1 < n and pattern[i + 1] == "?":
        rest = pattern[i + 2 :]
        if rest.startswith(":"):
          i += 3
          continue
        if rest.startswith(("=", "!", "<=", "<!")):
          msg = "lookaround assertions ((?=...), (?!...), (?<=...), (?<!...)) are unsupported by RE2"
          if msg not in issues:
            issues.append(msg)
          i += 2
          continue
        if rest.startswith(("P<", "<")):
          msg = "named capturing groups (?P<...>) are disallowed by Cloud Armor RE2"
          if msg not in issues:
            issues.append(msg)
          i += 2
          continue
        if RE2_FLAG_GROUP_RE.match(rest):
          i += 2
          continue
        msg = "unsupported group construct in Cloud Armor RE2"
        if msg not in issues:
          issues.append(msg)
        i += 2
        continue
      msg = "capturing groups (...) are disallowed by Cloud Armor RE2 (use non-capturing (?:...))"
      if msg not in issues:
        issues.append(msg)
    i += 1
  return issues


class SAIFScanner:
  """Scans repositories for SAIF and OWASP AI security violations."""

  def __init__(
      self,
      root_dir: str | pathlib.Path,
      ignore_file: str | pathlib.Path | None = None,
  ):
    self.root_dir = pathlib.Path(root_dir).resolve()
    self.findings: list[Finding] = []
    self.ignored_rules_by_file: dict[str, set[str]] = {}
    self.ignored_globs: list[str] = []
    self._dir_ca_rules: dict[pathlib.Path, list[dict[str, Any]]] = {}
    self._dir_ca_aliases: dict[pathlib.Path, dict[str, str]] = {}
    self._load_ignore_file(ignore_file)

  def _load_ignore_file(self, ignore_file: str | pathlib.Path | None) -> None:
    """Load .saifguardignore if present."""
    if not ignore_file:
      potential = self.root_dir / ".saifguardignore"
      if potential.is_file():
        ignore_file = potential

    if ignore_file and pathlib.Path(ignore_file).is_file():
      for line in (
          pathlib.Path(ignore_file).read_text(encoding="utf-8").splitlines()
      ):
        line = line.strip()
        if not line or line.startswith("#"):
          continue
        if ":" in line:
          path_part, rule_part = line.split(":", 1)
          norm_path = os.path.normpath(path_part.strip())
          self.ignored_rules_by_file.setdefault(norm_path, set()).add(
              rule_part.strip()
          )
        else:
          self.ignored_globs.append(line)

  def _record_finding(
      self, finding: Finding, abs_path: pathlib.Path | None = None
  ) -> None:
    """Appends a finding with its file:// URL resolved against root_dir."""
    target = (
        abs_path
        if abs_path is not None
        else (self.root_dir / finding.file_path)
    )
    finding.url = f"file://{target.resolve()}#L{finding.line_number}"
    self.findings.append(finding)

  def is_path_ignored(self, path: pathlib.Path) -> bool:
    """Check if a file or directory matches ignore rules or escapes root_dir."""
    if path.is_symlink():
      return True
    try:
      resolved = path.resolve()
      resolved.relative_to(self.root_dir)
      rel_path = path.relative_to(self.root_dir)
    except (OSError, ValueError):
      return True
    rel = str(rel_path)
    for part in rel_path.parts:
      if part in DEFAULT_IGNORES:
        return True
    for glob_pat in self.ignored_globs:
      if fnmatch.fnmatch(rel, glob_pat) or fnmatch.fnmatch(path.name, glob_pat):
        return True
    return False

  def is_rule_suppressed(
      self,
      rule_id: str,
      file_path: pathlib.Path,
      line_num: int,
      lines: list[str],
  ) -> bool:
    """Check if a rule is suppressed via .saifguardignore or inline comments."""
    rel = str(file_path.relative_to(self.root_dir))
    if (
        rel in self.ignored_rules_by_file
        and rule_id in self.ignored_rules_by_file[rel]
    ):
      return True

    # Check file-level suppression (in the first 10 lines)
    for header_line in lines[:10]:
      if "saifguard:ignore" in header_line:
        match = re.search(
            r"saifguard:ignore(?:\s+([A-Za-z0-9_]+))?", header_line
        )
        if match:
          spec = match.group(1)
          if not spec or spec == rule_id:
            return True

    # Check inline comments on the same line or line immediately preceding
    check_lines = []
    if 1 <= line_num <= len(lines):
      check_lines.append(lines[line_num - 1])
    if line_num > 1 and (line_num - 1) <= len(lines):
      check_lines.append(lines[line_num - 2])

    for line in check_lines:
      if "saifguard:ignore" in line:
        match = re.search(r"saifguard:ignore(?:\s+([A-Za-z0-9_]+))?", line)
        if match:
          specific_rule = match.group(1)
          if not specific_rule or specific_rule == rule_id:
            return True
    return False

  def scan(self) -> list[Finding]:
    """Execute scan across all recognized files in the repository."""
    self.findings = []
    self._dir_ca_rules = {}
    self._dir_ca_aliases = {}
    for root, dirs, files in os.walk(self.root_dir):
      dirs[:] = [
          d
          for d in dirs
          if d not in DEFAULT_IGNORES
          and not self.is_path_ignored(pathlib.Path(root) / d)
      ]
      dir_path = pathlib.Path(root)
      for file_name in sorted(files):
        file_path = dir_path / file_name
        if self.is_path_ignored(file_path):
          continue

        if file_name.endswith(".tf"):
          self.scan_terraform(file_path, defer_policy_priority_check=True)
        elif file_name.endswith(".py"):
          self.scan_python(file_path)
        elif file_name in (
            "Dockerfile",
            "Containerfile",
        ) or file_name.startswith("Dockerfile."):
          self.scan_dockerfile(file_path)
      self._flush_dir_cloud_armor_priorities(dir_path)
    return self.findings

  # -------------------------------------------------------------------------
  # Terraform / IaC Scanner (with Variable & tfvars Resolution)
  # -------------------------------------------------------------------------
  def _load_tf_vars_for_dir(self, dir_path: pathlib.Path) -> dict[str, Any]:
    """Parse variable defaults, locals, and tfvars within a directory."""
    if not hasattr(self, "_tf_vars_cache"):
      self._tf_vars_cache: dict[pathlib.Path, dict[str, Any]] = {}
    if dir_path in self._tf_vars_cache:
      return self._tf_vars_cache[dir_path]

    var_map: dict[str, Any] = {}
    if not dir_path.is_dir():
      return var_map

    # 1. Parse variables.tf / *.tf for variable "name" { default = ... }
    var_block_re = re.compile(
        r'variable\s+"([^"]+)"\s*\{([^}]*)\}', re.MULTILINE | re.DOTALL
    )
    default_re = re.compile(r"\bdefault\s*=\s*([^\n]+)")
    for tf_file in sorted(dir_path.glob("*.tf")):
      if self.is_path_ignored(tf_file):
        continue
      try:
        txt = tf_file.read_text(encoding="utf-8", errors="replace")
      except OSError:
        continue
      for m in var_block_re.finditer(txt):
        vname = m.group(1)
        body = "\n".join(
            ln
            for ln in m.group(2).splitlines()
            if not ln.lstrip().startswith(("#", "//"))
        )
        dm = default_re.search(body)
        if dm:
          raw_val = self._strip_hcl_comment(dm.group(1)).strip('"').strip("'")
          var_map[f"var.{vname}"] = None if raw_val in ("null", "") else raw_val
        else:
          var_map.setdefault(f"var.{vname}", "__UNSET__")

      # Parse locals { key = value }
      locals_re = re.compile(r"locals\s*\{([^}]*)\}", re.MULTILINE | re.DOTALL)
      for lm in locals_re.finditer(txt):
        for line in lm.group(1).splitlines():
          line_s = line.strip()
          if not line_s or line_s.startswith(("#", "//")):
            continue
          if "=" in line_s:
            k, v = line_s.split("=", 1)
            clean_v = self._strip_hcl_comment(v).strip('"').strip("'")
            var_map[f"local.{k.strip()}"] = (
                None if clean_v in ("null", "") else clean_v
            )

    # 2. Parse terraform.tfvars and *.auto.tfvars (overrides defaults)
    tfvars_files = list(dir_path.glob("*.tfvars")) + list(
        dir_path.glob("*.auto.tfvars")
    )
    for vf in sorted(tfvars_files):
      if self.is_path_ignored(vf):
        continue
      try:
        txt = vf.read_text(encoding="utf-8", errors="replace")
      except OSError:
        continue
      for line in txt.splitlines():
        line_s = line.strip()
        if not line_s or line_s.startswith(("#", "//")):
          continue
        if "=" in line_s:
          k, v = line_s.split("=", 1)
          clean_v = self._strip_hcl_comment(v).strip('"').strip("'")
          var_map[f"var.{k.strip()}"] = (
              None if clean_v in ("null", "") else clean_v
          )

    self._tf_vars_cache[dir_path] = var_map
    return var_map

  def _strip_hcl_comment(self, raw_value: str) -> str:
    """Strips unquoted trailing HCL # or // comments from an expression."""
    in_quote = ""
    i = 0
    while i < len(raw_value):
      ch = raw_value[i]
      if in_quote:
        if ch == "\\" and i + 1 < len(raw_value):
          i += 2
          continue
        if ch == in_quote:
          in_quote = ""
      else:
        if ch in ('"', "'"):
          in_quote = ch
        elif ch == "#" or raw_value[i : i + 2] == "//":
          return raw_value[:i].strip()
      i += 1
    return raw_value.strip()

  def _resolve_tf_attribute(
      self, block_str: str, attr_names: tuple[str, ...], tf_vars: dict[str, Any]
  ) -> tuple[str, str]:
    """Resolve an HCL attribute against variables/locals into ('VIOLATION' | 'PASS' | 'UNRESOLVED', detail)."""
    uncommented = "\n".join(
        ln
        for ln in block_str.splitlines()
        if not ln.lstrip().startswith(("#", "//"))
    )
    for attr in attr_names:
      m = re.search(rf"\b{attr}\s*=\s*([^\n]+)", uncommented)
      if m:
        raw_expr = self._strip_hcl_comment(m.group(1))
        clean_val = raw_expr.strip('"').strip("'")
        if clean_val.lower() in ("null", "", "false"):
          return (
              "VIOLATION",
              (
                  f"Attribute '{attr}' is explicitly set to null/empty"
                  f" ({raw_expr})."
              ),
          )
        if clean_val.startswith("var.") or clean_val.startswith("local."):
          if clean_val in tf_vars:
            resolved = tf_vars[clean_val]
            if not resolved or str(resolved).lower() == "false":
              return (
                  "VIOLATION",
                  (
                      f"Attribute '{attr}' references '{clean_val}', which"
                      " resolves to null/empty."
                  ),
              )
            if resolved == "__UNSET__":
              return (
                  "UNRESOLVED",
                  (
                      f"Attribute '{attr}' references '{clean_val}' without a"
                      " default or tfvars value."
                  ),
              )
            return "PASS", str(resolved)
          return (
              "UNRESOLVED",
              (
                  f"Attribute '{attr}' references '{clean_val}' not found in"
                  " local module vars."
              ),
          )
        if clean_val.startswith("data.") or clean_val.startswith("module."):
          return (
              "UNRESOLVED",
              (
                  f"Attribute '{attr}' references remote data/module output"
                  f" '{clean_val}'."
              ),
          )
        return "PASS", clean_val
    return "VIOLATION", "Attribute missing from resource block."

  def scan_terraform(
      self,
      file_path: pathlib.Path,
      defer_policy_priority_check: bool = False,
  ) -> None:
    """Scans a Terraform file for SAIF IaC violations."""
    try:
      content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
      return
    lines = content.splitlines()
    tf_vars = self._load_tf_vars_for_dir(file_path.parent)
    dir_path = file_path.parent
    if not defer_policy_priority_check:
      self._dir_ca_rules[dir_path] = []
      self._dir_ca_aliases[dir_path] = {}

    resource_pattern = re.compile(
        r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE
    )
    for match in resource_pattern.finditer(content):
      res_type = match.group(1)
      res_name = match.group(2)
      start_pos = match.start()
      line_no = content[:start_pos].count("\n") + 1

      brace_count = 0
      block_content = []
      for line in lines[line_no - 1 :]:
        block_content.append(line)
        brace_count += line.count("{") - line.count("}")
        if brace_count <= 0:
          break
      block_str = "\n".join(block_content)

      # 1. CMEK Encryption Checks (with 3-state variable resolution)
      if res_type in (
          "google_storage_bucket",
          "google_sql_database_instance",
          "google_bigquery_dataset",
      ):
        verdict, detail = self._resolve_tf_attribute(
            block_str,
            ("kms_key_name", "default_kms_key_name", "encryption_key_name"),
            tf_vars,
        )
        if verdict == "VIOLATION":
          if not self.is_rule_suppressed(
              "TF_CMEK_MISSING", file_path, line_no, lines
          ):
            self._record_finding(
                Finding(
                    rule_id="TF_CMEK_MISSING",
                    severity="HIGH",
                    saif_pillar="Pillar 1: Strong Foundations",
                    owasp_category="LLM08: Vector and Embedding Weaknesses",
                    file_path=str(file_path.relative_to(self.root_dir)),
                    line_number=line_no,
                    message=(
                        f"Resource '{res_type}.{res_name}' lacks"
                        f" Customer-Managed Encryption Keys (CMEK). {detail}"
                    ),
                    snippet=f'resource "{res_type}" "{res_name}"',
                    remediation=(
                        "Configure CMEK: `encryption { default_kms_key_name ="
                        " google_kms_crypto_key.key.id }`."
                    ),
                )
            )
        elif verdict == "UNRESOLVED":
          if not self.is_rule_suppressed(
              "TF_CMEK_UNRESOLVED", file_path, line_no, lines
          ):
            self._record_finding(
                Finding(
                    rule_id="TF_CMEK_UNRESOLVED",
                    severity="LOW",
                    saif_pillar="Pillar 1: Strong Foundations",
                    owasp_category="LLM08: Vector and Embedding Weaknesses",
                    file_path=str(file_path.relative_to(self.root_dir)),
                    line_number=line_no,
                    message=(
                        f"Resource '{res_type}.{res_name}' CMEK key reference"
                        f" could not be statically verified ({detail}). Verify"
                        " in runtime/CI."
                    ),
                    snippet=f'resource "{res_type}" "{res_name}"',
                    remediation=(
                        "Provide a default in `variables.tf` or scan with"
                        " `python3 scripts/fast_scan.py . --tf-plan plan.json`."
                    ),
                )
            )

      # 2. Cloud Armor WAF Checks (Global & Regional External/Internal ALBs)
      if res_type in (
          "google_compute_backend_service",
          "google_compute_region_backend_service",
      ):
        is_regional = res_type == "google_compute_region_backend_service"
        requires_waf = True
        scheme_label = "EXTERNAL"
        if is_regional:
          scheme_verdict, scheme_val = self._resolve_tf_attribute(
              block_str, ("load_balancing_scheme",), tf_vars
          )
          normalized_scheme = (
              scheme_val.upper() if scheme_verdict == "PASS" else "INTERNAL"
          )
          scheme_label = normalized_scheme
          # Cloud Armor regional backend policies apply to L7 ALBs
          # (INTERNAL_MANAGED, EXTERNAL_MANAGED), not L4 passthrough INTERNAL NLBs.
          requires_waf = normalized_scheme in (
              "INTERNAL_MANAGED",
              "EXTERNAL_MANAGED",
          )
        if requires_waf:
          verdict, detail = self._resolve_tf_attribute(
              block_str, ("security_policy",), tf_vars
          )
          if verdict == "VIOLATION":
            if not self.is_rule_suppressed(
                "TF_CLOUD_ARMOR_MISSING", file_path, line_no, lines
            ):
              policy_ref = (
                  "google_compute_region_security_policy.policy.id"
                  if is_regional
                  else "google_compute_security_policy.policy.id"
              )
              self._record_finding(
                  Finding(
                      rule_id="TF_CLOUD_ARMOR_MISSING",
                      severity="HIGH",
                      saif_pillar="Pillar 1: Strong Foundations",
                      owasp_category="LLM04: Model Denial of Service / WAF",
                      file_path=str(file_path.relative_to(self.root_dir)),
                      line_number=line_no,
                      message=(
                          f"Backend service '{res_name}' ({scheme_label}) has"
                          f" no Cloud Armor 'security_policy' attached."
                          f" {detail}"
                      ),
                      snippet=f'resource "{res_type}" "{res_name}"',
                      remediation=(
                          "Attach a Cloud Armor security policy:"
                          f" `security_policy = {policy_ref}`."
                      ),
                  )
              )

      # 2b. Cloud Armor Security Policy OWASP CRS, RE2 & Priority Checks
      if res_type in CLOUD_ARMOR_POLICY_RESOURCES:
        self._check_cloud_armor_outdated_crs(
            file_path=file_path,
            res_type=res_type,
            res_name=res_name,
            start_line=line_no,
            block_lines=block_content,
            all_lines=lines,
        )
        self._check_cloud_armor_re2_regex(
            file_path=file_path,
            res_type=res_type,
            res_name=res_name,
            start_line=line_no,
            block_lines=block_content,
            all_lines=lines,
        )
        if res_type in (
            "google_compute_security_policy",
            "google_compute_region_security_policy",
        ):
          self._check_cloud_armor_verbose_logging(
              file_path=file_path,
              res_type=res_type,
              res_name=res_name,
              start_line=line_no,
              block_lines=block_content,
              all_lines=lines,
          )
        if res_type in (
            "google_compute_security_policy",
            "google_compute_region_security_policy",
        ):
          canon_key = f"{res_type}.{res_name}"
          aliases = self._dir_ca_aliases.setdefault(dir_path, {})
          aliases[canon_key] = canon_key
          aliases[f"{canon_key}.name"] = canon_key
          aliases[f"{canon_key}.id"] = canon_key
          name_m = re.search(r'\bname\s*=\s*"([^"]+)"', block_str)
          if name_m:
            aliases[name_m.group(1)] = canon_key
          inline_rules = self._extract_cloud_armor_inline_rules(
              block_content, start_line=line_no
          )
          for inline_rule in inline_rules:
            inline_rule["raw_policy_ref"] = canon_key
            inline_rule["file_path"] = file_path
            inline_rule["all_lines"] = lines
            inline_rule["res_type"] = res_type
            inline_rule["res_name"] = res_name
            inline_rule["policy_line_no"] = line_no
            self._dir_ca_rules.setdefault(dir_path, []).append(inline_rule)
        elif res_type in (
            "google_compute_security_policy_rule",
            "google_compute_region_security_policy_rule",
        ):
          parsed_rule = self._parse_cloud_armor_rule_block(block_str)
          if parsed_rule is not None:
            policy_key_m = re.search(
                r"\bsecurity_policy\s*=\s*([^\n]+)", block_str
            )
            policy_key = (
                self._strip_hcl_comment(policy_key_m.group(1))
                .strip('"')
                .strip("'")
                if policy_key_m
                else res_name
            )
            parsed_rule["raw_policy_ref"] = policy_key
            parsed_rule["file_path"] = file_path
            parsed_rule["all_lines"] = lines
            parsed_rule["line_no"] = line_no
            parsed_rule["policy_line_no"] = line_no
            parsed_rule["res_type"] = res_type
            parsed_rule["res_name"] = res_name
            self._dir_ca_rules.setdefault(dir_path, []).append(parsed_rule)

    if not defer_policy_priority_check:
      self._flush_dir_cloud_armor_priorities(dir_path)

    # 3. Overly Permissive IAM Roles
    in_members_list = False
    for idx, line in enumerate(lines, start=1):
      stripped = line.lstrip()
      if stripped.startswith(("#", "//")):
        continue
      code_line = self._strip_hcl_comment(line)
      if re.search(r'\brole\s*=\s*"roles/(?:editor|owner)"', code_line):
        if not self.is_rule_suppressed(
            "TF_IAM_OVERPRIVILEGED", file_path, idx, lines
        ):
          self._record_finding(
              Finding(
                  rule_id="TF_IAM_OVERPRIVILEGED",
                  severity="CRITICAL",
                  saif_pillar="Pillar 1: Strong Foundations",
                  owasp_category="LLM06: Excessive Agency",
                  file_path=str(file_path.relative_to(self.root_dir)),
                  line_number=idx,
                  message=(
                      "Primitive, overly broad IAM role (roles/editor or"
                      " roles/owner) assigned."
                  ),
                  snippet=line.strip(),
                  remediation=(
                      "Replace primitive roles with least-privilege"
                      " fine-grained roles (e.g. roles/aiplatform.user)."
                  ),
              )
          )
      if re.search(r"\bmembers\s*=\s*\[", code_line):
        in_members_list = "]" not in code_line.split("[", 1)[1]
      is_public_iam = bool(
          re.search(
              r'\bmembers?\s*=.*"(?:allUsers|allAuthenticatedUsers)"',
              code_line,
          )
          or (
              in_members_list
              and re.search(r'"(?:allUsers|allAuthenticatedUsers)"', code_line)
          )
      )
      if in_members_list and "]" in code_line:
        in_members_list = False
      if is_public_iam:
        if not self.is_rule_suppressed(
            "TF_IAM_PUBLIC_ACCESS", file_path, idx, lines
        ):
          self._record_finding(
              Finding(
                  rule_id="TF_IAM_PUBLIC_ACCESS",
                  severity="CRITICAL",
                  saif_pillar="Pillar 1: Strong Foundations",
                  owasp_category="LLM06: Excessive Agency",
                  file_path=str(file_path.relative_to(self.root_dir)),
                  line_number=idx,
                  message=(
                      "Public unauthenticated access (allUsers or"
                      " allAuthenticatedUsers) assigned in IAM."
                  ),
                  snippet=line.strip(),
                  remediation=(
                      "Remove public access; restrict binding to designated"
                      " service accounts or workforce identity."
                  ),
              )
          )

  def _check_cloud_armor_outdated_crs(
      self,
      file_path: pathlib.Path,
      res_type: str,
      res_name: str,
      start_line: int,
      block_lines: list[str],
      all_lines: list[str],
  ) -> None:
    """Flag outdated OWASP CRS versions (< 4.22) in Cloud Armor policy expressions."""
    for offset, raw_line in enumerate(block_lines):
      stripped = raw_line.lstrip()
      if stripped.startswith(("#", "//")):
        continue
      code_line = self._strip_hcl_comment(raw_line)
      cur_line = start_line + offset
      for match in CLOUD_ARMOR_PRECONFIGURED_RE.finditer(code_line):
        fn_name = match.group("fn")
        rule_name = match.group("rule")
        replacement = _recommended_crs_422_rule(rule_name)
        is_legacy_fn = fn_name == "evaluatePreconfiguredExpr"
        if not replacement and not is_legacy_fn:
          continue
        if self.is_rule_suppressed(
            "TF_CLOUD_ARMOR_OUTDATED_CRS", file_path, cur_line, all_lines
        ):
          continue
        target_rule = replacement or rule_name
        if replacement:
          msg = (
              f"Cloud Armor resource '{res_type}.{res_name}' uses"
              f" outdated OWASP CRS rule '{rule_name}' via"
              f" `{fn_name}` instead of OWASP CRS 4.22."
          )
          rem = (
              "Migrate to OWASP CRS 4.22 using"
              f" `evaluatePreconfiguredWaf('{target_rule}',"
              " {'sensitivity': 2})`."
          )
        else:
          msg = (
              f"Cloud Armor resource '{res_type}.{res_name}' uses"
              f" legacy `evaluatePreconfiguredExpr('{rule_name}')`"
              " instead of `evaluatePreconfiguredWaf()`."
          )
          rem = (
              "Replace legacy `evaluatePreconfiguredExpr` with"
              f" `evaluatePreconfiguredWaf('{target_rule}')`."
          )
        self._record_finding(
            Finding(
                rule_id="TF_CLOUD_ARMOR_OUTDATED_CRS",
                severity="MEDIUM",
                saif_pillar="Pillar 1: Strong Foundations",
                owasp_category="LLM04: Model Denial of Service / WAF",
                file_path=str(file_path.relative_to(self.root_dir)),
                line_number=cur_line,
                message=msg,
                snippet=raw_line.strip(),
                remediation=rem,
            )
        )

  def _check_cloud_armor_re2_regex(
      self,
      file_path: pathlib.Path,
      res_type: str,
      res_name: str,
      start_line: int,
      block_lines: list[str],
      all_lines: list[str],
  ) -> None:
    """Flag capturing groups and unsupported RE2 constructs in Cloud Armor `.matches()` rules."""
    for offset, raw_line in enumerate(block_lines):
      stripped = raw_line.lstrip()
      if stripped.startswith(("#", "//")):
        continue
      code_line = self._strip_hcl_comment(raw_line)
      if ".matches(" not in code_line:
        continue
      cur_line = start_line + offset
      in_hcl_dq = bool(re.search(r'\bexpression\s*=\s*"', code_line))
      for match in CLOUD_ARMOR_MATCHES_RE.finditer(code_line):
        pattern = _unescape_hcl_and_cel_pattern(
            match.group("pat"),
            is_cel_raw=bool(match.group("raw")),
            in_hcl_double_quote=in_hcl_dq,
        )
        issues = _find_cloud_armor_regex_issues(pattern)
        if not issues:
          continue
        if self.is_rule_suppressed(
            "TF_CLOUD_ARMOR_INVALID_REGEX", file_path, cur_line, all_lines
        ):
          continue
        self._record_finding(
            Finding(
                rule_id="TF_CLOUD_ARMOR_INVALID_REGEX",
                severity="HIGH",
                saif_pillar="Pillar 1: Strong Foundations",
                owasp_category="LLM04: Model Denial of Service / WAF",
                file_path=str(file_path.relative_to(self.root_dir)),
                line_number=cur_line,
                message=(
                    f"Cloud Armor resource '{res_type}.{res_name}' has an"
                    f" invalid RE2 `.matches()` expression: {'; '.join(issues)}."
                ),
                snippet=raw_line.strip(),
                remediation=(
                    "Replace capturing groups `(...)` with non-capturing groups"
                    " `(?:...)` and remove lookarounds/backreferences so Cloud"
                    " Armor accepts the RE2 regex on apply."
                ),
            )
        )

  def _check_cloud_armor_verbose_logging(
      self,
      file_path: pathlib.Path,
      res_type: str,
      res_name: str,
      start_line: int,
      block_lines: list[str],
      all_lines: list[str],
  ) -> None:
    """Flag permanent VERBOSE Cloud Armor logging in IaC as a low-severity advisory."""
    for offset, raw_line in enumerate(block_lines):
      stripped = raw_line.lstrip()
      if stripped.startswith(("#", "//")):
        continue
      code_line = self._strip_hcl_comment(raw_line)
      if not re.search(
          r'\blog_level\s*=\s*"VERBOSE"', code_line, re.IGNORECASE
      ):
        continue
      cur_line = start_line + offset
      if self.is_rule_suppressed(
          "TF_CLOUD_ARMOR_VERBOSE_LOGGING", file_path, cur_line, all_lines
      ):
        continue
      self._record_finding(
          Finding(
              rule_id="TF_CLOUD_ARMOR_VERBOSE_LOGGING",
              severity="LOW",
              saif_pillar="Pillar 2: Detection & Monitoring",
              owasp_category="LLM02: Sensitive Information Disclosure",
              file_path=str(file_path.relative_to(self.root_dir)),
              line_number=cur_line,
              message=(
                  f"Cloud Armor policy '{res_type}.{res_name}' sets"
                  ' `log_level = "VERBOSE"`; persistent verbose logging'
                  " captures matched request headers/payload snippets and"
                  " increases log volume."
              ),
              snippet=raw_line.strip(),
              remediation=(
                  'Use `log_level = "NORMAL"` (default) for production'
                  ' baselines and reserve `"VERBOSE"` for temporary rule'
                  " tuning/troubleshooting."
              ),
          )
      )

  def _parse_cloud_armor_rule_block(
      self, rule_block: str
  ) -> dict[str, Any] | None:
    """Parse priority, action, preview, wildcard, and IP/geo-deny traits from an HCL rule block."""
    uncommented = "\n".join(
        self._strip_hcl_comment(ln)
        for ln in rule_block.splitlines()
        if not ln.lstrip().startswith(("#", "//"))
    )
    prio_m = re.search(r'\bpriority\s*=\s*"?(\d+)"?', uncommented)
    act_m = re.search(r'\baction\s*=\s*"([^"]+)"', uncommented)
    if not prio_m or not act_m:
      return None
    preview_m = re.search(r"\bpreview\s*=\s*(true|false)\b", uncommented)
    is_broad = bool(
        re.search(r'\bsrc_ip_ranges\s*=\s*\[[^\]]*"\*"[^\]]*\]', uncommented)
        or re.search(r'\bexpression\s*=\s*"true"', uncommented, re.IGNORECASE)
    )
    has_waf_call = bool(CLOUD_ARMOR_PRECONFIGURED_RE.search(uncommented))
    is_ip_geo_deny = (not has_waf_call) and bool(
        re.search(r"\bsrc_ip_ranges\s*=", uncommented)
        or EXPLICIT_IP_GEO_DENY_EXPR_RE.search(uncommented)
    )
    return {
        "priority": int(prio_m.group(1)),
        "action": act_m.group(1).strip().lower(),
        "preview": bool(preview_m and preview_m.group(1) == "true"),
        "is_broad": is_broad,
        "is_ip_geo_deny": is_ip_geo_deny,
    }

  def _extract_cloud_armor_inline_rules(
      self, block_lines: list[str], start_line: int = 1
  ) -> list[dict[str, Any]]:
    """Extract inline `rule { ... }` / `rules { ... }` definitions from a policy block."""
    rules: list[dict[str, Any]] = []
    idx = 0
    while idx < len(block_lines):
      stripped = block_lines[idx].lstrip()
      if not stripped.startswith(("#", "//")) and re.match(
          r"^rules?\s*\{", stripped
      ):
        rule_start_offset = idx
        brace_depth = 0
        rule_lines: list[str] = []
        while idx < len(block_lines):
          cur = block_lines[idx]
          rule_lines.append(cur)
          brace_depth += cur.count("{") - cur.count("}")
          idx += 1
          if brace_depth <= 0:
            break
        parsed = self._parse_cloud_armor_rule_block("\n".join(rule_lines))
        if parsed is not None:
          parsed["line_no"] = start_line + rule_start_offset
          rules.append(parsed)
        continue
      idx += 1
    return rules

  def _flush_dir_cloud_armor_priorities(self, dir_path: pathlib.Path) -> None:
    """Aggregate inline and standalone Cloud Armor rules across a module directory and check priorities."""
    collected = self._dir_ca_rules.pop(dir_path, [])
    aliases = self._dir_ca_aliases.pop(dir_path, {})
    if not collected:
      return
    grouped: dict[str, list[dict[str, Any]]] = {}
    for rule in collected:
      raw_ref = str(rule.get("raw_policy_ref", ""))
      canon = aliases.get(raw_ref, raw_ref)
      grouped.setdefault(canon, []).append(rule)
    for policy_label, rules_list in grouped.items():
      self._check_cloud_armor_rule_priorities(
          policy_label=policy_label,
          rules=rules_list,
      )

  def _is_rule_priority_suppressed(self, rule: dict[str, Any]) -> bool:
    """Check inline suppression on the offending rule line (and enclosing policy line)."""
    rule_file: pathlib.Path = rule["file_path"]
    rule_lines: list[str] = rule["all_lines"]
    rule_line_no = int(rule["line_no"])
    policy_line_no = int(rule.get("policy_line_no", rule_line_no))
    if self.is_rule_suppressed(
        "TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER", rule_file, rule_line_no, rule_lines
    ):
      return True
    if policy_line_no != rule_line_no and self.is_rule_suppressed(
        "TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER",
        rule_file,
        policy_line_no,
        rule_lines,
    ):
      return True
    return False

  def _check_cloud_armor_rule_priorities(
      self,
      policy_label: str,
      rules: list[dict[str, Any]],
  ) -> None:
    """Flag Cloud Armor rule priority ordering flaws (rate-limit bypass or preview before IP/geo deny)."""
    if len(rules) < 2:
      return
    enforced_denies = [
        r
        for r in rules
        if not r["preview"] and str(r["action"]).startswith("deny")
    ]
    if not enforced_denies:
      return
    explicit_ip_geo_denies = [
        r
        for r in enforced_denies
        if int(r["priority"]) < 2147483647 and r.get("is_ip_geo_deny")
    ]

    for r in rules:
      prio = int(r["priority"])
      action = str(r["action"])
      if (
          not r["preview"]
          and action in ("rate_based_ban", "throttle")
          and r["is_broad"]
      ):
        bypassed = [d for d in enforced_denies if int(d["priority"]) > prio]
        if bypassed and not self._is_rule_priority_suppressed(r):
          lower_prios = ", ".join(
              str(d["priority"])
              for d in sorted(bypassed, key=lambda x: int(x["priority"]))
          )
          rule_file: pathlib.Path = r["file_path"]
          res_type = str(r["res_type"])
          res_name = str(r["res_name"])
          self._record_finding(
              Finding(
                  rule_id="TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER",
                  severity="HIGH",
                  saif_pillar="Pillar 1: Strong Foundations",
                  owasp_category="LLM04: Model Denial of Service / WAF",
                  file_path=str(rule_file.relative_to(self.root_dir)),
                  line_number=int(r["line_no"]),
                  message=(
                      f"Cloud Armor policy '{policy_label}' places broad"
                      f" `{action}` rule (priority {prio}) ahead of enforced"
                      f" deny rule(s) at priority {lower_prios};"
                      ' `conform_action = "allow"` short-circuits evaluation'
                      " and bypasses lower-priority WAF/deny rules."
                  ),
                  snippet=f'resource "{res_type}" "{res_name}"',
                  remediation=(
                      "Move rate-limiting (`rate_based_ban`/`throttle`) to a"
                      " numerically higher priority (e.g., 5000+) after all"
                      " explicit deny and OWASP WAF rules, and avoid wildcard"
                      " rate-limiting ahead of default-deny rules."
                  ),
              ),
              abs_path=rule_file,
          )

    if explicit_ip_geo_denies:
      for r in rules:
        prio = int(r["priority"])
        if r["preview"]:
          later_denies = [
              d for d in explicit_ip_geo_denies if int(d["priority"]) > prio
          ]
          if later_denies and not self._is_rule_priority_suppressed(r):
            lower_prios = ", ".join(
                str(d["priority"])
                for d in sorted(later_denies, key=lambda x: int(x["priority"]))
            )
            rule_file = r["file_path"]
            res_type = str(r["res_type"])
            res_name = str(r["res_name"])
            self._record_finding(
                Finding(
                    rule_id="TF_CLOUD_ARMOR_RULE_PRIORITY_ORDER",
                    severity="MEDIUM",
                    saif_pillar="Pillar 2: Detection & Monitoring",
                    owasp_category="LLM04: Model Denial of Service / WAF",
                    file_path=str(rule_file.relative_to(self.root_dir)),
                    line_number=int(r["line_no"]),
                    message=(
                        f"Cloud Armor policy '{policy_label}' places preview"
                        f" rule (priority {prio}) ahead of enforced IP/geo deny"
                        f" rule(s) at priority {lower_prios}; load balancer"
                        " logs will evaluate and log preview matches on"
                        " otherwise blocked traffic."
                    ),
                    snippet=f'resource "{res_type}" "{res_name}"',
                    remediation=(
                        "Place explicit IP/geo deny rules at higher precedence"
                        " (lower priority numbers) than preview/WAF rules so"
                        " blocked traffic is rejected before preview"
                        " evaluation and logging."
                    ),
                ),
                abs_path=rule_file,
            )

  def scan_tf_plan(self, plan_path: str | pathlib.Path) -> list[Finding]:
    """High-fidelity scan of `terraform show -json plan.out` output."""
    p = pathlib.Path(plan_path)
    if not p.is_file():
      return self.findings
    try:
      plan_data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
      return self.findings

    root_module = plan_data.get("planned_values", {}).get("root_module", {})
    resources = root_module.get("resources", [])
    for child in root_module.get("child_modules", []):
      resources.extend(child.get("resources", []))

    for res in resources:
      res_type = res.get("type", "")
      res_name = res.get("name", "")
      values = res.get("values", {}) or {}
      address = res.get("address", f"{res_type}.{res_name}")

      if res_type in (
          "google_storage_bucket",
          "google_sql_database_instance",
          "google_bigquery_dataset",
      ):
        enc = values.get("encryption", [])
        bq_enc = values.get("default_encryption_configuration", [])
        kms = values.get("kms_key_name") or values.get("encryption_key_name")
        if (
            not kms
            and enc
            and isinstance(enc, list)
            and isinstance(enc[0], dict)
        ):
          kms = enc[0].get("default_kms_key_name")
        if (
            not kms
            and bq_enc
            and isinstance(bq_enc, list)
            and isinstance(bq_enc[0], dict)
        ):
          kms = bq_enc[0].get("kms_key_name")
        if not kms:
          self._record_finding(
              Finding(
                  rule_id="TF_CMEK_MISSING",
                  severity="HIGH",
                  saif_pillar="Pillar 1: Strong Foundations",
                  owasp_category="LLM08: Vector and Embedding Weaknesses",
                  file_path=str(p.name),
                  line_number=1,
                  message=(
                      f"Planned resource '{address}' lacks CMEK encryption in"
                      " resolved Terraform plan."
                  ),
                  snippet=address,
                  remediation="Configure CMEK key in Terraform definition.",
              ),
              abs_path=p,
          )
    return self.findings

  # -------------------------------------------------------------------------
  # Python Scanner (AST & Regex)
  # -------------------------------------------------------------------------
  def scan_python(self, file_path: pathlib.Path) -> None:
    """Scans a Python file via regex and AST checks."""
    try:
      content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
      return
    lines = content.splitlines()

    # 1. Regex check for Secrets
    for idx, line in enumerate(lines, start=1):
      for pat, desc in API_KEY_PATTERNS:
        if pat.search(line):
          if not self.is_rule_suppressed(
              "SECRET_HARDCODED_API_KEY", file_path, idx, lines
          ):
            self._record_finding(
                Finding(
                    rule_id="SECRET_HARDCODED_API_KEY",
                    severity="CRITICAL",
                    saif_pillar="Pillar 6: Contextual Governance",
                    owasp_category="LLM02: Sensitive Information Disclosure",
                    file_path=str(file_path.relative_to(self.root_dir)),
                    line_number=idx,
                    message=f"Hardcoded credential detected: {desc}.",
                    snippet=re.sub(
                        r"[A-Za-z0-9_-]{12,}", "REDACTED", line.strip()
                    ),
                    remediation=(
                        "Remove secret; use Secret Manager or Vertex AI"
                        " Application Default Credentials (ADC)."
                    ),
                )
            )
      if re.search(
          r"""(?:os\.environ\[['"](?:GEMINI_API_KEY|GOOGLE_API_KEY)['"]\]\s*=)""",
          line,
      ):
        if not self.is_rule_suppressed(
            "SECRET_RAW_API_KEY_ENV", file_path, idx, lines
        ):
          self._record_finding(
              Finding(
                  rule_id="SECRET_RAW_API_KEY_ENV",
                  severity="HIGH",
                  saif_pillar="Pillar 6: Contextual Governance",
                  owasp_category="LLM02: Sensitive Information Disclosure",
                  file_path=str(file_path.relative_to(self.root_dir)),
                  line_number=idx,
                  message=(
                      "Raw GEMINI_API_KEY/GOOGLE_API_KEY assigned in code"
                      " instead of Vertex ADC."
                  ),
                  snippet=re.sub(r"(=\s*).*$", r"\1[REDACTED]", line.strip()),
                  remediation=(
                      "Migrate enterprise applications from developer API keys"
                      " to Vertex AI ADC (google-genai vertexai=True)."
                  ),
              )
          )

    # 2. AST Checks for RAG Multi-Tenancy, Agent Tools & Unsafe Deserialization
    try:
      tree = ast.parse(content, filename=str(file_path))
    except SyntaxError:
      return

    class SecurityASTVisitor(ast.NodeVisitor):
      """AST visitor checking Python AI/agent security anti-patterns."""

      def __init__(self, scanner: SAIFScanner, lines: list[str]):
        self.scanner = scanner
        self.lines = lines

      def visit_Call(self, node: ast.Call) -> None:  # pylint: disable=invalid-name
        """Inspects function calls for RAG, agent, and pickle risks."""
        func_name = ""
        if isinstance(node.func, ast.Name):
          func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
          func_name = node.func.attr

        # Check for unsafe pickle deserialization
        if func_name in ("load", "loads"):
          if (
              isinstance(node.func, ast.Attribute)
              and getattr(node.func.value, "id", "") == "pickle"
          ):
            line_no = getattr(node, "lineno", 1)
            if not self.scanner.is_rule_suppressed(
                "PY_UNSAFE_DESERIALIZATION", file_path, line_no, self.lines
            ):
              self.scanner._record_finding(  # pylint: disable=protected-access
                  Finding(
                      rule_id="PY_UNSAFE_DESERIALIZATION",
                      severity="CRITICAL",
                      saif_pillar="Pillar 1: Strong Foundations",
                      owasp_category="LLM03: Supply Chain Vulnerabilities",
                      file_path=str(
                          file_path.relative_to(self.scanner.root_dir)
                      ),
                      line_number=line_no,
                      message=(
                          "Insecure deserialization with 'pickle' detected;"
                          " risk of arbitrary code execution."
                      ),
                      snippet=self.lines[line_no - 1].strip()
                      if line_no <= len(self.lines)
                      else "",
                      remediation=(
                          "Replace pickle with safe serialization formats like"
                          " json, safetensors, or pydantic."
                      ),
                  )
              )

        # Check for RAG Vector Search queries missing tenant isolation filter
        # E.g. vector_store.similarity_search(query) or search(...)
        if func_name in (
            "similarity_search",
            "similarity_search_with_score",
            "find_neighbors",
        ):
          has_filter = False
          for kw in node.keywords:
            if kw.arg in ("filter", "metadata_filter", "filters", "where"):
              has_filter = True
              break
          if not has_filter:
            line_no = getattr(node, "lineno", 1)
            if not self.scanner.is_rule_suppressed(
                "PY_RAG_NO_TENANT_FILTER", file_path, line_no, self.lines
            ):
              self.scanner._record_finding(  # pylint: disable=protected-access
                  Finding(
                      rule_id="PY_RAG_NO_TENANT_FILTER",
                      severity="CRITICAL",
                      saif_pillar="Pillar 3: Automated Defenses",
                      owasp_category="LLM08: Vector and Embedding Weaknesses",
                      file_path=str(
                          file_path.relative_to(self.scanner.root_dir)
                      ),
                      line_number=line_no,
                      message=(
                          f"Vector search query '{func_name}' lacks tenant/user"
                          " metadata isolation filter."
                      ),
                      snippet=self.lines[line_no - 1].strip()
                      if line_no <= len(self.lines)
                      else "",
                      remediation=(
                          "Add strict multi-tenant metadata filter:"
                          " `filter={'tenant_id': current_user.tenant_id}`."
                      ),
                  )
              )

        # Check for agent loops missing max_iterations / budget bounds
        if func_name in (
            "Runner",
            "AgentRunner",
            "create_react_agent",
            "AgentEngine",
        ):
          has_max_iter = any(
              kw.arg in ("max_iterations", "max_steps", "step_limit")
              for kw in node.keywords
          )
          if not has_max_iter:
            line_no = getattr(node, "lineno", 1)
            if not self.scanner.is_rule_suppressed(
                "PY_AGENT_NO_MAX_ITER", file_path, line_no, self.lines
            ):
              self.scanner._record_finding(  # pylint: disable=protected-access
                  Finding(
                      rule_id="PY_AGENT_NO_MAX_ITER",
                      severity="MEDIUM",
                      saif_pillar="Pillar 4: Harmonized Controls",
                      owasp_category="LLM10: Unbounded Consumption",
                      file_path=str(
                          file_path.relative_to(self.scanner.root_dir)
                      ),
                      line_number=line_no,
                      message=(
                          f"Agent runtime '{func_name}' initialized without"
                          " explicit 'max_iterations' ceiling."
                      ),
                      snippet=self.lines[line_no - 1].strip()
                      if line_no <= len(self.lines)
                      else "",
                      remediation=(
                          "Configure execution limit: `max_iterations=15` to"
                          " prevent denial-of-wallet loops."
                      ),
                  )
              )

        self.generic_visit(node)

      def _check_tool_func(
          self, node: ast.FunctionDef | ast.AsyncFunctionDef
      ) -> None:
        """Inspects sync and async @tool functions for missing type hints."""
        is_tool = False
        for dec in node.decorator_list:
          dec_name = ""
          if isinstance(dec, ast.Name):
            dec_name = dec.id
          elif isinstance(dec, ast.Attribute):
            dec_name = dec.attr
          elif isinstance(dec, ast.Call) and isinstance(
              dec.func, (ast.Name, ast.Attribute)
          ):
            dec_name = (
                dec.func.id if isinstance(dec.func, ast.Name) else dec.func.attr
            )
          if dec_name in ("tool", "agent_tool", "command"):
            is_tool = True
            break

        if is_tool:
          all_args = [
              *node.args.posonlyargs,
              *node.args.args,
              *node.args.kwonlyargs,
          ]
          untyped_args = [
              arg.arg
              for arg in all_args
              if arg.arg not in ("self", "cls") and arg.annotation is None
          ]
          if untyped_args:
            line_no = getattr(node, "lineno", 1)
            if not self.scanner.is_rule_suppressed(
                "PY_AGENT_EXCESSIVE_AGENCY", file_path, line_no, self.lines
            ):
              self.scanner._record_finding(  # pylint: disable=protected-access
                  Finding(
                      rule_id="PY_AGENT_EXCESSIVE_AGENCY",
                      severity="HIGH",
                      saif_pillar="Pillar 4: Harmonized Controls",
                      owasp_category="LLM06: Excessive Agency",
                      file_path=str(
                          file_path.relative_to(self.scanner.root_dir)
                      ),
                      line_number=line_no,
                      message=(
                          f"Agent tool '{node.name}' has unvalidated parameters"
                          f" without type constraints: {untyped_args}."
                      ),
                      snippet=self.lines[line_no - 1].strip()
                      if line_no <= len(self.lines)
                      else "",
                      remediation=(
                          "Enforce strict typing or Pydantic schema validation"
                          " on all tool arguments."
                      ),
                  ),
                  abs_path=file_path,
              )
        self.generic_visit(node)

      def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # pylint: disable=invalid-name
        """Inspects sync @tool functions."""
        self._check_tool_func(node)

      def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # pylint: disable=invalid-name
        """Inspects async @tool functions."""
        self._check_tool_func(node)

    visitor = SecurityASTVisitor(self, lines)
    visitor.visit(tree)

  # -------------------------------------------------------------------------
  # Dockerfile Scanner
  # -------------------------------------------------------------------------
  def scan_dockerfile(self, file_path: pathlib.Path) -> None:
    """Scans a Dockerfile for root execution and unpinned tags."""
    try:
      content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
      return
    lines = content.splitlines()

    has_user_directive = False
    for idx, line in enumerate(lines, start=1):
      line_str = line.strip()
      if not line_str or line_str.startswith("#"):
        continue

      # 1. Unpinned Base Image (new stage also resets USER to root)
      if line_str.upper().startswith("FROM ") or line_str.upper() == "FROM":
        has_user_directive = False
        tokens = [t for t in line_str.split()[1:] if not t.startswith("--")]
        if not tokens:
          continue
        image_ref = tokens[0]
        if image_ref != "scratch" and (
            image_ref.endswith(":latest")
            or ":latest@" in image_ref
            or (":" not in image_ref and "@" not in image_ref)
        ):
          if not self.is_rule_suppressed(
              "DOCKER_UNPINNED_TAG", file_path, idx, lines
          ):
            self._record_finding(
                Finding(
                    rule_id="DOCKER_UNPINNED_TAG",
                    severity="MEDIUM",
                    saif_pillar="Pillar 4: Harmonized Controls",
                    owasp_category="LLM03: Supply Chain Vulnerabilities",
                    file_path=str(file_path.relative_to(self.root_dir)),
                    line_number=idx,
                    message=(
                        f"Base image '{image_ref}' uses ':latest' or lacks an"
                        " immutable sha256 digest pin."
                    ),
                    snippet=line_str,
                    remediation=(
                        "Pin container base image with an immutable digest:"
                        " `FROM python:3.11-slim@sha256:...`."
                    ),
                ),
                abs_path=file_path,
            )

      # 2. Check for USER directive (track latest stage/directive, strip :group)
      if line_str.upper().startswith("USER ") or line_str.upper() == "USER":
        tokens = line_str.split()
        if len(tokens) > 1:
          user_val = tokens[1].split(":", 1)[0].lower()
          has_user_directive = user_val not in ("0", "root")

      # 3. Hardcoded Secret in ENV
      if line_str.upper().startswith("ENV ") and any(
          k in line_str.lower() for k in ("key", "secret", "token", "password")
      ):
        if "=" in line_str and not line_str.endswith('=""'):
          if not self.is_rule_suppressed(
              "DOCKER_HARDCODED_SECRET", file_path, idx, lines
          ):
            self._record_finding(
                Finding(
                    rule_id="DOCKER_HARDCODED_SECRET",
                    severity="CRITICAL",
                    saif_pillar="Pillar 6: Contextual Governance",
                    owasp_category="LLM02: Sensitive Information Disclosure",
                    file_path=str(file_path.relative_to(self.root_dir)),
                    line_number=idx,
                    message=(
                        "Potential hardcoded secret or credential embedded in"
                        " Dockerfile ENV directive."
                    ),
                    snippet="ENV [REDACTED_SECRET]",
                    remediation=(
                        "Do not embed secrets in Docker image layers; inject"
                        " via Secret Manager at runtime."
                    ),
                )
            )

    if not has_user_directive:
      last_line = len(lines)
      if not self.is_rule_suppressed(
          "DOCKER_ROOT_EXECUTION", file_path, last_line, lines
      ):
        self._record_finding(
            Finding(
                rule_id="DOCKER_ROOT_EXECUTION",
                severity="HIGH",
                saif_pillar="Pillar 4: Harmonized Controls",
                owasp_category="LLM06: Excessive Agency",
                file_path=str(file_path.relative_to(self.root_dir)),
                line_number=last_line,
                message=(
                    "Dockerfile lacks a non-root 'USER' directive; container"
                    " will execute as root."
                ),
                snippet="FROM ...",
                remediation=(
                    "Create and switch to a non-root user: `RUN useradd -r"
                    " appuser && USER appuser`."
                ),
            )
        )


# -----------------------------------------------------------------------------
# Smart Context Router & Budgeting (for analysis_tool / LLM Audits)
# -----------------------------------------------------------------------------
AI_HIGH_PRIORITY_KEYWORDS = (
    "vertexai",
    "google.genai",
    "google-genai",
    "langchain",
    "llama_index",
    "pinecone",
    "chromadb",
    "pgvector",
    "@tool",
    "FunctionTool",
    "similarity_search",
    "find_neighbors",
)


def select_context_files(
    root_dir: str | pathlib.Path,
    max_context_kb: int = 120,
    ignore_file: str | pathlib.Path | None = None,
) -> dict[str, Any]:
  """Select Tier 1 (full contents), Tier 2 (signatures), and Tier 3 (paths) within a KB budget."""
  root_path = pathlib.Path(root_dir).resolve()
  scanner = SAIFScanner(root_path, ignore_file=ignore_file)
  findings = scanner.scan()
  flagged_rel_paths = {f.file_path for f in findings}

  tier1_candidates: list[tuple[int, str, str, str]] = (
      []
  )  # (priority, rel_path, content, reason)
  tier2_summaries: list[dict[str, str]] = []
  tier3_paths: list[str] = []

  for root, dirs, files in os.walk(root_path):
    dirs[:] = [
        d
        for d in dirs
        if d not in DEFAULT_IGNORES
        and not scanner.is_path_ignored(pathlib.Path(root) / d)
    ]
    for fname in sorted(files):
      fpath = pathlib.Path(root) / fname
      if scanner.is_path_ignored(fpath):
        continue
      rel = str(fpath.relative_to(root_path))

      if fname.endswith(
          (".py", ".tf", ".yaml", ".yml", ".json", ".md")
      ) or fname in ("Dockerfile", "Containerfile"):
        try:
          content = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
          tier3_paths.append(rel)
          continue

        if rel in flagged_rel_paths:
          tier1_candidates.append(
              (1, rel, content, "Triggered deterministic security finding")
          )
        elif fname in (
            "main.tf",
            "iam.tf",
            "network.tf",
            "Dockerfile",
            "cloudbuild.yaml",
        ):
          tier1_candidates.append(
              (2, rel, content, "Core infrastructure / container entrypoint")
          )
        elif any(kw in content for kw in AI_HIGH_PRIORITY_KEYWORDS):
          tier1_candidates.append(
              (3, rel, content, "Contains AI / LLM / Vector Search integration")
          )
        elif fname.endswith(".py"):
          # Build Tier 2 compact signature summary
          sigs = []
          for line in content.splitlines():
            ls = line.strip()
            if ls.startswith(
                ("import ", "from ", "def ", "async def ", "class ", "@")
            ):
              sigs.append(ls[:100])
          tier2_summaries.append({"path": rel, "summary": "\n".join(sigs[:25])})
        else:
          tier3_paths.append(rel)
      else:
        tier3_paths.append(rel)

  tier1_candidates.sort(key=lambda item: (item[0], item[1]))
  budget_bytes = max_context_kb * 1024
  used_bytes = 0
  tier1_selected = []
  truncated_files = []

  for _, rel, content, reason in tier1_candidates:
    c_bytes = len(content.encode("utf-8"))
    if used_bytes + c_bytes <= budget_bytes:
      tier1_selected.append({"path": rel, "content": content, "reason": reason})
      used_bytes += c_bytes
    else:
      truncated_files.append(rel)

  return {
      "findings": [dataclasses.asdict(f) for f in findings],
      "tier1_files": tier1_selected,
      "tier2_summaries": tier2_summaries[:30],
      "tier3_paths": tier3_paths[:100],
      "total_kb": round(used_bytes / 1024.0, 2),
      "max_context_kb": max_context_kb,
      "truncated_files": truncated_files,
  }


# -----------------------------------------------------------------------------
# CLI Entrypoint & Formatting
# -----------------------------------------------------------------------------
def format_markdown_summary(findings: list[Finding]) -> str:
  """Render a concise markdown summary for the IDE agent context window."""
  if not findings:
    return (
        "✅ **SAIF Pre-Scan Passed**: No deterministic security violations"
        " detected."
    )

  counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
  for f in findings:
    counts[f.severity] = counts.get(f.severity, 0) + 1

  lines = [
      (
          f"⚠️ **SAIF Fast Pre-Scan**: Found {len(findings)} issues"
          f" ({counts['CRITICAL']} Critical, {counts['HIGH']} High,"
          f" {counts['MEDIUM']} Medium, {counts['LOW']} Low)"
      ),
      "",
      "| Severity | Rule ID | File | Line | Issue |",
      "| :--- | :--- | :--- | :---: | :--- |",
  ]
  severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
  sorted_findings = sorted(
      findings,
      key=lambda f: severity_order.index(f.severity)
      if f.severity in severity_order
      else 99,
  )

  for f in sorted_findings:
    icon = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
    }.get(f.severity, "🟢")
    lines.append(
        f"| {icon} {f.severity} | `{f.rule_id}` | `{f.file_path}` |"
        f" {f.line_number} | {f.message} |"
    )

  return "\n".join(lines)


def format_sarif_findings(findings: list[Finding]) -> str:
  """Export findings in standard SARIF 2.1.0 format for GitHub / GitLab code scanning."""
  results = []
  for f in findings:
    level = "error" if f.severity in ("CRITICAL", "HIGH") else "warning"
    results.append({
        "ruleId": f.rule_id,
        "level": level,
        "message": {"text": f"{f.message} Remediation: {f.remediation}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.file_path},
                "region": {"startLine": max(f.line_number, 1)},
            }
        }],
    })

  sarif_doc = {
      "$schema": (
          "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
      ),
      "version": "2.1.0",
      "runs": [{
          "tool": {
              "driver": {
                  "name": "SAIFGuard Local Security Scanner",
                  "version": "0.2.0",
                  "informationUri": "https://saif.google",
              }
          },
          "results": results,
      }],
  }
  return json.dumps(sarif_doc, indent=2)


def main() -> int:
  parser = argparse.ArgumentParser(
      description="SAIFGuard Deterministic Pre-Scanner"
  )
  parser.add_argument(
      "target",
      nargs="?",
      default=".",
      help="Target repository directory (default: current directory)",
  )
  parser.add_argument(
      "--format",
      choices=["json", "markdown", "sarif", "summary", "context"],
      default="markdown",
      help="Output format",
  )
  parser.add_argument(
      "--output", default=None, help="Write output report to specified file"
  )
  parser.add_argument(
      "--fail-on",
      choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
      default=None,
      help="Exit with code 1 if findings meet or exceed severity",
  )
  parser.add_argument(
      "--ignore-file", default=None, help="Custom .saifguardignore file path"
  )
  parser.add_argument(
      "--tf-plan",
      default=None,
      help="Optional terraform show -json plan file to scan",
  )
  parser.add_argument(
      "--max-context-kb",
      type=int,
      default=120,
      help="Context budget ceiling in KB",
  )

  args = parser.parse_args()

  scanner = SAIFScanner(args.target, ignore_file=args.ignore_file)
  findings = scanner.scan()
  if args.tf_plan:
    scanner.scan_tf_plan(args.tf_plan)
    findings = scanner.findings

  if args.format == "context":
    ctx = select_context_files(
        args.target,
        max_context_kb=args.max_context_kb,
        ignore_file=args.ignore_file,
    )
    if args.tf_plan:
      ctx["findings"] = [dataclasses.asdict(f) for f in findings]
    out_text = json.dumps(ctx, indent=2)
  elif args.format == "json":
    out_text = json.dumps([dataclasses.asdict(f) for f in findings], indent=2)
  elif args.format == "sarif":
    out_text = format_sarif_findings(findings)
  elif args.format == "summary":
    out_text = f"Total findings: {len(findings)}"
  else:
    out_text = format_markdown_summary(findings)

  if args.output:
    pathlib.Path(args.output).write_text(out_text, encoding="utf-8")
    print(f"✓ Saved SAIF Scan Report to: {args.output}")
  else:
    print(out_text)

  if args.fail_on:
    thresholds = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    min_idx = thresholds.index(args.fail_on)
    for f in findings:
      if f.severity in thresholds and thresholds.index(f.severity) >= min_idx:
        return 1
  return 0


if __name__ == "__main__":
  sys.exit(main())
