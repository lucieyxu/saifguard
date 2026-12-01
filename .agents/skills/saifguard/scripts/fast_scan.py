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
DEFAULT_IGNORES: frozenset[str] = frozenset({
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
})

# Regex patterns for API keys and credentials
API_KEY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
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
)

_SAIFGUARD_IGNORE_RE = re.compile(r"saifguard:ignore(?:\s+([A-Za-z0-9_]+))?")
_TF_VAR_BLOCK_RE = re.compile(
    r'variable\s+"([^"]+)"\s*\{([^}]*)\}', re.MULTILINE | re.DOTALL
)
_TF_DEFAULT_RE = re.compile(r"\bdefault\s*=\s*([^\n]+)")
_TF_LOCALS_RE = re.compile(r"locals\s*\{([^}]*)\}", re.MULTILINE | re.DOTALL)
_TF_RESOURCE_RE = re.compile(
    r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE
)
_TF_IAM_PRIMITIVE_ROLE_RE = re.compile(r'\brole\s*=\s*"roles/(?:editor|owner)"')
_TF_IAM_MEMBERS_START_RE = re.compile(r"\bmembers\s*=\s*\[")
_TF_IAM_PUBLIC_LINE_RE = re.compile(
    r'\bmembers?\s*=.*"(?:allUsers|allAuthenticatedUsers)"'
)
_TF_PUBLIC_PRINCIPAL_RE = re.compile(r'"(?:allUsers|allAuthenticatedUsers)"')
_SECRET_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{12,}")
_RAW_API_KEY_ENV_RE = re.compile(
    r"""(?:os\.environ(?:\.get)?|os\.getenv)\s*[\[\(]\s*['"](?:GEMINI_API_KEY|GOOGLE_API_KEY)['"]"""
)
_ASSIGNMENT_VALUE_RE = re.compile(r"(=\s*).*$")
_DOCKER_SECRET_NAME_RE = re.compile(
    r"(?:^|_)(?:SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY"
    r"|CREDENTIAL|CREDENTIALS)(?:$|_)|(?:^|_)(?:TOKEN|KEY)$",
    re.IGNORECASE,
)
_DOCKER_ENV_PAIR_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|\S*)'
)
_DOCKER_VAR_REF_RE = re.compile(r"^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]+\})$")


def _tf_cmek_remediation(res_type: str) -> str:
  """Returns resource-specific Terraform CMEK remediation HCL."""
  if res_type == "google_bigquery_dataset":
    return (
        "Configure CMEK: `default_encryption_configuration {"
        " kms_key_name = google_kms_crypto_key.key.id }`."
    )
  if res_type == "google_sql_database_instance":
    return (
        "Configure CMEK: `encryption_key_name = google_kms_crypto_key.key.id`."
    )
  return (
      "Configure CMEK: `encryption { default_kms_key_name ="
      " google_kms_crypto_key.key.id }`."
  )


def _collect_tf_plan_resources(module: dict[str, Any]) -> list[dict[str, Any]]:
  """Recursively collects all resource dicts from a Terraform plan module."""
  resources = list(module.get("resources", []))
  for child in module.get("child_modules", []):
    if isinstance(child, dict):
      resources.extend(_collect_tf_plan_resources(child))
  return resources


def _is_hardcoded_docker_secret_value(raw_value: str) -> bool:
  """Returns True when a Dockerfile ENV/ARG value looks like a literal value."""
  unquoted = raw_value.strip()
  if (
      len(unquoted) >= 2
      and unquoted[0] == unquoted[-1]
      and unquoted[0]
      in (
          '"',
          "'",
      )
  ):
    unquoted = unquoted[1:-1].strip()
  if not unquoted:
    return False
  return not bool(_DOCKER_VAR_REF_RE.match(unquoted))


def _extract_dockerfile_secret_vars(line_str: str) -> tuple[str, list[str]]:
  """Extracts sensitive variable names with literal values from ENV/ARG."""
  parts = line_str.split(None, 1)
  if len(parts) < 2:
    return "", []
  directive = parts[0].upper()
  rest = parts[1].strip()
  if directive not in ("ENV", "ARG") or not rest:
    return "", []

  matched: list[str] = []
  if directive == "ARG":
    if "=" not in rest:
      return directive, []
    var_name, raw_val = rest.split("=", 1)
    var_name = var_name.strip()
    if _DOCKER_SECRET_NAME_RE.search(
        var_name
    ) and _is_hardcoded_docker_secret_value(raw_val):
      matched.append(var_name)
    return directive, matched

  # Dockerfile ENV supports either KEY=VALUE pairs or legacy "ENV KEY VALUE".
  first_token = rest.split(None, 1)[0]
  if "=" in first_token:
    for match in _DOCKER_ENV_PAIR_RE.finditer(rest):
      var_name = match.group(1)
      raw_val = match.group(2)
      if _DOCKER_SECRET_NAME_RE.search(
          var_name
      ) and _is_hardcoded_docker_secret_value(raw_val):
        matched.append(var_name)
  else:
    legacy_parts = rest.split(None, 1)
    if len(legacy_parts) == 2:
      var_name, raw_val = legacy_parts[0], legacy_parts[1]
      if _DOCKER_SECRET_NAME_RE.search(
          var_name
      ) and _is_hardcoded_docker_secret_value(raw_val):
        matched.append(var_name)
  return directive, matched


def _ast_call_name(call_node: ast.Call) -> str:
  """Returns the simple identifier or attribute name of an AST Call node."""
  if isinstance(call_node.func, ast.Name):
    return call_node.func.id
  if isinstance(call_node.func, ast.Attribute):
    return call_node.func.attr
  return ""


def _ast_callable_ref_name(expr: ast.expr) -> str:
  """Returns function/attribute name referenced by an AST expression."""
  if isinstance(expr, ast.Name):
    return expr.id
  if isinstance(expr, ast.Attribute):
    return expr.attr
  return ""


def _has_positive_int_bound(expr: ast.expr) -> bool:
  """Returns True unless expr is statically None or a non-positive integer."""
  if isinstance(expr, ast.Constant):
    if expr.value is None or isinstance(expr.value, bool):
      return False
    if isinstance(expr.value, int):
      return expr.value > 0
  if (
      isinstance(expr, ast.UnaryOp)
      and isinstance(expr.op, ast.USub)
      and isinstance(expr.operand, ast.Constant)
      and isinstance(expr.operand.value, int)
  ):
    return False
  return True


class SAIFScanner:
  """Scans repositories for SAIF and OWASP AI security violations."""

  def __init__(
      self,
      root_dir: str | pathlib.Path,
      ignore_file: str | pathlib.Path | None = None,
  ):
    """Initializes the repository security scanner.

    Args:
      root_dir: Root directory of the repository to scan.
      ignore_file: Optional path to a `.saifguardignore` file. When `None`,
        automatically loads `<root_dir>/.saifguardignore` if present.
    """
    self.root_dir = pathlib.Path(root_dir).resolve()
    self.findings: list[Finding] = []
    self.ignored_rules_by_file: dict[str, set[str]] = {}
    self.ignored_globs: list[str] = []
    self._tf_vars_cache: dict[pathlib.Path, dict[str, str | None]] = {}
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
        match = _SAIFGUARD_IGNORE_RE.search(header_line)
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
        match = _SAIFGUARD_IGNORE_RE.search(line)
        if match:
          specific_rule = match.group(1)
          if not specific_rule or specific_rule == rule_id:
            return True
    return False

  def scan(self) -> list[Finding]:
    """Execute scan across all recognized files in the repository.

    Returns:
      List of deterministic security findings discovered under `root_dir`.

    Raises:
      FileNotFoundError: If `root_dir` does not exist.
      NotADirectoryError: If `root_dir` is not a directory.
    """
    if not self.root_dir.exists():
      raise FileNotFoundError(f"Scan target does not exist: {self.root_dir}")
    if not self.root_dir.is_dir():
      raise NotADirectoryError(
          f"Scan target is not a directory: {self.root_dir}"
      )
    self.findings = []
    for root, dirs, files in os.walk(self.root_dir):
      dirs[:] = [
          d
          for d in dirs
          if d not in DEFAULT_IGNORES
          and not self.is_path_ignored(pathlib.Path(root) / d)
      ]
      for file_name in files:
        file_path = pathlib.Path(root) / file_name
        if self.is_path_ignored(file_path):
          continue

        if file_name.endswith(".tf"):
          self.scan_terraform(file_path)
        elif file_name.endswith(".py"):
          self.scan_python(file_path)
        elif file_name in (
            "Dockerfile",
            "Containerfile",
        ) or file_name.startswith("Dockerfile."):
          self.scan_dockerfile(file_path)
    return self.findings

  # -------------------------------------------------------------------------
  # Terraform / IaC Scanner (with Variable & tfvars Resolution)
  # -------------------------------------------------------------------------
  def _load_tf_vars_for_dir(
      self, dir_path: pathlib.Path
  ) -> dict[str, str | None]:
    """Parse variable defaults, locals, and tfvars within a directory."""
    if dir_path in self._tf_vars_cache:
      return self._tf_vars_cache[dir_path]

    var_map: dict[str, str | None] = {}
    if not dir_path.is_dir():
      return var_map

    # 1. Parse variables.tf / *.tf for variable "name" { default = ... }
    for tf_file in sorted(dir_path.glob("*.tf")):
      if self.is_path_ignored(tf_file):
        continue
      try:
        txt = tf_file.read_text(encoding="utf-8", errors="replace")
      except OSError:
        continue
      for m in _TF_VAR_BLOCK_RE.finditer(txt):
        vname = m.group(1)
        body = "\n".join(
            ln
            for ln in m.group(2).splitlines()
            if not ln.lstrip().startswith(("#", "//"))
        )
        dm = _TF_DEFAULT_RE.search(body)
        if dm:
          raw_val = self._strip_hcl_comment(dm.group(1)).strip('"').strip("'")
          var_map[f"var.{vname}"] = None if raw_val in ("null", "") else raw_val
        else:
          var_map.setdefault(f"var.{vname}", "__UNSET__")

      # Parse locals { key = value }
      for lm in _TF_LOCALS_RE.finditer(txt):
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

  def scan_terraform(self, file_path: pathlib.Path) -> None:
    """Scans a Terraform file for SAIF IaC violations."""
    try:
      content = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
      return
    lines = content.splitlines()
    tf_vars = self._load_tf_vars_for_dir(file_path.parent)

    for match in _TF_RESOURCE_RE.finditer(content):
      res_type = match.group(1)
      res_name = match.group(2)
      start_pos = match.start()
      line_no = content[:start_pos].count("\n") + 1

      brace_count = 0
      block_content = []
      for line in lines[line_no - 1 :]:
        block_content.append(line)
        code_line = self._strip_hcl_comment(line)
        brace_count += code_line.count("{") - code_line.count("}")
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
                    remediation=_tf_cmek_remediation(res_type),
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

      # 2. Cloud Armor WAF Checks
      if res_type == "google_compute_backend_service":
        verdict, detail = self._resolve_tf_attribute(
            block_str, ("security_policy",), tf_vars
        )
        if verdict == "VIOLATION":
          if not self.is_rule_suppressed(
              "TF_CLOUD_ARMOR_MISSING", file_path, line_no, lines
          ):
            self._record_finding(
                Finding(
                    rule_id="TF_CLOUD_ARMOR_MISSING",
                    severity="HIGH",
                    saif_pillar="Pillar 1: Strong Foundations",
                    owasp_category="LLM05: Improper Output Handling",
                    file_path=str(file_path.relative_to(self.root_dir)),
                    line_number=line_no,
                    message=(
                        f"Backend service '{res_name}' has no Cloud Armor"
                        f" 'security_policy' attached. {detail}"
                    ),
                    snippet=f'resource "{res_type}" "{res_name}"',
                    remediation=(
                        "Attach a Cloud Armor security policy: `security_policy"
                        " = google_compute_security_policy.policy.id`."
                    ),
                )
            )

    # 3. Overly Permissive IAM Roles
    in_members_list = False
    for idx, line in enumerate(lines, start=1):
      stripped = line.lstrip()
      if stripped.startswith(("#", "//")):
        continue
      code_line = self._strip_hcl_comment(line)
      if _TF_IAM_PRIMITIVE_ROLE_RE.search(code_line):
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
      if _TF_IAM_MEMBERS_START_RE.search(code_line):
        in_members_list = "]" not in code_line.split("[", 1)[1]
      is_public_iam = bool(
          _TF_IAM_PUBLIC_LINE_RE.search(code_line)
          or (in_members_list and _TF_PUBLIC_PRINCIPAL_RE.search(code_line))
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
    resources = _collect_tf_plan_resources(root_module)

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
                  remediation=_tf_cmek_remediation(res_type),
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
                    snippet=_SECRET_TOKEN_RE.sub("REDACTED", line.strip()),
                    remediation=(
                        "Remove secret; use Secret Manager or Vertex AI"
                        " Application Default Credentials (ADC)."
                    ),
                )
            )
          break
      if not line.lstrip().startswith("#") and _RAW_API_KEY_ENV_RE.search(line):
        if not self.is_rule_suppressed(
            "SECRET_RAW_API_KEY_ENV", file_path, idx, lines
        ):
          redacted = _SECRET_TOKEN_RE.sub(
              "REDACTED",
              _ASSIGNMENT_VALUE_RE.sub(r"\1[REDACTED]", line.strip()),
          )
          self._record_finding(
              Finding(
                  rule_id="SECRET_RAW_API_KEY_ENV",
                  severity="HIGH",
                  saif_pillar="Pillar 6: Contextual Governance",
                  owasp_category="LLM02: Sensitive Information Disclosure",
                  file_path=str(file_path.relative_to(self.root_dir)),
                  line_number=idx,
                  message=(
                      "Raw GEMINI_API_KEY/GOOGLE_API_KEY used in code"
                      " instead of Vertex ADC."
                  ),
                  snippet=redacted,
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

    has_bounded_run_config = self._has_bounded_adk_run_config(tree)
    registered_tools = self._collect_adk_registered_tools(tree)

    for node in ast.walk(tree):
      if isinstance(node, ast.Call):
        self._inspect_python_call(
            node, file_path, lines, has_bounded_run_config
        )
      elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        self._inspect_python_tool_func(node, file_path, lines, registered_tools)

  def _has_bounded_adk_run_config(self, tree: ast.AST) -> bool:
    """Returns True if the module configures ADK RunConfig(max_llm_calls>0)."""
    for node in ast.walk(tree):
      if not isinstance(node, ast.Call):
        continue
      if _ast_call_name(node) != "RunConfig":
        continue
      for kw in node.keywords:
        if kw.arg == "max_llm_calls" and _has_positive_int_bound(kw.value):
          return True
    return False

  def _collect_adk_registered_tools(self, tree: ast.AST) -> frozenset[str]:
    """Collects function names registered as tools via ADK Agent/FunctionTool."""
    tool_names: set[str] = set()
    for node in ast.walk(tree):
      if not isinstance(node, ast.Call):
        continue
      call_name = _ast_call_name(node)
      if call_name in ("FunctionTool", "LongRunningFunctionTool"):
        if node.args:
          ref = _ast_callable_ref_name(node.args[0])
          if ref:
            tool_names.add(ref)
        for kw in node.keywords:
          if kw.arg == "func":
            ref = _ast_callable_ref_name(kw.value)
            if ref:
              tool_names.add(ref)
      for kw in node.keywords:
        if kw.arg == "tools" and isinstance(
            kw.value, (ast.List, ast.Tuple, ast.Set)
        ):
          for elt in kw.value.elts:
            ref = _ast_callable_ref_name(elt)
            if ref:
              tool_names.add(ref)
    return frozenset(tool_names)

  def _inspect_python_call(
      self,
      node: ast.Call,
      file_path: pathlib.Path,
      lines: list[str],
      has_bounded_run_config: bool = False,
  ) -> None:
    """Inspects an AST Call node for RAG, agent, and pickle security risks."""
    func_name = _ast_call_name(node)

    line_no = node.lineno
    rel_file = str(file_path.relative_to(self.root_dir))
    snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""

    # Check for unsafe pickle deserialization
    if func_name in ("load", "loads"):
      if (
          isinstance(node.func, ast.Attribute)
          and isinstance(node.func.value, ast.Name)
          and node.func.value.id == "pickle"
      ):
        if not self.is_rule_suppressed(
            "PY_UNSAFE_DESERIALIZATION", file_path, line_no, lines
        ):
          self._record_finding(
              Finding(
                  rule_id="PY_UNSAFE_DESERIALIZATION",
                  severity="CRITICAL",
                  saif_pillar="Pillar 1: Strong Foundations",
                  owasp_category="LLM03: Supply Chain Vulnerabilities",
                  file_path=rel_file,
                  line_number=line_no,
                  message=(
                      "Insecure deserialization with 'pickle' detected;"
                      " risk of arbitrary code execution."
                  ),
                  snippet=snippet,
                  remediation=(
                      "Replace pickle with safe serialization formats like"
                      " json, safetensors, or pydantic."
                  ),
              )
          )

    # Check for RAG Vector Search queries missing tenant isolation filter
    if func_name in (
        "similarity_search",
        "similarity_search_with_score",
        "find_neighbors",
    ):
      has_filter = any(
          kw.arg in ("filter", "metadata_filter", "filters", "where")
          for kw in node.keywords
      )
      if not has_filter and not self.is_rule_suppressed(
          "PY_RAG_NO_TENANT_FILTER", file_path, line_no, lines
      ):
        self._record_finding(
            Finding(
                rule_id="PY_RAG_NO_TENANT_FILTER",
                severity="CRITICAL",
                saif_pillar="Pillar 3: Automated Defenses",
                owasp_category="LLM08: Vector and Embedding Weaknesses",
                file_path=rel_file,
                line_number=line_no,
                message=(
                    f"Vector search query '{func_name}' lacks tenant/user"
                    " metadata isolation filter."
                ),
                snippet=snippet,
                remediation=(
                    "Add strict multi-tenant metadata filter:"
                    " `filter={'tenant_id': current_user.tenant_id}`."
                ),
            )
        )

    # Check for ADK Runner missing RunConfig(max_llm_calls=...)
    if func_name == "Runner":
      if not has_bounded_run_config and not self.is_rule_suppressed(
          "PY_AGENT_NO_MAX_ITER", file_path, line_no, lines
      ):
        self._record_finding(
            Finding(
                rule_id="PY_AGENT_NO_MAX_ITER",
                severity="MEDIUM",
                saif_pillar="Pillar 4: Harmonized Controls",
                owasp_category="LLM10: Unbounded Consumption",
                file_path=rel_file,
                line_number=line_no,
                message=(
                    "ADK 'Runner' initialized without a"
                    " 'RunConfig(max_llm_calls=...)' execution ceiling."
                ),
                snippet=snippet,
                remediation=(
                    "Pass a bounded RunConfig to `runner.run(...)` /"
                    " `runner.run_async(...)`:"
                    " `run_config=RunConfig(max_llm_calls=15)` (or set"
                    " `LoopAgent(max_iterations=15)` for loop agents)."
                ),
            )
        )
    elif func_name == "LoopAgent":
      has_loop_bound = any(
          kw.arg == "max_iterations" and _has_positive_int_bound(kw.value)
          for kw in node.keywords
      )
      if not has_loop_bound and not self.is_rule_suppressed(
          "PY_AGENT_NO_MAX_ITER", file_path, line_no, lines
      ):
        self._record_finding(
            Finding(
                rule_id="PY_AGENT_NO_MAX_ITER",
                severity="MEDIUM",
                saif_pillar="Pillar 4: Harmonized Controls",
                owasp_category="LLM10: Unbounded Consumption",
                file_path=rel_file,
                line_number=line_no,
                message=(
                    "ADK 'LoopAgent' initialized without an explicit"
                    " 'max_iterations' ceiling."
                ),
                snippet=snippet,
                remediation=(
                    "Configure a loop ceiling on LoopAgent:"
                    " `LoopAgent(..., max_iterations=15)` to prevent"
                    " denial-of-wallet loops."
                ),
            )
        )
    elif func_name in (
        "AgentRunner",
        "create_react_agent",
        "AgentEngine",
    ):
      has_max_iter = any(
          kw.arg in (
              "max_iterations",
              "max_steps",
              "step_limit",
              "recursion_limit",
              "max_llm_calls",
          )
          and _has_positive_int_bound(kw.value)
          for kw in node.keywords
      )
      if not has_max_iter and not self.is_rule_suppressed(
          "PY_AGENT_NO_MAX_ITER", file_path, line_no, lines
      ):
        self._record_finding(
            Finding(
                rule_id="PY_AGENT_NO_MAX_ITER",
                severity="MEDIUM",
                saif_pillar="Pillar 4: Harmonized Controls",
                owasp_category="LLM10: Unbounded Consumption",
                file_path=rel_file,
                line_number=line_no,
                message=(
                    f"Agent runtime '{func_name}' initialized without"
                    " an explicit iteration or LLM-call ceiling."
                ),
                snippet=snippet,
                remediation=(
                    "Configure an execution ceiling (`max_iterations=15` or"
                    " `recursion_limit=15`) to prevent denial-of-wallet loops."
                ),
            )
        )

  def _inspect_python_tool_func(
      self,
      node: ast.FunctionDef | ast.AsyncFunctionDef,
      file_path: pathlib.Path,
      lines: list[str],
      registered_tools: frozenset[str] = frozenset(),
  ) -> None:
    """Inspects decorated and ADK-registered tool functions for type hints."""
    is_tool = node.name in registered_tools
    if not is_tool:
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

    if not is_tool:
      return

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
      line_no = node.lineno
      if not self.is_rule_suppressed(
          "PY_AGENT_EXCESSIVE_AGENCY", file_path, line_no, lines
      ):
        self._record_finding(
            Finding(
                rule_id="PY_AGENT_EXCESSIVE_AGENCY",
                severity="HIGH",
                saif_pillar="Pillar 4: Harmonized Controls",
                owasp_category="LLM06: Excessive Agency",
                file_path=str(file_path.relative_to(self.root_dir)),
                line_number=line_no,
                message=(
                    f"Agent tool '{node.name}' has unvalidated parameters"
                    f" without type constraints: {untyped_args}."
                ),
                snippet=lines[line_no - 1].strip()
                if line_no <= len(lines)
                else "",
                remediation=(
                    "Enforce strict typing or Pydantic schema validation"
                    " on all tool arguments."
                ),
            ),
            abs_path=file_path,
        )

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

      # 3. Hardcoded Secret in ENV or ARG
      directive, secret_vars = _extract_dockerfile_secret_vars(line_str)
      if secret_vars:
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
                      f" Dockerfile {directive} directive"
                      f" ({', '.join(secret_vars)})."
                  ),
                  snippet=f"{directive} [REDACTED_SECRET]",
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
  """Selects Tier 1, Tier 2, and Tier 3 context files within a KB budget.

  Args:
    root_dir: Root directory of the repository to analyze.
    max_context_kb: Maximum total size in KB for Tier 1 full-file contents.
    ignore_file: Optional path to a `.saifguardignore` file. When `None`, loads
      `<root_dir>/.saifguardignore` if present.

  Returns:
    Dictionary containing scan findings, tiered file payloads, budget stats,
    and any truncated file paths.
  """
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
  try:
    findings = scanner.scan()
  except (FileNotFoundError, NotADirectoryError) as exc:
    print(f"Error: {exc}", file=sys.stderr)
    return 2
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
