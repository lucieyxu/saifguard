#!/usr/bin/env python3
"""Fetch and export Google Docs design documents for SAIF security review."""

import argparse
import importlib
import os
import pathlib
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

_BASE64_IMAGE_RE = re.compile(r"\[[^\]]+\]:\s*<data:image/[^>]+>\r?\n?")
_GOOGLE_DOC_ID_RE = re.compile(r"/document/(?:u/\d+/)?d/([a-zA-Z0-9_-]+)")
_OPTIONAL_GCLOUD_ERRORS: tuple[tuple[str, str], ...] = (
    ("googlecloudsdk.core.exceptions", "Error"),
    ("googlecloudsdk.core.util.files", "Error"),
    ("google.auth.exceptions", "GoogleAuthError"),
    ("requests.exceptions", "RequestException"),
)


def _optional_exception_types(
    base: tuple[type[BaseException], ...],
    extra: tuple[tuple[str, str], ...],
) -> tuple[type[BaseException], ...]:
  """Builds an exception tuple including optional third-party exception classes."""
  exc_types: list[type[BaseException]] = list(base)
  for module_name, attr_name in extra:
    try:
      mod = importlib.import_module(module_name)
    except ImportError:
      continue
    candidate = vars(mod).get(attr_name)
    if isinstance(candidate, type) and issubclass(candidate, BaseException):
      exc_types.append(candidate)
  return tuple(exc_types)


def _get_ssl_context() -> ssl.SSLContext:
  """Creates an SSLContext loading /etc/ssl/cert.pem when present."""
  ctx = ssl.create_default_context()
  try:
    if pathlib.Path("/etc/ssl/cert.pem").is_file():
      ctx.load_verify_locations(cafile="/etc/ssl/cert.pem")
  except (OSError, ssl.SSLError):
    pass
  return ctx


def _get_gcloud_session():
  """Returns an authenticated googlecloudsdk session if available."""
  try:
    sdk_root = None
    if os.environ.get("CLOUDSDK_HOME"):
      sdk_root = pathlib.Path(os.environ["CLOUDSDK_HOME"])
    elif gcloud_bin := shutil.which("gcloud"):
      sdk_root = pathlib.Path(gcloud_bin).resolve().parent.parent

    if not sdk_root or not (sdk_root / "lib" / "googlecloudsdk").is_dir():
      proc = subprocess.run(
          ["gcloud", "info", "--format=value(installation.sdk_root)"],
          capture_output=True,
          text=True,
          timeout=5,
          check=False,
      )
      if proc.returncode == 0 and proc.stdout.strip():
        sdk_root = pathlib.Path(proc.stdout.strip())

    if sdk_root and (sdk_root / "lib" / "googlecloudsdk").is_dir():
      lib_str = str(sdk_root / "lib")
      tp_str = str(sdk_root / "lib" / "third_party")
      if lib_str not in sys.path:
        sys.path.append(lib_str)
      if tp_str not in sys.path:
        sys.path.append(tp_str)
      sdk_errors = _optional_exception_types(
          (ImportError, OSError, subprocess.SubprocessError, RuntimeError),
          _OPTIONAL_GCLOUD_ERRORS,
      )
      try:
        creds_requests = importlib.import_module(
            "googlecloudsdk.core.credentials.requests"
        )
        store = importlib.import_module("googlecloudsdk.core.credentials.store")

        store.LoadIfEnabled()
        return creds_requests.GetSession(enable_resource_quota=False)
      except sdk_errors:
        return None
  except (ImportError, OSError, subprocess.SubprocessError, RuntimeError):
    pass
  return None


def _clean_markdown(data: bytes) -> bytes:
  """Strips inline base64 data:image blobs from Google Docs Markdown exports."""
  text = data.decode("utf-8", errors="replace")
  cleaned = _BASE64_IMAGE_RE.sub("", text)
  return cleaned.encode("utf-8")


def fetch_google_doc_bytes(url: str) -> tuple[bytes | None, str, str]:
  """Fetches a Google Doc as Markdown, plain text, or PDF bytes.

  Args:
    url: Google Docs URL containing `/document/d/<DOC_ID>` or
      `/document/u/<N>/d/<DOC_ID>`.

  Returns:
    A 3-tuple `(content, mime_type, error_message)` where `content` is the
    exported document bytes on success or `None` when the URL is invalid or all
    authenticated export attempts fail, `mime_type` is the matched export MIME
    type (or `""` on failure), and `error_message` is `""` on success or the
    last failure reason.
  """
  match = _GOOGLE_DOC_ID_RE.search(url)
  if not match:
    return None, "", f"Could not extract Google Doc ID from URL: {url}"
  doc_id = match.group(1)

  last_error = ""

  # 1. Try authenticated googlecloudsdk session (handles mTLS/ECP certs).
  session = _get_gcloud_session()
  if session is not None:
    session_errors = _optional_exception_types(
        (OSError, RuntimeError, ValueError),
        _OPTIONAL_GCLOUD_ERRORS,
    )
    drive_hosts = [
        "https://www.mtls.googleapis.com",
        "https://www.googleapis.com",
    ]
    for host in drive_hosts:
      for mime in ("text/markdown", "text/plain", "application/pdf"):
        exp_url = f"{host}/drive/v3/files/{doc_id}/export?mimeType={mime}"
        try:
          resp = session.get(exp_url, timeout=20)
          if (
              resp.status_code == 200
              and resp.content
              and not resp.content.lstrip().startswith(b"<!DOCTYPE html")
          ):
            content = (
                _clean_markdown(resp.content)
                if mime == "text/markdown"
                else resp.content
            )
            return content, mime, ""
          elif resp.status_code in (401, 403, 404):
            last_error = f"HTTP {resp.status_code}: {resp.text[:200].strip()}"
        except session_errors as exc:
          last_error = str(exc)

  # 2. Fallback to urllib with system CA bundle and gcloud access token.
  token = None
  try:
    proc = subprocess.run(
        ["gcloud", "auth", "print-access-token"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
      token = proc.stdout.strip()
  except (OSError, subprocess.SubprocessError):
    pass

  ssl_ctx = _get_ssl_context()
  export_urls = [
      (
          f"https://docs.google.com/document/d/{doc_id}/export?format=md",
          "text/markdown",
      ),
      (
          f"https://docs.google.com/document/d/{doc_id}/export?format=txt",
          "text/plain",
      ),
      (
          f"https://www.googleapis.com/drive/v3/files/{doc_id}/export?mimeType=text/plain",
          "text/plain",
      ),
      (
          f"https://docs.google.com/document/d/{doc_id}/export?format=pdf",
          "application/pdf",
      ),
      (
          f"https://www.googleapis.com/drive/v3/files/{doc_id}/export?mimeType=application/pdf",
          "application/pdf",
      ),
  ]

  for exp_url, mime in export_urls:
    try:
      req = urllib.request.Request(exp_url)
      if token:
        req.add_header("Authorization", f"Bearer {token}")
      try:
        resp_ctx = urllib.request.urlopen(req, timeout=20, context=ssl_ctx)
      except TypeError:
        resp_ctx = urllib.request.urlopen(req, timeout=20)
      with resp_ctx as resp:
        data = resp.read()
        if data and not data.lstrip().startswith(b"<!DOCTYPE html"):
          content = _clean_markdown(data) if mime == "text/markdown" else data
          return content, mime, ""
    except urllib.error.HTTPError as he:
      last_error = f"HTTP {he.code} ({he.reason})"
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
      last_error = str(exc)

  detail = f" (Last error: {last_error})" if last_error else ""
  return (
      None,
      "",
      (
          f"Unable to download Google Doc '{doc_id}'{detail}. Either export it"
          " as a PDF into the workspace or run `gcloud auth login"
          " --enable-gdrive-access`."
      ),
  )


def main() -> int:
  """CLI entrypoint for exporting a Google Doc."""
  parser = argparse.ArgumentParser(
      description="Export a Google Doc for SAIF architecture audit."
  )
  parser.add_argument(
      "url",
      help="Google Docs URL (https://docs.google.com/document/d/<DOC_ID>/...)",
  )
  parser.add_argument(
      "--output",
      "-o",
      help="Optional output file path to write the exported content",
  )
  args = parser.parse_args()

  data, mime, err = fetch_google_doc_bytes(args.url)
  if not data:
    print(f"Error: {err}", file=sys.stderr)
    return 1

  if args.output:
    out_path = pathlib.Path(args.output)
    out_path.write_bytes(data)
    print(f"✓ Exported Google Doc ({mime}) to: {out_path}")
  else:
    if mime in ("text/markdown", "text/plain"):
      print(data.decode("utf-8", errors="replace"))
    else:
      with tempfile.NamedTemporaryFile(
          prefix="saifguard_design_doc_",
          suffix=".pdf",
          delete=False,
      ) as tmp_file:
        tmp_file.write(data)
        out_path = pathlib.Path(tmp_file.name)
      print(f"✓ Exported binary PDF to: {out_path}")
  return 0


if __name__ == "__main__":
  sys.exit(main())
