import importlib
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import urllib.request

SCRIPTS_DIR = (
    pathlib.Path(__file__).resolve().parents[2]
    / "src"
    / "saifguard"
    / "skills"
    / "saifguard"
    / "scripts"
)
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import fetch_doc


class TestFetchDoc(unittest.TestCase):
    def test_fetch_google_doc_bytes_standard_and_multi_account_urls(self):
        cases = [
            (
                "https://docs.google.com/document/d/AbCdEf_12345/edit",
                "AbCdEf_12345",
            ),
            (
                "https://docs.google.com/document/u/0/d/MultiAcct_99/edit#heading=h.1",
                "MultiAcct_99",
            ),
        ]
        for url, expected_doc_id in cases:
            with self.subTest(url=url):
                captured_urls = []

                class FakeResponse:
                    status_code = 200
                    content = (
                        b"# Design Doc\n\n"
                        b"[img1]: <data:image/png;base64,AAA>\nBody"
                    )
                    text = ""

                class FakeSession:
                    def get(self, req_url, timeout=20):
                        del timeout
                        captured_urls.append(req_url)
                        return FakeResponse()

                with mock.patch.object(
                    fetch_doc,
                    "_get_gcloud_session",
                    autospec=True,
                    return_value=FakeSession(),
                ):
                    data, mime, err = fetch_doc.fetch_google_doc_bytes(url)

                self.assertEqual(err, "")
                self.assertEqual(mime, "text/markdown")
                self.assertIsNotNone(data)
                self.assertNotIn(b"data:image/png", data)
                self.assertIn(b"# Design Doc", data)
                self.assertTrue(
                    any(
                        f"/files/{expected_doc_id}/export" in u
                        for u in captured_urls
                    )
                )

    def test_gcloud_util_files_error_falls_back_to_none(self):
        class FakeFilesError(Exception):
            pass

        with tempfile.TemporaryDirectory(prefix="saif_files_err_") as tmp:
            tmp_dir = pathlib.Path(tmp)
            (tmp_dir / "lib" / "googlecloudsdk").mkdir(parents=True)

            fake_store = types.SimpleNamespace(
                LoadIfEnabled=mock.Mock(
                    side_effect=FakeFilesError("read-only ~/.config/gcloud")
                ),
            )
            fake_requests = types.SimpleNamespace(GetSession=mock.Mock())

            def fake_import(name):
                if name == "googlecloudsdk.core.credentials.store":
                    return fake_store
                if name == "googlecloudsdk.core.credentials.requests":
                    return fake_requests
                if name == "googlecloudsdk.core.util.files":
                    return types.SimpleNamespace(Error=FakeFilesError)
                raise ImportError(name)

            with (
                mock.patch.dict(
                    "os.environ", {"CLOUDSDK_HOME": str(tmp_dir)}, clear=True
                ),
                mock.patch.object(
                    importlib,
                    "import_module",
                    autospec=True,
                    side_effect=fake_import,
                ),
            ):
                self.assertIsNone(fetch_doc._get_gcloud_session())

    def test_cli_pdf_default_output_writes_to_tempdir_not_cwd(self):
        with tempfile.TemporaryDirectory(prefix="saif_pdf_cwd_") as tmp:
            work_dir = pathlib.Path(tmp)
            out_buf = io.StringIO()
            orig_cwd = os.getcwd()
            try:
                os.chdir(work_dir)
                with (
                    mock.patch.object(
                        fetch_doc,
                        "fetch_google_doc_bytes",
                        autospec=True,
                        return_value=(b"%PDF-1.4 mock", "application/pdf", ""),
                    ),
                    mock.patch.object(
                        sys,
                        "argv",
                        [
                            "fetch_doc.py",
                            "https://docs.google.com/document/d/PdfDoc_1/edit",
                        ],
                    ),
                    mock.patch.object(sys, "stdout", out_buf),
                ):
                    exit_code = fetch_doc.main()
            finally:
                os.chdir(orig_cwd)

            self.assertEqual(exit_code, 0)
            self.assertEqual(list(work_dir.iterdir()), [])
            exported_path = pathlib.Path(
                out_buf.getvalue().split("Exported binary PDF to:", 1)[1].strip()
            )
            try:
                self.assertTrue(exported_path.is_file())
                self.assertTrue(
                    exported_path.resolve().is_relative_to(
                        pathlib.Path(tempfile.gettempdir()).resolve()
                    )
                )
            finally:
                exported_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
