import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

# Add scripts directory to path
SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "src" / "saifguard" / "skills" / "saifguard" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import fast_scan
from fast_scan import SAIFScanner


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
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("TF_CLOUD_ARMOR_MISSING", rule_ids)

    def test_terraform_iam_overprivileged(self):
        tf_file = self.fixtures_dir / "terraform" / "iam_editor_binding.tf"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_terraform(tf_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("TF_IAM_OVERPRIVILEGED", rule_ids)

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

    def test_python_hardcoded_gemini_key(self):
        py_file = self.fixtures_dir / "python" / "hardcoded_gemini_key.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        self.assertIn("SECRET_HARDCODED_API_KEY", rule_ids)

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

    def test_inline_suppression(self):
        py_file = self.fixtures_dir / "python" / "suppressed_fixture.py"
        scanner = SAIFScanner(self.fixtures_dir)
        scanner.scan_python(py_file)
        rule_ids = [f.rule_id for f in scanner.findings]
        # Should be suppressed by inline comment
        self.assertNotIn("PY_UNSAFE_DESERIALIZATION", rule_ids)

    def test_adk_bounded_runner_and_loop_agent_produce_no_findings(self):
        with tempfile.TemporaryDirectory(prefix="saif_adk_ok_") as tmp_dir:
            root = Path(tmp_dir)
            target = root / "bounded_agent.py"
            target.write_text(
                textwrap.dedent("""\
                    from google.adk.agents import Agent, LoopAgent, RunConfig
                    from google.adk.runners import Runner

                    def query_db(account_id: str, limit: int) -> dict:
                        return {"id": account_id, "limit": limit}

                    root = Agent(name="ok", model="gemini-2.5-pro", tools=[query_db])
                    loop = LoopAgent(name="loop", sub_agents=[root], max_iterations=10)

                    def start(session_service):
                        runner = Runner(agent=loop, app_name="app", session_service=session_service)
                        return runner.run(
                            user_id="u1",
                            session_id="s1",
                            new_message="hi",
                            run_config=RunConfig(max_llm_calls=15),
                        )
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            scanner.scan_python(target)
            self.assertEqual(scanner.findings, [])

    def test_adk_function_tool_and_loop_agent_findings(self):
        with tempfile.TemporaryDirectory(prefix="saif_adk_bad_") as tmp_dir:
            root = Path(tmp_dir)
            target = root / "agent.py"
            target.write_text(
                textwrap.dedent("""\
                    from google.adk.agents import LoopAgent
                    from google.adk.tools import FunctionTool

                    async def delete_records(table: str, *, confirm):
                        return await db.drop(table, confirm)

                    delete_tool = FunctionTool(delete_records)
                    loop = LoopAgent(name="retry", sub_agents=[])
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            scanner.scan_python(target)
            rule_ids = {f.rule_id for f in scanner.findings}
            self.assertIn("PY_AGENT_EXCESSIVE_AGENCY", rule_ids)
            self.assertIn("PY_AGENT_NO_MAX_ITER", rule_ids)

    def test_nonexistent_target_raises_and_cli_exits_nonzero(self):
        with tempfile.TemporaryDirectory(prefix="saif_missing_") as tmp_dir:
            missing = Path(tmp_dir) / "does_not_exist"
            scanner = SAIFScanner(missing)
            with self.assertRaises(FileNotFoundError):
                scanner.scan()

            err_buf = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["fast_scan.py", str(missing)]),
                mock.patch.object(sys, "stderr", err_buf),
            ):
                exit_code = fast_scan.main()
            self.assertNotEqual(exit_code, 0)
            self.assertIn("does not exist", err_buf.getvalue())

    def test_dockerfile_secret_detection_avoids_ml_false_positives(self):
        with tempfile.TemporaryDirectory(prefix="saif_df_sec_") as tmp_dir:
            root = Path(tmp_dir)
            clean_df = root / "Dockerfile"
            clean_df.write_text(
                textwrap.dedent("""\
                    FROM python:3.11-slim@sha256:abcdef123456
                    ENV TOKENIZERS_PARALLELISM=false
                    ENV MAX_TOKENS=4096
                    ENV API_KEY=$API_KEY
                    ARG SECRET
                    USER appuser
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            scanner.scan_dockerfile(clean_df)
            self.assertEqual(scanner.findings, [])

            leaky_df = root / "Dockerfile.leaky"
            leaky_df.write_text(
                textwrap.dedent("""\
                    FROM python:3.11-slim@sha256:abcdef123456
                    ENV OPENAI_API_KEY sk-secret1234567890
                    ARG SECRET=plaintext_build_secret
                    USER appuser
                """),
                encoding="utf-8",
            )
            scanner_leaky = SAIFScanner(root)
            scanner_leaky.scan_dockerfile(leaky_df)
            secret_findings = [
                f
                for f in scanner_leaky.findings
                if f.rule_id == "DOCKER_HARDCODED_SECRET"
            ]
            self.assertEqual(len(secret_findings), 2)

    def test_terraform_cmek_remediation_comment_brace_and_nested_plan(self):
        with tempfile.TemporaryDirectory(prefix="saif_tf_edge_") as tmp_dir:
            root = Path(tmp_dir)
            (root / "main.tf").write_text(
                textwrap.dedent("""\
                    resource "google_bigquery_dataset" "rag_ds" {
                      dataset_id = "rag_ds"
                    }

                    resource "google_sql_database_instance" "rag_sql" {
                      name = "rag-sql"
                    }

                    resource "google_storage_bucket" "comment_brace_ok" {
                      name = "example-data-bucket"
                      # ignore closing brace } in comment
                      encryption {
                        default_kms_key_name = "projects/p/locations/us/keyRings/r/cryptoKeys/k"
                      }
                    }
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            findings = scanner.scan()
            by_snippet = {f.snippet: f for f in findings}
            self.assertIn(
                "default_encryption_configuration",
                by_snippet['resource "google_bigquery_dataset" "rag_ds"'].remediation,
            )
            self.assertIn(
                "encryption_key_name",
                by_snippet['resource "google_sql_database_instance" "rag_sql"'].remediation,
            )
            self.assertNotIn(
                'resource "google_storage_bucket" "comment_brace_ok"',
                by_snippet,
            )

            plan_path = root / "nested_plan.json"
            plan_path.write_text(
                json.dumps({
                    "planned_values": {
                        "root_module": {
                            "resources": [],
                            "child_modules": [
                                {
                                    "resources": [],
                                    "child_modules": [
                                        {
                                            "resources": [
                                                {
                                                    "type": "google_storage_bucket",
                                                    "name": "deep_bucket",
                                                    "address": "module.outer.module.inner.google_storage_bucket.deep_bucket",
                                                    "values": {},
                                                }
                                            ]
                                        }
                                    ],
                                }
                            ],
                        }
                    }
                }),
                encoding="utf-8",
            )
            plan_scanner = SAIFScanner(root)
            plan_findings = plan_scanner.scan_tf_plan(plan_path)
            self.assertEqual(len(plan_findings), 1)

    def test_api_key_dedup_and_raw_env_read_detection(self):
        with tempfile.TemporaryDirectory(prefix="saif_dedup_") as tmp_dir:
            root = Path(tmp_dir)
            synthetic_key = "AIza" + "Sy" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q"
            var_name = "api_" + "key"
            target = root / "client.py"
            target.write_text(
                textwrap.dedent(f"""\
                    import os
                    {var_name} = "{synthetic_key}"
                    key_read = os.environ["GEMINI_API_KEY"]
                    # os.environ["GOOGLE_API_KEY"] in comment should not trigger
                """),
                encoding="utf-8",
            )
            scanner = SAIFScanner(root)
            scanner.scan_python(target)
            hardcoded = [
                f
                for f in scanner.findings
                if f.rule_id == "SECRET_HARDCODED_API_KEY"
            ]
            raw_env = [
                f
                for f in scanner.findings
                if f.rule_id == "SECRET_RAW_API_KEY_ENV"
            ]
            self.assertEqual(len(hardcoded), 1)
            self.assertEqual(len(raw_env), 1)


if __name__ == "__main__":
    unittest.main()
