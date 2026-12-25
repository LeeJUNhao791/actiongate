"""Unit tests for safety guards, mixed-slash/secret redaction, CSP HTML reports, and CLI exit contracts."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from actiongate import __version__
from actiongate.cli import main as cli_main
from actiongate.reporter import CSP_POLICY, render_report_html
from actiongate.safety import is_symlink_or_reparse_point, redact_text, scrub_secrets
from actiongate.scanner import scan_target

ROOT = Path(__file__).resolve().parent.parent
PINNED_SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        code = cli_main(argv)
    return code, out_buf.getvalue(), err_buf.getvalue()


class TestSafetyAndRedaction(unittest.TestCase):
    def test_redacts_host_paths_including_mixed_slashes_and_secret_prefixes(self) -> None:
        samples = [
            r"C:\Users\Alice\work\repo",
            "C:/Users/Alice/work/repo",
            "D:\\Users/Bob\\repo",
            "E:/Users\\Carol/repo",
            "/Users/dave/projects/app",
            "/home/eve/ci/repo",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                redacted = redact_text(sample)
                self.assertIn("<USER_HOME>", redacted)
                self.assertNotIn("Alice", redacted)
                self.assertNotIn("Bob", redacted)
                self.assertNotIn("Carol", redacted)
                self.assertNotIn("dave", redacted)
                self.assertNotIn("eve", redacted)

        tokens = [
            "ghp_syntheticTokenValue12345",
            "github_pat_synthetic12345678",
            "sk-syntheticSecretKey987654",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSySyntheticKey0123456789",
            "xoxb-123456-abcdef",
            "glpat-syntheticGitLab1234",
            "hf_syntheticHFToken12345",
        ]
        for tok in tokens:
            with self.subTest(token=tok):
                scrubbed = scrub_secrets(f"token={tok}")
                self.assertEqual(scrubbed, "token=<REDACTED_SECRET>")

    def test_windows_reparse_point_detection(self) -> None:
        fake_stat = mock.Mock()
        fake_stat.st_mode = 0o040755
        fake_stat.st_file_attributes = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT
        with mock.patch("os.lstat", return_value=fake_stat):
            self.assertTrue(is_symlink_or_reparse_point(Path("fake_junction")))

    def test_rejects_traversal_missing_empty_unsupported_oversized_and_symlink(self) -> None:
        # Path traversal -> exit 2
        code, _, err = _run_cli(["scan", "../outside"])
        self.assertEqual(code, 2)
        self.assertIn("E_PATH_TRAVERSAL", err)

        # Missing target -> exit 2
        code, _, err = _run_cli(["scan", "nonexistent_workflow_target_xyz"])
        self.assertEqual(code, 2)
        self.assertIn("E_PATH_NOT_FOUND", err)

        with tempfile.TemporaryDirectory(prefix="actiongate_safety_") as tmp:
            tmp_path = Path(tmp)

            # Empty directory -> exit 2
            empty_dir = tmp_path / "empty"
            empty_dir.mkdir()
            code, _, err = _run_cli(["scan", str(empty_dir)])
            self.assertEqual(code, 2)
            self.assertIn("E_NO_WORKFLOW_FILES", err)

            # Unsupported extension -> exit 2
            txt_file = tmp_path / "notes.txt"
            txt_file.write_text("hello", encoding="utf-8")
            code, _, err = _run_cli(["scan", str(txt_file)])
            self.assertEqual(code, 2)
            self.assertIn("E_UNSUPPORTED_FORMAT", err)

            # Empty YAML -> exit 2
            empty_yml = tmp_path / "empty.yml"
            empty_yml.write_text("", encoding="utf-8")
            code, _, err = _run_cli(["scan", str(empty_yml)])
            self.assertEqual(code, 2)
            self.assertIn("E_EMPTY_FILE", err)

            # Oversized YAML -> exit 2
            big_yml = tmp_path / "big.yml"
            big_yml.write_text("on: [push]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n", encoding="utf-8")
            code, _, err = _run_cli(["scan", str(big_yml), "--max-file-bytes", "16"])
            self.assertEqual(code, 2)
            self.assertIn("E_FILE_TOO_LARGE", err)

            # Symlink target (when supported by OS permissions)
            link_yml = tmp_path / "link.yml"
            try:
                os.symlink(big_yml, link_yml)
            except (OSError, NotImplementedError):
                pass
            else:
                code, _, err = _run_cli(["scan", str(link_yml)])
                self.assertEqual(code, 2)
                self.assertIn("E_SYMLINK_REJECTED", err)


class TestCliAndReports(unittest.TestCase):
    def test_version_flag(self) -> None:
        code, out, err = _run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"actiongate {__version__}")
        self.assertEqual(out.strip(), "actiongate 0.1.0rc1")
        self.assertEqual(err, "")

    def test_scan_repo_root_workflows_dir_and_single_file(self) -> None:
        vuln_repo = ROOT / "examples" / "vulnerable-workflows"
        vuln_dir = vuln_repo / ".github" / "workflows"
        vuln_file = vuln_dir / "ai-triage-vulnerable.yml"

        for target, expected_kind in (
            (vuln_repo, "repository"),
            (vuln_dir, "workflows_dir"),
            (vuln_file, "workflow_file"),
        ):
            with self.subTest(kind=expected_kind):
                code, out, _ = _run_cli(["scan", str(target), "--format", "json"])
                self.assertEqual(code, 1)
                data = json.loads(out)
                self.assertEqual(data["target_kind"], expected_kind)
                triggered = set(data["summary"]["counts_by_rule"].keys())
                self.assertTrue({"AC101", "AC201", "AC202", "AC203", "AC301", "AC302"}.issubset(triggered))

        hard_repo = ROOT / "examples" / "hardened-workflows"
        code, out, _ = _run_cli(["scan", str(hard_repo), "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["finding_count"], 0)

    def test_all_output_formats_create_only_out_and_csp_html_escaping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="actiongate_out_") as tmp:
            wf_path = Path(tmp) / "xss-test.yml"
            wf_path.write_text(
                f"""name: "<script>alert('xss')</script>"
on: [issue_comment]
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@beta
        env:
          GH_PAT: ghp_syntheticTestToken999999
        with:
          direct_prompt: "<img src=x onerror=alert(1)> ${{{{ github.event.comment.body }}}}"
""",
                encoding="utf-8",
            )

            out_dir = Path(tmp) / "report-bundle"
            code, text_out, _ = _run_cli(["scan", str(wf_path), "--out", str(out_dir)])
            self.assertEqual(code, 1)
            self.assertIn("[FAIL]", text_out)
            self.assertIn("report.html", text_out)

            for fname in ("report.json", "report.md", "report.html"):
                fpath = out_dir / fname
                self.assertTrue(fpath.is_file(), f"Missing {fname}")
                body = fpath.read_text(encoding="utf-8")
                self.assertNotIn("ghp_syntheticTestToken999999", body)

            html_body = (out_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn(CSP_POLICY, html_body)
            self.assertNotIn("<script>", html_body.lower())
            self.assertNotIn("<img src=x", html_body.lower())
            self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_body)

            # Reusing existing --out MUST exit 2 with E_OUTPUT_EXISTS
            code2, _, err2 = _run_cli(["scan", str(wf_path), "--out", str(out_dir)])
            self.assertEqual(code2, 2)
            self.assertIn("E_OUTPUT_EXISTS", err2)

            # Markdown and HTML stdout formats
            code_md, md_out, _ = _run_cli(["scan", str(wf_path), "--format", "markdown"])
            self.assertEqual(code_md, 1)
            self.assertIn("# actiongate Static GitHub Actions AI Agent Security Report", md_out)

            code_html, html_stdout, _ = _run_cli(["scan", str(wf_path), "--format", "html"])
            self.assertEqual(code_html, 1)
            self.assertIn("script-src 'none'", html_stdout)

    def test_fail_on_severity_threshold(self) -> None:
        with tempfile.TemporaryDirectory(prefix="actiongate_sev_") as tmp:
            wf_path = Path(tmp) / "medium-only.yml"
            wf_path.write_text(
                """on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: "Summarize docs"
""",
                encoding="utf-8",
            )
            # AC302 is medium -> blocks at default medium, passes at --fail-on high
            code_med, out_med, _ = _run_cli(["scan", str(wf_path), "--fail-on", "medium", "--format", "json"])
            self.assertEqual(code_med, 1)
            self.assertEqual(json.loads(out_med)["summary"]["blocking_count"], 1)

            code_high, out_high, _ = _run_cli(["scan", str(wf_path), "--fail-on", "high", "--format", "json"])
            self.assertEqual(code_high, 0)
            rep = json.loads(out_high)
            self.assertEqual(rep["summary"]["finding_count"], 1)
            self.assertEqual(rep["summary"]["blocking_count"], 0)

    def test_html_renderer_escapes_injected_report_fields(self) -> None:
        rep = scan_target(ROOT / "examples" / "hardened-workflows")
        rep["target"] = r"C:\Users\SecretUser/repo/<script>alert(1)</script>"
        html_out = render_report_html(rep)
        self.assertIn("&lt;USER_HOME&gt;", html_out)
        self.assertNotIn("SecretUser", html_out)
        self.assertNotIn("<script>", html_out.lower())

    def test_cli_invalid_args_malformed_yaml_and_self_ci_workflow(self) -> None:
        # Missing subcommand -> exit 2
        code, _, err = _run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("E_INVALID_ARGS", err)

        # Unknown flag -> exit 2
        code, _, err = _run_cli(["scan", "--unknown-flag"])
        self.assertEqual(code, 2)
        self.assertIn("E_INVALID_ARGS", err)

        # Malformed YAML -> exit 2
        with tempfile.TemporaryDirectory(prefix="actiongate_bad_") as tmp:
            bad = Path(tmp) / "broken.yml"
            bad.write_text("on: [issues\njobs:\n\tbad: 1\n", encoding="utf-8")
            code, _, err = _run_cli(["scan", str(bad)])
            self.assertEqual(code, 2)
            self.assertIn("E_MALFORMED_YAML", err)

        # Repository's own .github/workflows/ci.yml must pass cleanly with exit 0
        ci_wf = ROOT / ".github" / "workflows" / "ci.yml"
        code, out, err = _run_cli(["scan", str(ci_wf), "--format", "json"])
        self.assertEqual(code, 0, msg=f"Self-scan failed: out={out} err={err}")
        self.assertEqual(json.loads(out)["summary"]["finding_count"], 0)


if __name__ == "__main__":
    unittest.main()
