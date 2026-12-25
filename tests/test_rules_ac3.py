"""Unit tests for AC3xx (pull_request_target checkout, AI action pinning, and hidden Unicode spoofing)."""

from __future__ import annotations

import unittest

from actiongate.rules import evaluate_workflow
from actiongate.yaml_parser import parse_workflow

PINNED_SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


def _eval_findings(yaml_text: str, fail_on: str = "medium"):
    wf = parse_workflow(yaml_text, rel_path=".github/workflows/test.yml", sha256="0" * 64, size_bytes=len(yaml_text))
    findings, _ = evaluate_workflow(wf, fail_on=fail_on)
    return findings


class TestAC3xxSupplyChainRules(unittest.TestCase):
    def test_ac301_pull_request_target_head_checkout_with_scripts_or_agent(self) -> None:
        yaml_head_sha = """
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"""
        self.assertEqual([f.rule_id for f in _eval_findings(yaml_head_sha)], ["AC301"])

        yaml_head_ref = f"""
on: [pull_request_target]
permissions:
  contents: read
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{PINNED_SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.ref }}}}
      - uses: anthropics/claude-code-action@{PINNED_SHA}
        with:
          prompt: "Check repo"
"""
        self.assertEqual([f.rule_id for f in _eval_findings(yaml_head_ref)], ["AC301"])

        # Safe: standard pull_request trigger (not pull_request_target) or default base checkout
        yaml_safe_pr = """
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"""
        self.assertEqual(_eval_findings(yaml_safe_pr), [])

        yaml_safe_base = """
on: [pull_request_target]
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "checking base only"
"""
        self.assertEqual(_eval_findings(yaml_safe_base), [])

    def test_ac302_floating_ai_action_refs_vs_sha_pinned(self) -> None:
        for ref in ("main", "master", "v1", "v1.2.3", "beta"):
            yaml_floating = f"""
on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@{ref}
        with:
          prompt: "Audit"
"""
            with self.subTest(ref=ref):
                findings = _eval_findings(yaml_floating)
                self.assertEqual([f.rule_id for f in findings], ["AC302"])
                self.assertEqual(findings[0].severity, "medium")

        # Pinned 40-char SHA -> clean
        yaml_pinned = f"""
on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  agent:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/run-gemini-cli@{PINNED_SHA}
        with:
          prompt: "Audit"
      - uses: ./local-agent-action
        with:
          prompt: "Local"
"""
        self.assertEqual(_eval_findings(yaml_pinned), [])

    def test_ac303_hidden_bidi_zero_width_and_unicode_tag_spoofing(self) -> None:
        # BiDi Right-to-Left Override (U+202E), Zero Width Space (U+200B), Unicode Tag (U+E0041)
        yaml_spoofed = (
            "on: [workflow_dispatch]\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  clean:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Safe step # hidden \u202e override\n"
            "        run: echo 'hello\u200bworld'\n"
            "      - name: Tag smuggle \U000e0041\n"
            "        run: echo ok\n"
        )
        findings = _eval_findings(yaml_spoofed)
        self.assertEqual([f.rule_id for f in findings], ["AC303", "AC303", "AC303"])
        # Snippets MUST escape invisible chars so BiDi cannot spoof rendered reports
        self.assertIn("\\u202E", findings[0].snippet)
        self.assertNotIn("\u202e", findings[0].snippet)
        self.assertIn("\\u200B", findings[1].snippet)
        self.assertIn("\\U000E0041", findings[2].snippet)


if __name__ == "__main__":
    unittest.main()
