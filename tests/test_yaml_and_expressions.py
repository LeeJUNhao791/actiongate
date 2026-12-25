"""Tests for pure-stdlib GitHub Actions YAML parser and `${{ ... }}` expression analyzer."""

from __future__ import annotations

import unittest

from actiongate.errors import UnableError
from actiongate.expressions import (
    extract_expressions,
    find_env_references,
    find_secret_references,
    find_untrusted_contexts,
    has_author_association_gate,
)
from actiongate.yaml_parser import parse_workflow, parse_yaml_ast


class TestYamlParser(unittest.TestCase):
    def test_parses_complex_github_actions_yaml_constructs(self) -> None:
        raw = """---
name: "Complex # not comment"
on:
  issues:
    types:
    - opened
    - edited
  pull_request_target:
    types: [opened, synchronize]

permissions: { contents: read, issues: write }

env:
  EMPTY_SINGLE: ''
  ESCAPED_SINGLE: 'it''s fine # still literal'

jobs:
  triage:
    runs-on: ubuntu-latest
    if: >-
      github.event.issue.author_association == 'OWNER' ||
      github.event.issue.author_association == 'MEMBER'
    steps:
      - name: Run block script
        id: prep
        run: |
          # shell comment with	tab allowed inside block scalar
          echo "ok"
      - uses: anthropics/claude-code-action@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2 # pinned
        with:
          direct_prompt: |-
            Line 1
            Line 2
"""
        wf = parse_workflow(raw, rel_path="wf.yml", sha256="0" * 64, size_bytes=len(raw))
        self.assertEqual(wf.name, "Complex # not comment")
        self.assertEqual([t.event_name for t in wf.triggers], ["issues", "pull_request_target"])
        self.assertEqual(wf.triggers[0].types, ("opened", "edited"))
        self.assertEqual(wf.triggers[1].types, ("opened", "synchronize"))
        self.assertEqual(wf.top_permissions_mode, "mapping")
        self.assertEqual(wf.top_permissions_map["contents"][0], "read")
        self.assertEqual(wf.top_permissions_map["issues"][0], "write")
        self.assertEqual(wf.top_env["EMPTY_SINGLE"][0], "")
        self.assertEqual(wf.top_env["ESCAPED_SINGLE"][0], "it's fine # still literal")
        self.assertEqual(len(wf.jobs), 1)
        job = wf.jobs[0]
        self.assertEqual(job.job_id, "triage")
        self.assertTrue(has_author_association_gate(job.if_expr, None))
        self.assertEqual(len(job.steps), 2)
        self.assertEqual(job.steps[0].step_id, "prep")
        self.assertIn("# shell comment", job.steps[0].run or "")
        self.assertEqual(
            job.steps[1].uses,
            "anthropics/claude-code-action@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        )
        self.assertEqual(job.steps[1].with_map["direct_prompt"][0], "Line 1\nLine 2")

    def test_parses_multiline_flow_sequence_and_scalar_trigger(self) -> None:
        raw = """
on: [
  issues,
  issue_comment
]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""
        wf = parse_workflow(raw, rel_path="flow.yml", sha256="0" * 64, size_bytes=len(raw))
        self.assertEqual([t.event_name for t in wf.triggers], ["issues", "issue_comment"])

        raw_scalar = "on: pull_request_target\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n"
        wf2 = parse_workflow(raw_scalar, rel_path="scalar.yml", sha256="0" * 64, size_bytes=len(raw_scalar))
        self.assertEqual([t.event_name for t in wf2.triggers], ["pull_request_target"])

    def test_rejects_malformed_yaml_fail_closed(self) -> None:
        bad_cases = [
            "on: issues\n\tjobs:\n  a: 1\n",  # tab indentation
            "on: [issues, pull_request_target\njobs: {}\n",  # unclosed flow sequence
            "on: { issues: {}\njobs: {}\n",  # unclosed flow map
            "name: 'unclosed string\non: issues\njobs: {}\n",  # unclosed quote
            "- item1\n- item2\n",  # non-mapping root
            "foo: bar\nbaz: 1\n",  # missing on: and jobs:
            "on: issues\njobs: not-a-map\n",  # non-mapping jobs
            "on: issues\njobs:\n  a:\n    steps: not-a-list\n",  # non-list steps
        ]
        for idx, sample in enumerate(bad_cases):
            with self.subTest(case=idx):
                with self.assertRaises(UnableError) as ctx:
                    parse_workflow(sample, rel_path=f"bad_{idx}.yml", sha256="0" * 64, size_bytes=len(sample))
                self.assertEqual(ctx.exception.code, "E_MALFORMED_YAML")
                self.assertEqual(ctx.exception.exit_code, 2)

    def test_rejects_empty_document(self) -> None:
        with self.assertRaises(UnableError) as ctx:
            parse_yaml_ast("   \n# only comments\n", rel_path="empty.yml")
        self.assertEqual(ctx.exception.code, "E_MALFORMED_YAML")


class TestExpressionAnalyzer(unittest.TestCase):
    def test_extracts_dotted_and_bracketed_contexts_secrets_and_env(self) -> None:
        text = (
            "Title: ${{ github.event.issue.title }}\n"
            "Body: ${{ github.event['comment']['body'] }}\n"
            "Commit: ${{ github.event.commits[0].message }}\n"
            "Sec: ${{ secrets.NPM_TOKEN }} ${{ secrets['AWS_SECRET_ACCESS_KEY'] }}\n"
            "Env: ${{ env.ISSUE_BODY }} $PR_TITLE ${COMMENT_TEXT}\n"
        )
        exprs = extract_expressions(text)
        self.assertGreaterEqual(len(exprs), 5)

        untrusted = [c for c, _ in find_untrusted_contexts(text)]
        self.assertIn("github.event.issue.title", untrusted)
        self.assertIn("github.event.comment.body", untrusted)
        self.assertIn("github.event.commits.*.message", untrusted)

        secrets = [s for s, _ in find_secret_references(text)]
        self.assertEqual(secrets, ["NPM_TOKEN", "AWS_SECRET_ACCESS_KEY"])

        envs = [e for e, _ in find_env_references(text)]
        self.assertIn("ISSUE_BODY", envs)
        self.assertIn("PR_TITLE", envs)
        self.assertIn("COMMENT_TEXT", envs)

    def test_author_association_gate_strict_allowlist_and_bypass_rejection(self) -> None:
        # Valid strict gates
        self.assertTrue(
            has_author_association_gate(
                "contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.comment.author_association)",
                None,
            )
        )
        self.assertTrue(
            has_author_association_gate(
                "github.event.issue.author_association == 'OWNER' || github.event.issue.author_association == 'MEMBER'",
                None,
            )
        )
        self.assertTrue(
            has_author_association_gate(
                None,
                "${{ github.event_name == 'issue_comment' && github.event.comment.author_association == 'COLLABORATOR' }}",
            )
        )

        # Invalid / weak / bypassable gates MUST fail closed (return False)
        self.assertFalse(has_author_association_gate(None, None))
        self.assertFalse(
            has_author_association_gate(
                "github.event.comment.author_association != 'NONE'",
                None,
            )
        )
        self.assertFalse(
            has_author_association_gate(
                "contains(fromJSON('[\"OWNER\", \"CONTRIBUTOR\"]'), github.event.comment.author_association)",
                None,
            )
        )
        self.assertFalse(
            has_author_association_gate(
                "github.event.comment.author_association == 'OWNER' || github.event_name == 'issues'",
                None,
            )
        )
        self.assertFalse(
            has_author_association_gate(
                "!(github.event.comment.author_association == 'OWNER')",
                None,
            )
        )


if __name__ == "__main__":
    unittest.main()
