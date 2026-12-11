"""Unit tests for shared snowy_conformance helpers and ratchet validators."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from snowy_conformance.env import CONFORMANCE_DIR, ConformanceError, load_dotenv, redact_command
from snowy_conformance.suites.ceph_exclusions import (
    build_exclusion_expr,
    collect_exact_deselects,
    verify_junit_xml,
)
from snowy_conformance.suites.litestream import parse_max_txid, parse_sync_txid
from snowy_conformance.suites.tigris import check_ratchet


class DotEnvTests(unittest.TestCase):
    def test_load_dotenv_sets_missing_and_preserves_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "# comment\n"
                "export TEST_DOTENV_A='quoted-val'\n"
                'TEST_DOTENV_B="double-val"\n'
                "TEST_DOTENV_EXISTING=from-file\n",
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"TEST_DOTENV_EXISTING": "from-env"}, clear=False):
                os.environ.pop("TEST_DOTENV_A", None)
                os.environ.pop("TEST_DOTENV_B", None)
                load_dotenv(env_file)
                self.assertEqual(os.environ["TEST_DOTENV_A"], "quoted-val")
                self.assertEqual(os.environ["TEST_DOTENV_B"], "double-val")
                self.assertEqual(os.environ["TEST_DOTENV_EXISTING"], "from-env")

    def test_redact_command_masks_sensitive_flags(self) -> None:
        cmd = [
            "snowy",
            "--token",
            "snowy_tok_supersecret",
            "s3",
            "--secret-key=my-secret-key",
            "--password",
            "hunter2",
            "--api-key=sk-live-123",
            "ls",
            "s3://bucket",
        ]
        rendered = redact_command(cmd)
        for secret in ("snowy_tok_supersecret", "my-secret-key", "hunter2", "sk-live-123"):
            self.assertNotIn(secret, rendered)
        self.assertIn("--token <redacted>", rendered)
        self.assertIn("--secret-key=<redacted>", rendered)
        self.assertIn("--password <redacted>", rendered)
        self.assertIn("--api-key=<redacted>", rendered)
        self.assertIn("s3://bucket", rendered)


class LitestreamTXIDTests(unittest.TestCase):
    def test_parse_sync_and_max_txid_formats(self) -> None:
        self.assertEqual(parse_sync_txid('{"txid": "000000000000001a"}'), 0x1A)
        self.assertEqual(parse_sync_txid('{"TXID": 42}'), 42)
        self.assertEqual(parse_sync_txid(""), 0)
        ndjson = '{"max_txid": "0000000000000005"}\n{"MaxTXID": "00000000000000ff"}\n'
        self.assertEqual(parse_max_txid(ndjson), 0xFF)
        self.assertEqual(parse_max_txid('[{"max_txid": 7}, {"max_txid": 19}]'), 19)

    def test_txid_parsers_tolerate_malformed_output(self) -> None:
        self.assertEqual(parse_sync_txid("not-json"), 0)
        self.assertEqual(parse_sync_txid('{"txid": "not-hex"}'), 0)
        self.assertEqual(parse_sync_txid('{"txid": true}'), 0)
        self.assertEqual(parse_max_txid('not-json\n{"max_txid": "0a"}\n'), 0x0A)
        self.assertEqual(parse_max_txid("garbage only"), 0)


class TigrisRatchetTests(unittest.TestCase):
    def test_check_ratchet_passes_and_catches_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            passlist = Path(tmp) / "passlist.txt"
            passlist.write_text("# comment\nPutObject\nGetObject\n", encoding="utf-8")

            ok_results = Path(tmp) / "ok.json"
            ok_results.write_text(
                json.dumps(
                    {
                        "providers": [
                            {
                                "name": "snowy",
                                "results": [
                                    {"operation": "PutObject", "status": "pass"},
                                    {"operation": "GetObject", "status": "pass"},
                                    {"operation": "HeadObject", "status": "pass"},
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            check_ratchet(ok_results, passlist)

            bad_results = Path(tmp) / "bad.json"
            bad_results.write_text(
                json.dumps(
                    {
                        "providers": [
                            {
                                "name": "snowy",
                                "results": [
                                    {"operation": "PutObject", "status": "pass"},
                                    {"operation": "GetObject", "status": "fail", "error": "boom"},
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConformanceError):
                check_ratchet(bad_results, passlist)


class CephExclusionsTests(unittest.TestCase):
    def test_committed_manifest_parses_for_cas_and_filetree(self) -> None:
        manifest = CONFORMANCE_DIR / "ceph_s3_tests_exclusions.txt"
        cas_expr = build_exclusion_expr(manifest, "cas")
        ft_expr = build_exclusion_expr(manifest, "filetree")
        self.assertTrue(cas_expr.startswith("not ("))
        self.assertIn(" or versioning or ", ft_expr)
        self.assertNotIn(" or versioning or ", cas_expr)

        ft_deselects = collect_exact_deselects(manifest, "s3tests/functional", "filetree")
        self.assertIn(
            "s3tests/functional/test_s3.py::test_bucket_list_delimiter_basic",
            ft_deselects,
        )

    def test_verify_junit_xml_enforces_floor_and_zero_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ok_xml = Path(tmp) / "ok.xml"
            ok_xml.write_text(
                '<testsuite tests="363" skipped="1" failures="0" errors="0" />',
                encoding="utf-8",
            )
            verify_junit_xml(ok_xml, "cas")

            low_xml = Path(tmp) / "low.xml"
            low_xml.write_text(
                '<testsuite tests="100" skipped="0" failures="0" errors="0" />',
                encoding="utf-8",
            )
            with self.assertRaises(ConformanceError):
                verify_junit_xml(low_xml, "cas")


if __name__ == "__main__":
    unittest.main()
