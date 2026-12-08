"""Unit tests for tests/conformance/snowy_s3tests_plugin.py."""

from __future__ import annotations

import datetime
import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

try:
    from botocore.exceptions import ClientError
except ModuleNotFoundError:
    # Allow running unit tests with stdlib python3 when botocore is not installed.
    _botocore = types.ModuleType("botocore")
    _botocore_exc = types.ModuleType("botocore.exceptions")

    class ClientError(Exception):  # type: ignore[no-redef]
        def __init__(self, error_response: dict, operation_name: str) -> None:
            super().__init__(str(error_response))
            self.response = error_response
            self.operation_name = operation_name

    _botocore_exc.ClientError = ClientError  # type: ignore[attr-defined]
    _botocore.exceptions = _botocore_exc  # type: ignore[attr-defined]
    sys.modules["botocore"] = _botocore
    sys.modules["botocore.exceptions"] = _botocore_exc

import snowy_s3tests_plugin as plugin  # noqa: E402


def _client_error(code: str, operation: str = "TestOp") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, operation)


class _FakeS3Client:
    def __init__(self) -> None:
        self.uploads: list[dict[str, str]] = []
        self.versions: list[dict[str, str]] = []
        self.delete_markers: list[dict[str, str]] = []
        self.governance_locked: set[tuple[str, str]] = set()
        self.compliance_until: dict[tuple[str, str], datetime.datetime] = {}
        self.legal_holds: dict[tuple[str, str], str] = {}
        self.calls: list[tuple[str, dict]] = []
        self.list_versions_not_implemented = False
        self.fail_delete_code: str | None = None
        self.bucket_deleted = False

    def list_multipart_uploads(self, **kwargs):
        self.calls.append(("list_multipart_uploads", kwargs))
        return {"Uploads": list(self.uploads), "IsTruncated": False}

    def abort_multipart_upload(self, **kwargs):
        self.calls.append(("abort_multipart_upload", kwargs))
        self.uploads = [
            u
            for u in self.uploads
            if not (u["Key"] == kwargs["Key"] and u["UploadId"] == kwargs["UploadId"])
        ]
        return {}

    def list_object_versions(self, **kwargs):
        self.calls.append(("list_object_versions", kwargs))
        if self.list_versions_not_implemented:
            raise _client_error("NotImplemented", "ListObjectVersions")
        return {
            "Versions": list(self.versions),
            "DeleteMarkers": list(self.delete_markers),
            "IsTruncated": False,
        }

    def list_objects_v2(self, **kwargs):
        self.calls.append(("list_objects_v2", kwargs))
        return {
            "Contents": [{"Key": v["Key"]} for v in self.versions],
            "IsTruncated": False,
        }

    def get_object_legal_hold(self, **kwargs):
        self.calls.append(("get_object_legal_hold", kwargs))
        ident = (kwargs["Key"], kwargs.get("VersionId", ""))
        status = self.legal_holds.get(ident)
        if status is None:
            raise _client_error("NoSuchObjectLockConfiguration", "GetObjectLegalHold")
        return {"LegalHold": {"Status": status}}

    def put_object_legal_hold(self, **kwargs):
        self.calls.append(("put_object_legal_hold", kwargs))
        ident = (kwargs["Key"], kwargs.get("VersionId", ""))
        self.legal_holds[ident] = kwargs["LegalHold"]["Status"]
        return {}

    def get_object_retention(self, **kwargs):
        self.calls.append(("get_object_retention", kwargs))
        ident = (kwargs["Key"], kwargs.get("VersionId", ""))
        until = self.compliance_until.get(ident)
        if until is None:
            raise _client_error("NoSuchObjectLockConfiguration", "GetObjectRetention")
        return {"Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": until}}

    def delete_objects(self, **kwargs):
        self.calls.append(("delete_objects", kwargs))
        bypass = bool(kwargs.get("BypassGovernanceRetention", False))
        errors: list[dict[str, str]] = []
        now = datetime.datetime.now(datetime.timezone.utc)
        for obj in kwargs["Delete"]["Objects"]:
            key = obj["Key"]
            vid = obj.get("VersionId", "")
            ident = (key, vid)
            if self.fail_delete_code:
                err = {"Key": key, "Code": self.fail_delete_code}
                if vid:
                    err["VersionId"] = vid
                errors.append(err)
                continue
            blocked = False
            if self.legal_holds.get(ident) == "ON":
                blocked = True
            if ident in self.governance_locked and not bypass:
                blocked = True
            until = self.compliance_until.get(ident)
            if until is not None and until > now:
                blocked = True
            if blocked:
                err = {"Key": key, "Code": "AccessDenied"}
                if vid:
                    err["VersionId"] = vid
                errors.append(err)
                continue
            self.versions = [
                v
                for v in self.versions
                if not (v["Key"] == key and v.get("VersionId", "") == vid)
            ]
            self.delete_markers = [
                m
                for m in self.delete_markers
                if not (m["Key"] == key and m.get("VersionId", "") == vid)
            ]
        return {"Errors": errors} if errors else {}

    def delete_bucket(self, **kwargs):
        self.calls.append(("delete_bucket", kwargs))
        if self.versions or self.delete_markers:
            raise _client_error("BucketNotEmpty", "DeleteBucket")
        self.bucket_deleted = True
        return {}


class SnowyNukeBucketTests(unittest.TestCase):
    def test_unlocked_bucket_fast_path_zero_extra_roundtrips(self) -> None:
        client = _FakeS3Client()
        client.uploads = [{"Key": "mp", "UploadId": "u1"}]
        client.versions = [{"Key": "a", "VersionId": "v1"}]
        client.delete_markers = [{"Key": "b", "VersionId": "m1"}]

        plugin.snowy_nuke_bucket(client, "plain-bucket")

        self.assertTrue(client.bucket_deleted)
        op_names = [name for name, _ in client.calls]
        self.assertNotIn("get_object_legal_hold", op_names)
        self.assertNotIn("put_object_legal_hold", op_names)
        self.assertNotIn("get_object_retention", op_names)
        delete_calls = [kw for name, kw in client.calls if name == "delete_objects"]
        self.assertEqual(len(delete_calls), 1)
        self.assertNotIn("BypassGovernanceRetention", delete_calls[0])

    def test_governance_retention_retries_with_bypass(self) -> None:
        client = _FakeS3Client()
        client.versions = [
            {"Key": "plain", "VersionId": "v1"},
            {"Key": "gov", "VersionId": "v2"},
        ]
        client.governance_locked.add(("gov", "v2"))

        plugin.snowy_nuke_bucket(client, "gov-bucket")

        self.assertTrue(client.bucket_deleted)
        delete_calls = [kw for name, kw in client.calls if name == "delete_objects"]
        self.assertEqual(len(delete_calls), 2)
        self.assertNotIn("BypassGovernanceRetention", delete_calls[0])
        self.assertTrue(delete_calls[1].get("BypassGovernanceRetention"))
        self.assertEqual(
            delete_calls[1]["Delete"]["Objects"],
            [{"Key": "gov", "VersionId": "v2"}],
        )
        op_names = [name for name, _ in client.calls]
        self.assertNotIn("get_object_legal_hold", op_names)
        self.assertNotIn("put_object_legal_hold", op_names)

    def test_legal_hold_and_governance_cleared_and_deleted(self) -> None:
        client = _FakeS3Client()
        client.versions = [{"Key": "held", "VersionId": "v1"}]
        client.governance_locked.add(("held", "v1"))
        client.legal_holds[("held", "v1")] = "ON"

        plugin.snowy_nuke_bucket(client, "hold-bucket")

        self.assertTrue(client.bucket_deleted)
        self.assertEqual(client.legal_holds[("held", "v1")], "OFF")
        put_calls = [
            kw for name, kw in client.calls if name == "put_object_legal_hold"
        ]
        self.assertEqual(len(put_calls), 1)
        self.assertEqual(put_calls[0]["LegalHold"], {"Status": "OFF"})

    def test_short_compliance_lock_waits_and_deletes(self) -> None:
        client = _FakeS3Client()
        client.versions = [{"Key": "comp", "VersionId": "v1"}]
        soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            seconds=2
        )
        client.compliance_until[("comp", "v1")] = soon

        def _fake_sleep(seconds: float) -> None:
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 5)
            # Simulate time passing past RetainUntilDate.
            client.compliance_until[("comp", "v1")] = datetime.datetime.now(
                datetime.timezone.utc
            ) - datetime.timedelta(seconds=1)

        with mock.patch.object(plugin.time, "sleep", side_effect=_fake_sleep) as sleep:
            plugin.snowy_nuke_bucket(client, "comp-bucket")

        self.assertEqual(sleep.call_count, 1)
        self.assertTrue(client.bucket_deleted)

    def test_long_compliance_lock_raises_without_sleeping(self) -> None:
        client = _FakeS3Client()
        client.versions = [{"Key": "long", "VersionId": "v1"}]
        far_future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            days=30
        )
        client.compliance_until[("long", "v1")] = far_future

        with mock.patch.object(plugin.time, "sleep") as sleep:
            with self.assertRaises(RuntimeError) as ctx:
                plugin.snowy_nuke_bucket(client, "long-bucket")

        sleep.assert_not_called()
        self.assertIn("not waiting for bucket cleanup", str(ctx.exception))

    def test_non_access_denied_error_raises_immediately(self) -> None:
        client = _FakeS3Client()
        client.versions = [{"Key": "err", "VersionId": "v1"}]
        client.fail_delete_code = "InternalError"

        with self.assertRaises(RuntimeError):
            plugin.snowy_nuke_bucket(client, "err-bucket")

        delete_calls = [kw for name, kw in client.calls if name == "delete_objects"]
        self.assertEqual(len(delete_calls), 1)
        self.assertNotIn("BypassGovernanceRetention", delete_calls[0])

    def test_list_versions_not_implemented_falls_back_to_v2(self) -> None:
        client = _FakeS3Client()
        client.list_versions_not_implemented = True
        client.versions = [{"Key": "filetree-obj"}]

        plugin.snowy_nuke_bucket(client, "ft-bucket")

        self.assertTrue(client.bucket_deleted)
        op_names = [name for name, _ in client.calls]
        self.assertIn("list_objects_v2", op_names)

    def test_deselect_exact_parameterized_nodeid_preserves_siblings(self) -> None:
        items = [
            types.SimpleNamespace(
                nodeid="s3tests/functional/test_s3.py::test_copy_part_enc[sse-s3-sse-s3-STANDARD-STANDARD-8388608]"
            ),
            types.SimpleNamespace(
                nodeid="s3tests/functional/test_s3.py::test_copy_part_enc[sse-s3-sse-c-STANDARD-STANDARD-8388608]"
            ),
            types.SimpleNamespace(
                nodeid="s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-s3-STANDARD-STANDARD-8388608]"
            ),
            types.SimpleNamespace(
                nodeid="s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-c-STANDARD-STANDARD-8388608]"
            ),
        ]
        deselected_calls: list[list[str]] = []
        config = types.SimpleNamespace(
            getoption=lambda name: [
                "s3tests/functional/test_s3.py::test_copy_part_enc[sse-s3-sse-c-STANDARD-STANDARD-8388608]",
                "s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-c-STANDARD-STANDARD-8388608]",
            ]
            if name == "--snowy-deselect-exact"
            else [],
            hook=types.SimpleNamespace(
                pytest_deselected=lambda items: deselected_calls.append(
                    [it.nodeid for it in items]
                )
            ),
        )

        plugin.pytest_collection_modifyitems(config, items)

        self.assertEqual(
            [it.nodeid for it in items],
            [
                "s3tests/functional/test_s3.py::test_copy_part_enc[sse-s3-sse-s3-STANDARD-STANDARD-8388608]",
                "s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-s3-STANDARD-STANDARD-8388608]",
            ],
        )
        self.assertEqual(
            deselected_calls,
            [
                [
                    "s3tests/functional/test_s3.py::test_copy_part_enc[sse-s3-sse-c-STANDARD-STANDARD-8388608]",
                    "s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-c-STANDARD-STANDARD-8388608]",
                ]
            ],
        )


if __name__ == "__main__":
    unittest.main()
