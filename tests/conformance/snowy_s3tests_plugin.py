"""Pytest plugin adapting Ceph s3-tests bucket teardown for unversioned S3 servers.

Ceph s3-tests' default ``nuke_bucket`` unconditionally calls ``list_object_versions``
(``GET /{bucket}?versions``) and ``delete_objects(..., BypassGovernanceRetention=True)``.
SnowyS3 v0.1.0 is unversioned and intentionally rejects ``?versions`` with
``501 NotImplemented`` per spec, so this plugin replaces ``nuke_bucket`` during
conformance runs to empty unversioned buckets via ``list_objects_v2``,
``delete_objects``, ``list_multipart_uploads``/``abort_multipart_upload``, and
``delete_bucket``.
"""

from __future__ import annotations

import importlib
from typing import Any

from botocore.exceptions import ClientError


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


def _delete_all_objects(client: Any, bucket: str) -> None:
    batch_size = 1000
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "MaxKeys": batch_size}
        if token:
            kwargs["ContinuationToken"] = token
        try:
            listing = client.list_objects_v2(**kwargs)
        except ClientError as exc:
            if _error_code(exc) == "NoSuchBucket":
                return
            raise

        contents = listing.get("Contents") or []
        if contents:
            objects = [{"Key": obj["Key"]} for obj in contents]
            resp = client.delete_objects(
                Bucket=bucket,
                Delete={"Objects": objects, "Quiet": True},
            )
            errors = [
                e for e in (resp.get("Errors") or []) if e.get("Code") != "NoSuchKey"
            ]
            if errors:
                raise RuntimeError(
                    f"nuke_bucket({bucket}) failed to delete objects: {errors}"
                )

        if not listing.get("IsTruncated"):
            return
        token = listing.get("NextContinuationToken")
        if not token:
            return


def _abort_all_multipart_uploads(client: Any, bucket: str) -> None:
    key_marker: str | None = None
    upload_id_marker: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "MaxUploads": 1000}
        if key_marker:
            kwargs["KeyMarker"] = key_marker
        if upload_id_marker:
            kwargs["UploadIdMarker"] = upload_id_marker
        try:
            listing = client.list_multipart_uploads(**kwargs)
        except ClientError as exc:
            if _error_code(exc) == "NoSuchBucket":
                return
            raise

        uploads = listing.get("Uploads") or []
        for upload in uploads:
            try:
                client.abort_multipart_upload(
                    Bucket=bucket,
                    Key=upload["Key"],
                    UploadId=upload["UploadId"],
                )
            except ClientError as exc:
                if _error_code(exc) not in ("NoSuchUpload", "NoSuchBucket"):
                    raise

        if not listing.get("IsTruncated"):
            return
        key_marker = listing.get("NextKeyMarker")
        upload_id_marker = listing.get("NextUploadIdMarker")
        if not key_marker and not upload_id_marker:
            return


def nuke_unversioned_bucket(client: Any, bucket: str) -> None:
    """Empty an unversioned S3 bucket (objects + active multipart uploads) and delete it."""
    _abort_all_multipart_uploads(client, bucket)
    _delete_all_objects(client, bucket)
    try:
        client.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if _error_code(exc) != "NoSuchBucket":
            raise


def _patch_s3tests_nuke() -> None:
    patched = False
    for mod_name in ("s3tests.functional", "s3tests_boto3.functional"):
        try:
            mod = importlib.import_module(mod_name)
        except ModuleNotFoundError:
            continue
        mod.nuke_bucket = nuke_unversioned_bucket
        patched = True
    if not patched:
        raise RuntimeError(
            "snowy_s3tests_plugin could not import s3tests.functional or "
            "s3tests_boto3.functional to patch nuke_bucket"
        )


def pytest_configure(config: Any) -> None:
    _patch_s3tests_nuke()
