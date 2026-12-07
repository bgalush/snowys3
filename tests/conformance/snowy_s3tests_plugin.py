"""Pytest plugin adapting Ceph s3-tests bucket teardown for SnowyS3.

Ceph s3-tests' default ``nuke_bucket`` unconditionally sends
``BypassGovernanceRetention=True`` on every ``delete_objects`` call and does
not abort active multipart uploads or clear Object Lock legal holds before
``delete_bucket``.

SnowyS3 implements ``ListObjectVersions`` (``GET /{bucket}?versions``) across
all storage backends (``cas``, ``filetree``, ``memory``) and S3 Object Lock
(WORM retention and Legal Hold) on ``cas`` and ``memory``. This plugin replaces
``nuke_bucket`` with ``snowy_nuke_bucket``, which:

1. Aborts all active multipart uploads.
2. Paginates ``list_object_versions`` (collecting all ``Versions`` and
   ``DeleteMarkers`` with ``Key`` and ``VersionId``) and deletes them in
   1000-entry ``delete_objects`` batches without ``BypassGovernanceRetention``
   on the fast path (zero extra round-trips for non-locked or ``filetree``
   buckets). On ``AccessDenied`` errors:
   - Retries denied entries with ``BypassGovernanceRetention=True``.
   - Clears any active ``LegalHold: ON`` via ``put_object_legal_hold(...,
     LegalHold={"Status": "OFF"})`` and retries deletion.
   - Waits out short-lived ``COMPLIANCE`` retention windows (<= 60s, matching
     upstream ``s3-tests`` teardown) and retries deletion.
   Falls back to ``list_objects_v2`` only if ``NotImplemented`` is returned.
3. Calls ``delete_bucket``.
"""

from __future__ import annotations

import datetime
import importlib
import time
from typing import Any

from botocore.exceptions import ClientError

_DELETE_BATCH_SIZE = 1000
_MAX_COMPLIANCE_WAIT_SECONDS = 60.0
_COMPLIANCE_WAIT_BUFFER_SECONDS = 0.25


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", ""))


def _error_to_object(err: dict[str, Any]) -> dict[str, str]:
    item: dict[str, str] = {"Key": str(err["Key"])}
    version_id = err.get("VersionId")
    if version_id is not None and version_id != "":
        item["VersionId"] = str(version_id)
    return item


def _filter_delete_errors(resp: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        e
        for e in (resp.get("Errors") or [])
        if e.get("Code") not in ("NoSuchKey", "NoSuchVersion")
    ]


def _delete_objects_chunk(
    client: Any,
    bucket: str,
    chunk: list[dict[str, str]],
    *,
    bypass_governance: bool = False,
) -> list[dict[str, Any]]:
    kwargs: dict[str, Any] = {
        "Bucket": bucket,
        "Delete": {"Objects": chunk, "Quiet": True},
    }
    if bypass_governance:
        kwargs["BypassGovernanceRetention"] = True
    resp = client.delete_objects(**kwargs)
    return _filter_delete_errors(resp)


def _clear_legal_holds(
    client: Any, bucket: str, objects: list[dict[str, str]]
) -> bool:
    cleared_any = False
    for obj in objects:
        obj_kwargs: dict[str, Any] = {"Bucket": bucket, "Key": obj["Key"]}
        version_id = obj.get("VersionId")
        if version_id:
            obj_kwargs["VersionId"] = version_id
        try:
            hold_resp = client.get_object_legal_hold(**obj_kwargs)
        except ClientError:
            continue
        status = (hold_resp.get("LegalHold") or {}).get("Status")
        if status != "ON":
            continue
        try:
            client.put_object_legal_hold(
                **obj_kwargs, LegalHold={"Status": "OFF"}
            )
            cleared_any = True
        except ClientError as exc:
            if _error_code(exc) not in ("NoSuchKey", "NoSuchVersion"):
                raise
    return cleared_any


def _max_active_retain_until(
    client: Any, bucket: str, objects: list[dict[str, str]]
) -> datetime.datetime | None:
    max_retain_date: datetime.datetime | None = None
    for obj in objects:
        obj_kwargs: dict[str, Any] = {"Bucket": bucket, "Key": obj["Key"]}
        version_id = obj.get("VersionId")
        if version_id:
            obj_kwargs["VersionId"] = version_id
        try:
            ret_resp = client.get_object_retention(**obj_kwargs)
        except ClientError:
            continue
        retain_date = (ret_resp.get("Retention") or {}).get("RetainUntilDate")
        if not isinstance(retain_date, datetime.datetime):
            continue
        if retain_date.tzinfo is None:
            retain_date = retain_date.replace(tzinfo=datetime.timezone.utc)
        if max_retain_date is None or retain_date > max_retain_date:
            max_retain_date = retain_date
    return max_retain_date


def _delete_batch(client: Any, bucket: str, objects: list[dict[str, str]]) -> None:
    for start in range(0, len(objects), _DELETE_BATCH_SIZE):
        chunk = objects[start : start + _DELETE_BATCH_SIZE]
        errors = _delete_objects_chunk(client, bucket, chunk, bypass_governance=False)
        if not errors:
            continue

        denied = [e for e in errors if e.get("Code") == "AccessDenied"]
        other = [e for e in errors if e.get("Code") != "AccessDenied"]

        if denied:
            # 1. Retry AccessDenied entries with BypassGovernanceRetention=True.
            retry_objs = [_error_to_object(e) for e in denied]
            retry_errors = _delete_objects_chunk(
                client, bucket, retry_objs, bypass_governance=True
            )
            denied = [e for e in retry_errors if e.get("Code") == "AccessDenied"]
            other.extend(e for e in retry_errors if e.get("Code") != "AccessDenied")

        if denied:
            # 2. Clear any active LegalHold: ON and retry with governance bypass.
            retry_objs = [_error_to_object(e) for e in denied]
            if _clear_legal_holds(client, bucket, retry_objs):
                retry_errors = _delete_objects_chunk(
                    client, bucket, retry_objs, bypass_governance=True
                )
                denied = [
                    e for e in retry_errors if e.get("Code") == "AccessDenied"
                ]
                other.extend(
                    e for e in retry_errors if e.get("Code") != "AccessDenied"
                )

        if denied:
            # 3. Wait out short COMPLIANCE locks (<= 60s), matching upstream s3-tests.
            retry_objs = [_error_to_object(e) for e in denied]
            max_retain_date = _max_active_retain_until(client, bucket, retry_objs)
            if max_retain_date is not None:
                now = datetime.datetime.now(datetime.timezone.utc)
                remaining = (max_retain_date - now).total_seconds()
                if remaining > _MAX_COMPLIANCE_WAIT_SECONDS:
                    raise RuntimeError(
                        f"snowy_nuke_bucket({bucket}) still has objects locked "
                        f"for {remaining:.1f} more seconds, not waiting for bucket cleanup"
                    )
                if remaining > 0:
                    time.sleep(remaining + _COMPLIANCE_WAIT_BUFFER_SECONDS)
                retry_errors = _delete_objects_chunk(
                    client, bucket, retry_objs, bypass_governance=True
                )
                denied = [
                    e for e in retry_errors if e.get("Code") == "AccessDenied"
                ]
                other.extend(
                    e for e in retry_errors if e.get("Code") != "AccessDenied"
                )

        remaining_errors = other + denied
        if remaining_errors:
            raise RuntimeError(
                f"snowy_nuke_bucket({bucket}) failed to delete objects: {remaining_errors}"
            )


def _delete_all_objects_v2(client: Any, bucket: str) -> None:
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "MaxKeys": _DELETE_BATCH_SIZE}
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
            _delete_batch(client, bucket, objects)

        if not listing.get("IsTruncated"):
            return
        token = listing.get("NextContinuationToken")
        if not token:
            return


def _delete_all_object_versions(client: Any, bucket: str) -> None:
    prev_sig: tuple[tuple[str, str], ...] | None = None
    while True:
        # Always re-list from the start after deleting a page instead of passing
        # NextKeyMarker/NextVersionIdMarker for already-deleted entries, which
        # can skip remaining versions when a single key spans >1,000 versions.
        try:
            listing = client.list_object_versions(
                Bucket=bucket, MaxKeys=_DELETE_BATCH_SIZE
            )
        except ClientError as exc:
            code = _error_code(exc)
            if code == "NoSuchBucket":
                return
            if code == "NotImplemented":
                _delete_all_objects_v2(client, bucket)
                return
            raise

        objects: list[dict[str, str]] = []
        for entry in (listing.get("Versions") or []) + (
            listing.get("DeleteMarkers") or []
        ):
            item: dict[str, str] = {"Key": entry["Key"]}
            version_id = entry.get("VersionId")
            if version_id is not None and version_id != "":
                item["VersionId"] = version_id
            objects.append(item)

        if not objects:
            return

        page_sig = tuple((o["Key"], o.get("VersionId", "")) for o in objects)
        if page_sig == prev_sig:
            raise RuntimeError(
                f"snowy_nuke_bucket({bucket}) made no progress deleting object versions"
            )
        prev_sig = page_sig

        _delete_batch(client, bucket, objects)

        if not listing.get("IsTruncated"):
            return


def _abort_all_multipart_uploads(client: Any, bucket: str) -> None:
    key_marker: str | None = None
    upload_id_marker: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket, "MaxUploads": _DELETE_BATCH_SIZE}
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


def snowy_nuke_bucket(client: Any, bucket: str) -> None:
    """Empty an S3 bucket (active multiparts, all object versions, delete markers) and delete it."""
    _abort_all_multipart_uploads(client, bucket)
    _delete_all_object_versions(client, bucket)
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
        mod.nuke_bucket = snowy_nuke_bucket
        patched = True
    if not patched:
        raise RuntimeError(
            "snowy_s3tests_plugin could not import s3tests.functional or "
            "s3tests_boto3.functional to patch nuke_bucket"
        )


def pytest_addoption(parser: Any) -> None:
    parser.addoption(
        "--snowy-deselect-exact",
        action="append",
        default=[],
        help="Deselect a test only when its nodeid matches exactly (no prefix matching).",
    )


def pytest_collection_modifyitems(config: Any, items: list[Any]) -> None:
    exact = set(config.getoption("--snowy-deselect-exact") or [])
    if not exact:
        return
    remaining: list[Any] = []
    deselected: list[Any] = []
    for item in items:
        base_nodeid = item.nodeid.split("[", 1)[0]
        if item.nodeid in exact or base_nodeid in exact:
            deselected.append(item)
        else:
            remaining.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = remaining


def pytest_configure(config: Any) -> None:
    _patch_s3tests_nuke()
