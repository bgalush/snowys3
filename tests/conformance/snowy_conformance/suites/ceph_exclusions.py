"""Ceph s3-tests exclusion manifest validation, sentinels, and JUnit floor checks."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from snowy_conformance.env import ConformanceError

TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/\-]+$")
EXACT_NODEID_RE = re.compile(r"^[A-Za-z0-9_.:/\[\]\-]+$")

BASE_SENTINELS: tuple[str, ...] = (
    "s3tests/functional/test_s3.py",
    "s3tests_boto3/functional/test_s3.py",
    "s3tests/functional/test_s3.py::test_bucket_listv2_basic",
    "s3tests/functional/test_s3.py::test_bucket_list_delimiter_prefix",
    "s3tests/functional/test_s3.py::test_object_head_not_exists",
    "s3tests/functional/test_s3.py::test_multipart_upload_etags",
    "s3tests/functional/test_s3.py::test_multipart_upload_contents",
    "s3tests/functional/test_s3.py::test_object_write_read_update_read_delete",
    "s3tests/functional/test_s3.py::test_object_set_get_metadata_none_to_good",
    "s3tests/functional/test_s3.py::test_object_write_cache_control",
    "s3tests/functional/test_s3.py::test_object_write_expires",
    "s3tests/functional/test_s3.py::test_presigned_url_expiration",
    "s3tests/functional/test_s3.py::test_set_cors",
    "s3tests/functional/test_s3.py::test_object_copy_same_bucket",
    "s3tests/functional/test_s3.py::test_object_copy_to_itself",
    "s3tests/functional/test_s3.py::test_bucket_delete_nonempty",
    "s3tests/functional/test_s3.py::test_bucket_create_exists_nonowner",
    "s3tests/functional/test_s3.py::test_object_read_range",
    "s3tests/functional/test_s3.py::test_bucket_create_naming_good_starts_alpha",
    "s3tests/functional/test_s3.py::test_put_object_if_match",
    "s3tests/functional/test_s3.py::test_get_object_ifnonematch_good",
    "s3tests/functional/test_s3.py::test_session_token_auth",
    "s3tests/functional/test_s3.py::test_object_accesses_allowed",
    "s3tests/functional/test_s3.py::test_evaluate_conditions",
    "s3tests/functional/test_s3.py::test_set_bucket_tagging",
    "s3tests/functional/test_s3.py::test_get_obj_tagging",
    "s3tests/functional/test_s3.py::test_get_obj_head_tagging",
    "s3tests/functional/test_s3.py::test_set_multipart_tagging",
    "s3tests/functional/test_s3.py::test_lifecycle_set",
    "s3tests/functional/test_s3.py::test_lifecycle_delete",
    "s3tests/functional/test_s3.py::test_lifecycle_set_filter",
    "s3tests/functional/test_s3.py::test_lifecycle_set_multipart",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_put",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_head",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_tags_head",
    "s3tests/functional/test_s3.py::test_lifecycle_expiration_header_and_tags_head",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_crc32",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_crc32c",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_sha1",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_sha256",
    "s3tests/functional/test_s3.py::test_multipart_use_cksum_helper_crc64nvme",
    "s3tests/functional/test_s3.py::test_get_object_attributes",
    "s3tests/functional/test_s3.py::test_get_multipart_object_attributes",
    "s3tests/functional/test_s3.py::test_get_single_multipart_object_attributes",
    "s3tests/functional/test_s3.py::test_get_checksum_object_attributes",
    "s3tests/functional/test_s3.py::test_get_multipart_checksum_object_attributes",
    "s3tests/functional/test_s3.py::test_get_paginated_multipart_object_attributes",
    "s3tests/functional/test_s3.py::test_list_buckets_paginated",
    "s3tests/functional/test_s3.py::test_object_content_encoding_aws_chunked",
    "s3tests/functional/test_s3.py::test_put_obj_with_tags",
    "s3tests/functional/test_s3.py::test_get_undefined_public_block",
    "s3tests/functional/test_s3.py::test_put_public_block",
    "s3tests/functional/test_s3.py::test_block_public_policy",
    "s3tests/functional/test_s3.py::test_block_public_restrict_public_buckets",
    "s3tests/functional/test_s3.py::test_put_get_delete_public_block",
    "s3tests/functional/test_s3.py::test_bucket_create_delete_bucket_ownership",
    "s3tests/functional/test_s3.py::test_multipart_upload",
    "s3tests/functional/test_s3.py::test_multipart_upload_small",
    "s3tests/functional/test_s3.py::test_multipart_reupload_checksum_and_etag",
)

VERSIONING_SENTINELS: tuple[str, ...] = (
    "s3tests/functional/test_s3.py::test_versioning_bucket_create_suspend",
    "s3tests/functional/test_s3.py::test_versioning_obj_create_read_remove",
    "s3tests/functional/test_s3.py::test_versioning_obj_create_read_remove_head",
    "s3tests/functional/test_s3.py::test_versioning_obj_create_versions_remove_all",
    "s3tests/functional/test_s3.py::test_versioning_multi_object_delete",
    "s3tests/functional/test_s3.py::test_delete_marker_versioned",
    "s3tests/functional/test_s3.py::test_object_copy_versioned_bucket",
    "s3tests/functional/test_s3.py::test_get_versioned_object_attributes",
)

OBJECT_LOCK_SENTINELS: tuple[str, ...] = (
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_lock",
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_lock_enable_after_create",
    "s3tests/functional/test_s3.py::test_object_lock_get_obj_lock",
    "s3tests/functional/test_s3.py::test_object_lock_suspend_versioning",
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_retention",
    "s3tests/functional/test_s3.py::test_object_lock_get_obj_retention",
    "s3tests/functional/test_s3.py::test_object_lock_put_obj_retention_shorten_period_bypass",
    "s3tests/functional/test_s3.py::test_object_lock_delete_object_with_retention",
    "s3tests/functional/test_s3.py::test_object_lock_multi_delete_object_with_retention",
    "s3tests/functional/test_s3.py::test_object_lock_put_legal_hold",
    "s3tests/functional/test_s3.py::test_object_lock_get_legal_hold",
    "s3tests/functional/test_s3.py::test_object_lock_delete_object_with_legal_hold_on",
    "s3tests/functional/test_s3.py::test_object_lock_uploading_obj",
)

ENCRYPTION_SENTINELS: tuple[str, ...] = (
    "s3tests/functional/test_s3.py::test_put_bucket_encryption_s3",
    "s3tests/functional/test_s3.py::test_get_bucket_encryption_s3",
    "s3tests/functional/test_s3.py::test_delete_bucket_encryption_s3",
    "s3tests/functional/test_s3.py::test_sse_s3_default_upload_1kb",
    "s3tests/functional/test_s3.py::test_sse_s3_default_method_head",
    "s3tests/functional/test_s3.py::test_sse_s3_default_multipart_upload",
    "s3tests/functional/test_s3.py::test_sse_s3_encrypted_upload_1mb",
    "s3tests/functional/test_s3.py::test_encrypted_transfer_1kb",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_method_head",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_present",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_multipart_upload",
    "s3tests/functional/test_s3.py::test_encryption_sse_c_unaligned_multipart_upload",
    "s3tests/functional/test_s3.py::test_get_sse_c_encrypted_object_attributes",
    "s3tests/functional/test_s3.py::test_put_obj_enc_conflict_c_s3",
    "s3tests/functional/test_s3.py::test_copy_enc[sse-s3-sse-c-STANDARD-STANDARD-1024]",
    "s3tests/functional/test_s3.py::test_copy_enc[sse-c-sse-c-STANDARD-STANDARD-1024]",
    "s3tests/functional/test_s3.py::test_copy_part_enc[sse-c-sse-s3-STANDARD-STANDARD-8388608]",
)

ALL_SENTINELS: tuple[str, ...] = (
    BASE_SENTINELS + VERSIONING_SENTINELS + OBJECT_LOCK_SENTINELS + ENCRYPTION_SENTINELS
)

FILETREE_EXCLUDED_TOKENS: tuple[str, ...] = (
    "versioning",
    "version_id",
    "versioned",
    "list_versions",
    "delete_marker",
    "current_object",
    "object_current",
    "object_lock",
    "legal_hold",
    "retention",
    "bypass_governance",
    "sse_",
    "ssec",
    "sse_c",
    "sse_s3",
    "encryption",
    "encrypted",
    "customer_key",
    "copy_enc",
    "copy_part_enc",
    "enc_conflict",
)

FILETREE_EXACT_DESELECTS: tuple[str, ...] = (
    "test_s3.py::test_bucket_list_delimiter_basic",
    "test_s3.py::test_bucket_listv2_delimiter_basic",
    "test_s3.py::test_bucket_list_delimiter_prefix_ends_with_delimiter",
    "test_s3.py::test_bucket_listv2_delimiter_prefix_ends_with_delimiter",
    "test_s3.py::test_bucket_list_delimiter_not_skip_special",
)

MIN_EXECUTED_FLOOR: dict[str, int] = {
    "cas": 362,
    "filetree": 240,
}


def _validate_pattern(path: Path, lineno: int, line: str, is_exact: bool) -> None:
    validator = EXACT_NODEID_RE if is_exact else TOKEN_RE
    if not validator.match(line):
        raise ConformanceError(f"Invalid exclusion pattern on line {lineno} of {path}: {line!r}")
    lowered = line.lower()
    for sentinel in ALL_SENTINELS:
        matched = (lowered == sentinel.lower()) if is_exact else (lowered in sentinel.lower())
        if matched:
            raise ConformanceError(
                f"Overly broad exclusion pattern on line {lineno} of {path}: "
                f"{line!r} matches supported nodeid {sentinel!r}"
            )


def build_exclusion_expr(exclusions_path: Path, backend: str) -> str:
    """Validate exclusion manifest against sentinels and return pytest `-k` expression."""
    patterns: list[str] = []
    seen: set[str] = set()

    for lineno, raw_line in enumerate(
        exclusions_path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        is_exact = "::" in line
        _validate_pattern(exclusions_path, lineno, line, is_exact)
        if line in seen:
            raise ConformanceError(
                f"Duplicate exclusion pattern on line {lineno} of {exclusions_path}: {line!r}"
            )
        seen.add(line)
        if not is_exact:
            patterns.append(line)

    if backend == "filetree":
        _append_filetree_tokens(patterns, seen)
    if not patterns:
        raise ConformanceError(f"Exclusion manifest {exclusions_path} contains no patterns")
    return "not (" + " or ".join(patterns) + ")"


def _append_filetree_tokens(patterns: list[str], seen: set[str]) -> None:
    for token in FILETREE_EXCLUDED_TOKENS:
        for sentinel in BASE_SENTINELS:
            if token.lower() in sentinel.lower():
                raise ConformanceError(
                    f"Filetree exclusion token {token!r} matches base sentinel {sentinel!r}"
                )
        if token not in seen:
            seen.add(token)
            patterns.append(token)


def collect_exact_deselects(exclusions_path: Path, test_target: str, backend: str) -> list[str]:
    """Collect exact pytest nodeids for `--snowy-deselect-exact`."""
    nodeids: list[str] = []
    for raw_line in exclusions_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "::" not in line:
            continue
        if line.startswith("s3tests/functional/"):
            line = f"{test_target}/{line.removeprefix('s3tests/functional/')}"
        nodeids.append(line)
    if backend == "filetree":
        nodeids.extend(f"{test_target}/{suffix}" for suffix in FILETREE_EXACT_DESELECTS)
    return nodeids


def verify_junit_xml(junit_path: Path, backend: str) -> None:
    """Verify Ceph s3-tests JUnit report passes with zero failures above the ratchet floor."""
    min_executed = MIN_EXECUTED_FLOOR.get(backend, 1)
    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ConformanceError(f"Failed to parse JUnit XML {junit_path}: {exc}") from exc

    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
    else:
        raise ConformanceError(f"Unexpected JUnit XML root element <{root.tag}> in {junit_path}")

    total = sum(int(s.attrib.get("tests", "0")) for s in suites)
    skipped = sum(int(s.attrib.get("skipped", "0")) for s in suites)
    failures = sum(int(s.attrib.get("failures", "0")) for s in suites)
    errors = sum(int(s.attrib.get("errors", "0")) for s in suites)
    executed = total - skipped

    if total <= 0 or executed <= 0:
        raise ConformanceError(
            f"Ceph s3-tests ({backend}) executed 0 tests (total={total}, skipped={skipped})"
        )
    if executed < min_executed:
        raise ConformanceError(
            f"Ceph s3-tests ({backend}) executed {executed} tests, below ratchet floor "
            f"{min_executed} (total={total}, skipped={skipped})"
        )
    if failures != 0 or errors != 0:
        raise ConformanceError(
            f"Ceph s3-tests ({backend}) reported failures={failures}, errors={errors} "
            f"(executed={executed}, total={total}, skipped={skipped})"
        )
    print(
        f"PASS: Ceph s3-tests ({backend}) executed={executed} (floor={min_executed}) "
        f"total={total} skipped={skipped} failures={failures} errors={errors}."
    )
