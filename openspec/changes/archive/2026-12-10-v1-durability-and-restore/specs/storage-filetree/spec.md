## MODIFIED Requirements

### Requirement: Filetree Checksum and Object Parts Metadata Without Sidecars
For `filetree` buckets, persisted checksum metadata and `object_parts` rows SHALL live solely in SQLite with zero on-disk sidecars, serving `GET`/`HEAD ?partNumber=N` through `os.Root`. Whenever `bucket scan`, `--watch`, or offline `snowy restore` (reusing `filetreescan` in bounded batches) re-hashes an out-of-band file edit, it MUST delete stale `object_parts` rows and clear `checksum_algorithm`, `checksum_type`, and `checksum_value`.

#### Scenario: Multipart filetree upload persists object_parts in SQLite with zero sidecars
- **WHEN** a client completes a 2-part checksummed multipart upload to a `filetree` bucket
- **THEN** `buckets/{bucket}/` contains only the assembled plain file with zero sidecar files, while `GET ?partNumber=2` and `GetObjectAttributes` return part 2's exact slice, size, and checksum from SQLite metadata

#### Scenario: Out-of-band file edit clears stale filetree checksum and part metadata
- **WHEN** an operator modifies a previously multipart-uploaded checksummed file in `buckets/{bucket}/` out-of-band and runs `snowy bucket scan <bucket>`, `--watch` processes the write, or `snowy restore` reconciles the bucket
- **THEN** SnowyS3 re-hashes the file in bounded memory, deletes its stale `object_parts` rows, and clears its `checksum_algorithm`, `checksum_type`, and `checksum_value` columns so subsequent `HeadObject` and `GetObjectAttributes` calls never serve stale part or checksum metadata
