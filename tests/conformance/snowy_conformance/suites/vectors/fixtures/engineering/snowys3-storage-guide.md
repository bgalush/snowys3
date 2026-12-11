# SnowyS3 Storage Guide

## Content-Addressed Deduplication
SnowyS3 stores immutable content-addressed blobs keyed by SHA-256 digest so identical payloads share physical storage blocks while enabling background integrity scrubbing.

## Lifecycle Expiration and Versioning
Bucket lifecycle rules automatically expire aged object versions and abort stale multipart uploads while triggering asynchronous cleanup of any vector embeddings linked to permanently deleted objects.
