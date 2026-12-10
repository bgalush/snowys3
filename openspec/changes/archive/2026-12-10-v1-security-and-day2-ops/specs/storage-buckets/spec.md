# Spec Delta

## MODIFIED Requirements

### Requirement: Uniform Public Access Block Persistence and Atomic Policy Guard
Across `cas`, `filetree`, and `memory` buckets, `buckets.public_access_block_config` SHALL persist all four flags as `true` on new buckets when `DefaultBlockPublicAccess` is enabled (`snowy serve` default, overridable via `--default-block-public-access=false`), and `''` when disabled. Storage `CreateBucket`/`UpdateBucket` MUST atomically reject `anonymous_access` `download`/`public` when `BlockPublicPolicy=true`.

#### Scenario: Storage layer enforces BlockPublicPolicy across cas, filetree, and memory
- **WHEN** a bucket on `cas`, `filetree`, or `memory` has `BlockPublicPolicy=true` and an update attempts to set `anonymous_access` to `download` or `public`
- **THEN** the storage backend rejects the update atomically with `ErrPublicPolicyBlocked` without modifying `anonymous_access`
