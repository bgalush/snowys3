# Spec Delta: Auth Principals and RBAC

## ADDED Requirements

### Requirement: Bucket Vector Index and Data RBAC
All `/snowy/api/v1/buckets/{bucket}/vectors/indexes*` endpoints MUST require Control-Plane Bearer auth (`401`) and authorize before validation (`403` before `422`): `GET /indexes*` allows `admin`, owner, `auditor`, or any grantee; `POST`/`DELETE /indexes*` require `admin`, owner, or `manage`; `/put`, `/get` & `/query`, `/items`, and `/delete` require `write`, `read`, `list`, and `delete` (`auditor` denied unless granted).

#### Scenario: Bucket grants enforce fine-grained vector index and data permissions
- **WHEN** an `admin`, bucket owner, `auditor`, collaborator with `read,list`, collaborator with `write,delete`, and collaborator with `manage` call vector index CRUD and `/put`, `/get`, `/items`, `/delete`, and `/query` endpoints
- **THEN** `admin` and owner succeed on all endpoints, `auditor` succeeds only on index metadata `GET` endpoints (`403` on `/put`, `/get`, `/items`, `/delete`, `/query`, and index mutations), `read,list` succeeds on `/get`, `/query`, and `/items` (`403` on `/put`, `/delete`, and index create/delete), `write,delete` succeeds on `/put` and `/delete` (`403` on `/query`, `/get`, `/items`, and index create/delete), and `manage` succeeds on index create/delete (`403` before `422` for all unauthorized callers)
