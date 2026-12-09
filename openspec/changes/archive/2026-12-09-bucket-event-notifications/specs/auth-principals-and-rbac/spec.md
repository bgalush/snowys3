# Delta Specification: Auth Principals and RBAC

## ADDED Requirements

### Requirement: Bucket Event Notification and Webhook Delivery History RBAC
`GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/notifications` and S3 `GET/PUT /{bucket}?notification` SHALL allow `admin` and bucket owner (`owner_id`) to read and mutate rules binding to existing `enabled` admin-managed webhook targets, allow `auditor` read-only Control-Plane `GET`, and deny non-owner collaborators (`403`). `GET /snowy/api/v1/webhooks/{name}/deliveries` SHALL allow `admin` and `auditor` and deny `member` (`403`).

#### Scenario: Bucket owner configures notifications against admin targets while collaborators and members respect RBAC boundaries
- **WHEN** a bucket owner, `admin`, `auditor`, and collaborator with `manage` grant call bucket notification and webhook delivery endpoints
- **THEN** owner and `admin` can read/put/delete bucket notification rules referencing enabled targets, `auditor` can read notifications and webhook deliveries (`403` on mutations), collaborators receive `403` on bucket notifications, and `member` callers receive `403` on `/webhooks/{name}/deliveries`
