# Delta Specification: Control Plane and Observability

## ADDED Requirements

### Requirement: Control-Plane Bucket Website Endpoint, Audit Classification, and Bounded Metrics
Control Plane SHALL expose `GET/PUT/DELETE /snowy/api/v1/buckets/{bucket}/website` with OpenAPI 3.1 parity (`admin`/owner mutate, `auditor` read-only `GET`), classify `?website` CRUD as `control` (fail-closed `503` in `strict` mode) and `WebsiteServe` as `data_read` (`anonymous`), and export bounded `S3Op*` Prometheus operation labels.

#### Scenario: Control-Plane website CRUD and metrics enforce RBAC, strict audit, and bounded labels
- **WHEN** `admin`, bucket owner, `auditor`, and collaborator invoke `/snowy/api/v1/buckets/{bucket}/website` and live website serving runs
- **THEN** RBAC, OpenAPI 3.1 schemas, `control`/`data_read` audit events, and bounded Prometheus labels match specification
