# Delta Specification: CLI and Config

## ADDED Requirements

### Requirement: Bucket Notification CLI, Webhook Deliveries Inspection, and Dispatcher Serve Flags
`snowy serve` MUST support `--webhook-queue-size` (`SNOWY_SERVER_WEBHOOK_QUEUE_SIZE`, default `4096`, `>= 1`) and `--webhook-concurrency` (`SNOWY_SERVER_WEBHOOK_CONCURRENCY`, default `8`, `>= 1`). The CLI MUST provide `snowy bucket notification get|set|delete <bucket>` (supporting inline `--target`/`--event`/`--id`/`--prefix`/`--suffix` and `--file <path|->`, plus `-y/--yes` on delete) and `snowy webhook deliveries <name>` with `-o/--output` (`table|json|yaml`).

#### Scenario: Operator configures bucket notifications and inspects recent deliveries via CLI
- **WHEN** an operator sets notification rules via `snowy bucket notification set` (inline flags and `--file`), uploads a matching object, inspects `snowy webhook deliveries <name>`, and clears rules via `snowy bucket notification delete -y`
- **THEN** inline and file configurations persist accurately, `snowy webhook deliveries` renders the in-memory delivery history in table/JSON/YAML formats, deleting a referenced webhook target fails until rules are cleared, and invalid `--webhook-queue-size`/`--webhook-concurrency` values fail startup validation
