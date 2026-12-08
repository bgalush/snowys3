# Delta Specification: CLI and Config

## ADDED Requirements

### Requirement: Static Website Hosting Server Flags and Client Subcommands
`snowy serve` SHALL wire `--website-domain` (`SNOWY_SERVER_WEBSITE_DOMAIN`) and `--website-custom-domains` (`SNOWY_SERVER_WEBSITE_CUSTOM_DOMAINS`), `snowy bucket website` SHALL provide `get`, `set`, and `delete` subcommands, `snowy s3 cp` SHALL accept `--website-redirect`, and `snowy s3 stat` SHALL display `WebsiteRedirectLocation`.

#### Scenario: CLI configures website hosting and object redirect headers
- **WHEN** an operator starts `snowy serve --website-domain`, configures a bucket via `snowy bucket website set|get|delete`, uploads with `snowy s3 cp --website-redirect`, and inspects via `snowy s3 stat`
- **THEN** all commands validate inputs, support `table`/`json`/`yaml` outputs, and persist configurations cleanly
