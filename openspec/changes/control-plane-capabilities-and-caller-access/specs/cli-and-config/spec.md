# Spec Delta

## ADDED Requirements

### Requirement: CLI Whoami Envelope and Login Short-Circuit Decoding
`snowy whoami` SHALL decode the `{user, auth, capabilities, server}` envelope, render `TOKEN` and `TOKEN_EXPIRES` alongside user identity, `PROFILE`, and `ADDR` in `table` output, print only the username under `-q`, and emit the full envelope under `-o json|yaml`. `snowy login` short-circuiting SHALL extract `user` from the envelope without altering its existing output shape.

#### Scenario: snowy whoami and snowy login short-circuit consume the structured whoami envelope
- **WHEN** an authenticated user runs `snowy whoami`, `snowy whoami -q`, `snowy whoami -o json`, `snowy whoami -o yaml`, and `snowy login` (short-circuit with a valid saved token)
- **THEN** `whoami` table output includes `TOKEN` and `TOKEN_EXPIRES` (`-` when non-expiring) alongside identity, `PROFILE`, and `ADDR`; `whoami -q` prints only the username; `whoami -o json|yaml` emits `{user, auth, capabilities, server}`; and `snowy login` short-circuit preserves its `already_logged_in` output shape

### Requirement: CLI Bucket Caller Access Display
`snowy bucket get` SHALL render `YOUR_ROLE` and `YOUR_PERMISSIONS` (`-` when empty) in `table` output, and both `snowy bucket get` and `snowy bucket list` SHALL preserve `caller_access` in `-o json|yaml` output.

#### Scenario: snowy bucket get and list expose caller_access across table and structured formats
- **WHEN** a collaborator holding `read,list` on `shared` runs `snowy bucket get shared`, `snowy bucket get shared -o json`, and `snowy bucket list -o json`
- **THEN** `bucket get` table output includes `YOUR_ROLE` (`collaborator`) and `YOUR_PERMISSIONS` (`read,list`), and both `-o json` outputs include the populated `caller_access` object

### Requirement: Caller-Permission-Filtered S3 Key Grant Completions
Dynamic shell completion for `snowy key create|update --grants <bucket>:<permissions>` SHALL use `caller_access.permissions` returned by `GET /snowy/api/v1/buckets` when minting or updating keys for the caller's own principal, omitting buckets where the caller holds no data permissions and suggesting only permissions the caller holds on the selected bucket.

#### Scenario: Collaborator and auditor receive filtered --grants completions while admin --user stays unrestricted
- **WHEN** a collaborator holding `read,list` on `shared`, an `auditor` holding no grants on `private-bkt`, and an `admin` passing `--user bob` invoke `snowy __complete key create my-key --grants` for bucket names and `<bucket>:` permission suffixes
- **THEN** the collaborator's `shared:` completion suggests only `read` and `list`, the ungranted `auditor` sees no `private-bkt:` candidate, and the `admin` targeting `--user bob` continues receiving full bucket and permission candidates
