# Design

## Context

See `proposal.md` for motivation. Phase 1 (`cli-contract-and-safety-consistency`) establishes canonical command grammar, output contracts, and safety guardrails; Phase 2 builds directly on top to deliver best-in-class shell completions, scannable help output, live TTY progress, and actionable error ergonomics.

## Goals / Non-Goals

**Goals:**
- Ensure every flag and argument completion emits accurate, filtered, protocol-safe, timeout-bounded candidates with helpful `\t` descriptions and correct Cobra directives.
- Make `--help` scannable for the two largest command surfaces (`bucket` and `serve`) and uniform across all 120 commands.
- Provide zero-clutter stderr progress feedback on interactive TTYs without breaking piping, `-q`, or `-o json|yaml`.

**Non-Goals:**
- Changing Control-Plane REST endpoints or S3 server behavior (Phase 2 is strictly CLI-side under `internal/cli/`, `site/content/docs/`, and tests).
- Introducing heavy TUI frameworks (e.g., bubbletea) — lightweight stdlib TTY carriage-return/line status writers keep the static binary small and predictable.

## Decisions

1. **Bounded single-page completion helper (`listCompletionPage[T]`):**
   - *Choice:* Add a generic `listCompletionPage[T]` helper in `internal/cli/complete.go` that fetches at most `limit=100` items in a single HTTP call inside the existing 1-second timeout context instead of calling `listAllPages`.
   - *Rationale:* Prevents completion timeouts on deployments with thousands of objects/keys/buckets while remaining instantaneous (<50ms typical).

2. **Consistent `value\tdescription` helper & protocol sanitization:**
   - *Choice:* Add `formatCompletion(value, desc string)` that strips `\t`, `\r`, `\n` from both value and description and omits the tab separator when `desc == ""`. For S3 keys containing `\t`/`\n`/`\r`, filter them out of `__complete` results so Cobra's line/tab protocol is never corrupted.
   - *S3 `NoSpace` rule:* Return `ShellCompDirectiveNoFileComp | ShellCompDirectiveNoSpace` ONLY when at least one candidate ends with `/` (or is the bare `s3://` prefix); return `ShellCompDirectiveNoFileComp` for leaf object completions so the shell inserts a trailing space.

3. **Grouped `serve` flag usage template:**
   - *Choice:* Keep standard `pflag` bindings on `serve` (preserving Cobra completion and flag parsing), and register a custom usage function/template that renders flags partitioned into 5 logical `pflag.FlagSet` sections (*Core & Storage*, *Auth & Secrets*, *Capacity & Maintenance*, *HTTP, TLS & Proxy*, *Logging, OTel & Audit*) without altering flag semantics.

4. **Cobra flag constraint annotations + `isCobraUsageError` safety:**
   - *Choice:* Register `MarkFlagRequired` and `MarkFlagsMutuallyExclusive` where flags have strict requirements/exclusions, and add `"if any flags in the group"` and `"required flag(s)"` handling to `isCobraUsageError` in `internal/cli/errors.go` so Cobra constraint errors always exit with `ExitUsage (2)` and structured JSON/YAML error envelopes.

5. **Stderr-only lightweight TTY progress writer:**
   - *Choice:* Build a small `ttyProgress` helper in `internal/cli/output.go` gated on `isTTY(cmd.ErrOrStderr()) && !quiet && format == OutputTable`. It throttles updates (~100ms), uses `\r\033[K` when `TERM != "dumb"`, clears the progress line before final stdout table rendering, and is a no-op in non-TTY/CI environments.

6. **Control-Plane HTTP client timeout for long sync RPCs:**
   - *Choice:* Raise or split the hardcoded 30s timeout on `ControlPlaneClient.httpClient` (`internal/cli/client.go`) using context-driven request timeouts (default 30s for standard metadata calls, higher budget e.g. 5–10m or no fixed client-level cap for synchronous `backup create`, `backup download`, and online `encryption rotate`).

## Risks / Trade-offs

- **[Risk] Adding `MarkFlagRequired` changes Cobra's error phrasing slightly compared to custom validation messages** → Verify all CLI tests expecting specific error substrings and ensure `isCobraUsageError` maps every Cobra constraint error to exit code `2`.
- **[Risk] Completion `value\tdescription` tests that assert exact strings without stripping `\t...` may fail** → Update existing completion tests to verify descriptions explicitly and test both `__complete` and `__completeNoDesc`.
- **[Risk] Grouped `serve` usage template could omit a newly added flag if maintained manually** → Add an automated unit test asserting every flag in `serve.Flags()` appears in exactly one rendered help section.
