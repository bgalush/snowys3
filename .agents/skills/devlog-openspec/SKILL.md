---
name: devlog-openspec
description: "Creates and maintains repository engineering records alongside OpenSpec and GitHub: ADRs for lasting architectural decisions, DIGs for durable research spikes, and lightweight GAPs for small nits, rough edges, or unvetted ideas. Use when recording architecture rationale and trade-offs, benchmarks, feasibility spikes, deep root-cause investigations, or parking out-of-scope nits without polluting GitHub Issues."
---

# Devlog (OpenSpec)

Keep lasting architectural rationale, durable research evidence, and lightweight scratch nits in `devlog/`, while letting OpenSpec own behavioral specifications and execution (`openspec/specs/`, `openspec/changes/`) and GitHub own vetted issues and PR triage:

| Type | Location | Create when |
| :--- | :--- | :--- |
| ADR | `devlog/adr/` | Decision has lasting architectural, security, data-model, API, or operational impact; trade-offs matter to future maintainers; reversal is costly. |
| DIG | `devlog/dig/` | Durable research worth keeping in-repo: feasibility spikes, benchmarks, option comparisons, or deep root-cause investigations too substantial for an ADR footnote. |
| GAP | `devlog/gap/` | An unvetted nit, rough edge, tech debt note, or "what-if" idea noticed mid-work that is too tentative or minor for a GitHub Issue or OpenSpec change. |

Records use `YYYY-MM-DD-title.md` naming with the creation date and a kebab-case slug:

```text
devlog/adr/YYYY-MM-DD-title.md
devlog/dig/YYYY-MM-DD-title.md
devlog/gap/YYYY-MM-DD-title.md
devlog/artifacts/*
```

## Header Fields and Links

Reference repository records, OpenSpec specs, and archived OpenSpec changes with descriptive relative links:

```markdown
[Storage Layout](../adr/2026-12-05-storage-layout.md)
[Auth Spec](../../openspec/specs/auth/spec.md)
```

**Link direction is strictly one-way:**
- **`devlog/` -> `openspec/` only (never `openspec/` -> `devlog/`):** OpenSpec specs and changes must stay self-contained and never link to `devlog/` records (which also prevents broken relative paths when changes move into `openspec/changes/archive/`). From `devlog/`, link to stable `openspec/specs/` paths or archived `openspec/changes/archive/` entries rather than in-flight `openspec/changes/<name>/` folders.
- **Never link into `devlog/gap/`:** Because GAP files are deleted once handled, durable records (`ADR`, `DIG`) must never link to `devlog/gap/` files.

When referencing GitHub Issues or PRs from a Markdown file in the repository, use full URLs (GitHub does not autolink bare `#<number>` references inside committed `.md` files).

Header fields live directly below the H1 heading. Include only the fields that apply to the record type:

| Field | Used on | Description |
| :--- | :--- | :--- |
| `Status:` | ADR (required) | Lifecycle state from the ADR table below. |
| `Related:` | ADR, DIG, GAP (optional) | Links to related `ADR`/`DIG` records, OpenSpec specs or archived changes, or GitHub Issue/PR URLs. |
| `Supersedes:` / `Superseded By:` | ADR (optional) | Revision of prior architecture. Add the reverse link on the replaced ADR. |

## ADR

Architecture Decision Records document lasting choices, context, and why alternatives were rejected. Keep ADRs focused on *why* rather than *what*: OpenSpec owns living behavioral specifications (`openspec/specs/`), change proposals, task checklists, and shipping history (`openspec/changes/archive/`). Do not duplicate specs or implementation checklists inside an ADR—link to the relevant OpenSpec specs or archived changes via `Related:` instead.

**Template:** `<skill>/templates/adr/template.md`

| Status | Description |
| :--- | :--- |
| `Proposed` | Under consideration |
| `Accepted` | Decided (implementation and shipping are tracked in OpenSpec) |
| `Declined` | Rejected or not pursued |
| `Superseded` | Replaced by a newer ADR (requires `Superseded By:`) |

## DIG

DIGs capture durable research questions and empirical findings worth preserving in the repository. Do not create a DIG for one-off web searches, simple data collection, or routine PR/issue debugging and triage—keep routine triage in the PR description or GitHub Issue instead.

DIGs do not carry a `Status:` field. Keep in-progress investigations on a branch or draft PR and commit the DIG once it has findings to record.

When collecting research, prefer:

1. **Links:** Cite external sources (URLs, papers, tickets, links to data) in `## Sources` instead of vendoring them.
2. **Reproducible Steps:** Record the commands or procedure that reproduce the data or result. Prefer small `uv run`-able scripts with PEP 723 inline dependencies.
3. **Project-External Storage:** Use the object storage, data store, or dataset registry the project already relies on, and reference the exact location in the DIG.

Research may generate artifacts such as JSON or CSV blobs, screenshots, PDFs, visualizations, scripts, documentation, test results, or raw notes. Avoid committing large or binary files; if these absolutely must be committed, put them in the part of the repository that owns that kind of file, or under `devlog/artifacts/`. List any repository files derived from or depended on by the DIG in its `artifacts` YAML frontmatter; omit the frontmatter when there are none.

**Template:** `<skill>/templates/dig/template.md`

## GAP

GAPs are a zero-commitment, low-friction parking lot for observations noticed mid-work without derailing your current branch. Choose the lightest action that fits:

- **Park a GAP (`devlog/gap/`)** when the observation is tentative, minor, or unvetted—a rough edge, code smell, suspected tech debt, questionable assumption, or "what-if" idea that is not ready for public issue triage or an OpenSpec proposal. Drop a short file with `## Observation` and `## Context`, then keep moving.
- **Open a GitHub Issue (`gh issue create`) instead** when you hit a concrete, reproducible out-of-scope bug or user-facing defect that clearly warrants public tracking (search `gh issue list --search "<keywords>" --state all` first to avoid duplicates).
- **Skip both** for trivial cleanups already in scope of the files you are touching (fix them inline) or passing questions answered by reading the code.

`devlog/gap/` holds only currently open GAPs—there is no `Status:` field. When a GAP is fixed directly, discarded as obsolete, or promoted to a GitHub Issue, OpenSpec change, ADR, or DIG, **delete the GAP file** in that commit or PR. Git history preserves the original note, and the destination record carries the work forward.

**Template:** `<skill>/templates/gap/template.md`

## Verify

- [ ] Filename follows `devlog/<type>/YYYY-MM-DD-title.md` with kebab-case slug and no same-day collision.
- [ ] Links are strictly one-way (`devlog/` -> `openspec/`, never `openspec/` -> `devlog/` and never into `devlog/gap/`), internal paths resolve, and GitHub links use full URLs.
- [ ] ADRs carry a valid `Status:`, focus on lasting *why* instead of duplicating OpenSpec specs or tasks, and link supersessions both ways.
- [ ] DIGs contain concluded findings (no empty or unstarted spikes committed to the default branch).
- [ ] Handled, discarded, or promoted GAPs are deleted.
- [ ] Preserve history: do not rewrite an old ADR as though the new decision had always been true; supersede it instead.
