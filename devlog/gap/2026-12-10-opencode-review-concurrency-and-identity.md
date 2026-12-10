# OpenCode Review Concurrency Cancellation and On-Demand Git Identity

Related: [CI and Releases](../../openspec/specs/ci-and-releases/spec.md)

## Observation

Two CI review defects were observed in `.github/workflows/opencode-review.yml` on `alvo-gvisor` ARC runners:

1. **Skipped `pull_request: synchronize` runs cancel in-flight reviews:** The workflow sets workflow-level `concurrency.group: opencode-review-${{ github.event.pull_request.number || github.event.issue.number }}` with `cancel-in-progress: true`, while triggering on `pull_request: [opened, ready_for_review, synchronize, labeled]` and `issue_comment: [created]`. Because GitHub Actions evaluates workflow-level concurrency before job `if:` guards, pushing a commit (`synchronize`) to a regular feature PR immediately cancels an active `issue_comment` (`/oc`) or `pull_request` review on that PR and then skips the new `review` job.
2. **On-demand `/oc` comments fail with `Author identity unknown` on read-only permissions:** The `Run OpenCode On-Demand Comment` step runs on `issue_comment` without a read-only review prompt, without denying file edits in `~/.config/opencode/opencode.json`, and without configuring a fallback git author identity on the clean `alvo-gvisor` runner. When `anomalyco/opencode/github` attempts a git commit under `permissions: contents: read`, git aborts with `Author identity unknown (got 'runner@alvo-gvisor-runner-...(none)')`.

## Context

- Observed during pre-v1 retrospective PR reviews running on `alvo-gvisor`.
- Moving `concurrency` onto the `review` job and scoping groups by event type (`github.event_name`) prevents skipped `pull_request: synchronize` runs from cancelling active reviews and prevents `pull_request` events from cancelling explicit `/oc` comment runs.
- Scoping `opencode-review.yml` explicitly to read-only review mode (denying file edits in `opencode.json`, supplying a read-only review prompt on `issue_comment`, and configuring a local bot git identity if any read-only git operation inspects identity) eliminates the `Author identity unknown` failure while preserving `permissions: contents: read`.
- Promote this GAP into `openspec/specs/ci-and-releases/spec.md` and `.github/workflows/opencode-review.yml` as part of Phase 7 (`v1-quality-and-test-hardening`), then delete this GAP file in the promotion commit.
