# Spec Delta

## MODIFIED Requirements

### Requirement: Dual-Model OpenCode PR Review and Pre-Release Audits
Pull request review automation (`.github/workflows/opencode-review.yml`) SHALL enforce headless read-only permissions (`external_directory: deny` and file edits denied), isolate job-level concurrency per event type, configure a bot git identity on clean runners, and route reviews using `opencode-go/muse-ember-1.1-free` for standard PRs and `opencode-go/glm-5.3` for `deep-review`, `/oc-deep`, and `release-please--branches--main` audits.

#### Scenario: Feature PR auto-reviews with fast model unless escalated
- **WHEN** a contributor opens or marks ready a non-draft feature PR without the `deep-review` label
- **THEN** OpenCode reviews it once with `opencode-go/muse-ember-1.1-free`, does not re-run automatically on subsequent `synchronize` pushes, and runs `opencode-go/glm-5.3` when labeled `deep-review` or invoked via `/oc-deep`

#### Scenario: Release Please PR triggers holistic pre-release audit on updates
- **WHEN** `github-actions[bot]` or a maintainer opens or updates `release-please--branches--main`
- **THEN** OpenCode checks out full git history and tags (`fetch-depth: 0`) and audits the cumulative commit and diff delta since the previous `v*` tag using `opencode-go/glm-5.3`

#### Scenario: Maintainer comment triggers select the matching review model
- **WHEN** an `OWNER`, `MEMBER`, or `COLLABORATOR` comments `/oc`, `/opencode`, or `/oc-deep` on a pull request
- **THEN** `/oc-deep` (and `/oc` or `/opencode` on release or `deep-review`-labeled PRs) runs `opencode-go/glm-5.3`, while `/oc` or `/opencode` on standard PRs runs `opencode-go/muse-ember-1.1-free`, executing in read-only mode without failing on missing git author identity under `contents: read`

#### Scenario: Pushing to a feature PR does not cancel an in-flight review
- **WHEN** a contributor pushes new commits (`pull_request: synchronize`) to a regular feature PR while an `issue_comment` (`/oc`) or `pull_request` review is already running
- **THEN** the skipped `synchronize` run does not cancel the in-flight review job
