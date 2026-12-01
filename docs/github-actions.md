# GitHub Actions

The action (`action/action.yml`) is a composite action that installs diffguard and runs the *same*
`diffguard scan` as the CLI; there is no separate CI implementation.

```yaml
name: diffguard
on: pull_request
permissions:
  contents: read            # nothing else is needed
jobs:
  diffguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<FULL_COMMIT_SHA>   # pin to a SHA you verified
        with:
          fetch-depth: 0              # required: the merge base must be computable
          persist-credentials: false
      - uses: LakshyaDhouchak/diffguard/action@<FULL_COMMIT_SHA>
        with:
          policy: .diffguard.yml
          # version: "0.1.0"          # install from PyPI instead of the action's own checkout
```

Inputs: `policy`, `base`, `head`, `fail-on`, `version`, `working-directory`.
Outputs: `exit-code`, `json-report`, `markdown-report`. The Markdown report is appended to the job summary.
The outputs are always set, even when the scan finds violations: the scan step itself never fails, and the final
"Enforce scan result" step fails the action with diffguard's exit code (1 violation, 2 bad input/config,
3 internal failure). To inspect a failing result in the same job, use `continue-on-error: true` on the action step and
read `steps.<id>.outputs.exit-code` (as `action-selftest` does).

Notes
- **Pinning:** pin third-party actions *and* this action to full commit SHAs. This repository's own
  workflows pin every third-party action to a commit SHA resolved from the upstream tag (version in a trailing
  comment); refresh them deliberately and verify upstream tags yourself. The example above uses placeholders
  for your own SHAs.
- **Base:** on `pull_request` events the base defaults to `origin/<base_ref>`. For other events pass `base`.
- **Policy trust:** a pull request can edit `.diffguard.yml`. diffguard flags that (`DG-SCOPE-004`) when the
  policy is inside the repository; also list the policy in `protected_paths` and require the check.
  For stronger guarantees, store the policy in a trusted location and pass it with `policy:`.
- **Fork PRs / `pull_request_target`:** do not check out untrusted code with elevated permissions.
- Inputs are passed to the shell through environment variables, never interpolated into scripts.
- Status: the action's scan script was exercised locally with simulated GitHub variables; it has **not**
  yet been run on GitHub-hosted runners.
