# Verification runbook (what only a human with GitHub access can run)

Everything below is automated by workflows in this repository; you only have to push and read the results.

## 1. Fill the maintainer-supplied placeholders
```bash
python tools/fill_placeholders.py \
  --repo-url https://github.com/LakshyaDhouchak/diffguard \
  --security-contact security@your-domain.example \
  --conduct-contact conduct@your-domain.example
```
It fills `SECURITY.md`, `CODE_OF_CONDUCT.md`, `[project.urls]` and the action example, then runs
`tools/check_release_ready.py` (exit 0 = ready).

## 2. Push and let CI verify the platforms
```bash
git init -b main && git add -A && git commit -m "diffguard 0.1.0"
gh repo create LakshyaDhouchak/diffguard --public --source . --push      # or add a remote and push
gh run watch                                                   # or open the Actions tab
```
Workflows that run on push / pull request:

| Workflow | Proves |
|---|---|
| `tests` | full test-suite (including the benchmark) on ubuntu, windows, macos x Python 3.11-3.13 |
| `lint` | ruff, ruff format, strict mypy, build, `twine check` |
| `action-selftest` | the composite action on real runners (ubuntu, windows, macos): a violating commit must exit 1 and leak no secret, a clean commit must exit 0 |
| `diffguard` | dogfooding: the action scanning this repository's own pull requests |

Do not release until all 9 `tests` jobs and all 3 `action-selftest` jobs are green. If one fails, the log
shows the platform-specific problem; fix and re-run. (Windows path/newline handling is the most likely
source of failures; they have not been executed by the author.)

## 3. Publish (see docs/publishing.md)
