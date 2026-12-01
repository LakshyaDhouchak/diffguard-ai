# Contributing to diffguard

Thanks for helping. diffguard is a focused tool: every change should strengthen
governance of AI-generated code changes. We do not add an AI reviewer, a general SAST engine,
or hosted infrastructure to the Community edition.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Checks (all must pass)

```bash
ruff check . && ruff format --check .
mypy src
pytest --cov=diffguard
python -m build && twine check dist/*
```

## Guidelines

- **Determinism and explainability:** every finding needs a message, explanation, remediation
  and an accurate location (or no location rather than a guessed one).
- **Never leak secrets:** evidence must be redacted (`rules/secret_patterns.py`).
- **Fail safe:** malformed input or a failing rule must never produce a passing result.
- **No execution of repository code** and no network access in the scanner.
- **Tests:** new rules need unit tests for true positives, false-positive guards and options;
  anything touching Git needs an integration test with a real temporary repository.
- **Adding a rule:** subclass `diffguard.rules.base.Rule`, declare `RuleMetadata` (with stable
  check IDs such as `DG-XXX-001`), validate options with `OptionReader`, and register it in
  `engine/registry.py`. Check IDs are part of the public contract; never reuse or renumber them.
- Update `docs/` and `CHANGELOG.md` with behavior changes.

## Releasing (maintainers)
1. Fill the placeholders with `python tools/fill_placeholders.py ...` (see docs/verification.md).
   Run `python tools/check_release_ready.py`: it must pass (the release workflow runs it and refuses to publish otherwise).
2. Confirm the `tests` and `lint` workflows are green on all three operating systems and Python versions.
3. Configure a PyPI trusted publisher for the `release` workflow (environment `pypi`).
4. Make sure `src/diffguard/version.py` and `CHANGELOG.md` agree, then push a tag `vX.Y.Z`; the workflow
   checks that the tag matches the package version, builds, verifies a clean install and publishes.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).
