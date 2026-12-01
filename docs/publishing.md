# Publishing to PyPI

The `release` workflow builds, verifies and publishes with PyPI **trusted publishing** (OIDC; no API token
stored in GitHub). One-time setup, performed by the project owner:

1. Create a PyPI account (and, recommended, a TestPyPI account) with two-factor authentication.
2. On PyPI go to *Account settings -> Publishing -> Add a new pending publisher* and enter:
   project name `diffguard-ai`, owner `LakshyaDhouchak`, repository `diffguard`, workflow `release.yml`, environment `pypi`.
   (Check that the name `diffguard` is still available on PyPI first; if not, change `name` in `pyproject.toml`.)
3. In the GitHub repository create an environment named `pypi` (*Settings -> Environments*) and add a
   required reviewer so every publish needs a manual approval. Required reviewers on a **private** repository need a
   paid GitHub plan; on a free plan create the environment without reviewers (the name must still be `pypi`).
3b. Decide whether the repository should be **public** before releasing: the PyPI project links (`[project.urls]`) point
   to it and other people can only use the GitHub Action from a public repository.
4. Make sure the verification runbook (docs/verification.md) is fully green and
   `python tools/check_release_ready.py` passes.

Release:
```bash
# version in src/diffguard/version.py and a matching "## [X.Y.Z]" entry in CHANGELOG.md
git tag v0.1.0 && git push origin v0.1.0
```
The workflow runs the release gate, builds the sdist and wheel, runs `twine check`, checks that the tag equals the
package version, installs the wheel into a clean virtualenv, then publishes after the environment approval.

Afterwards verify in a clean environment: `pip install diffguard-ai && diffguard version`.

To rehearse safely, temporarily point the publish step at TestPyPI
(`repository-url: https://test.pypi.org/legacy/`) with a matching pending publisher on TestPyPI.
