"""End-to-end demo: builds a throwaway Git repo, simulates an agent's change, scans it.

Run:  python examples/demo.py
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from diffguard import Scanner, ScanRequest
from diffguard.reporting.markdown_report import render_markdown

POLICY = """\
version: 1
task:
  id: DEMO-1
  allowed_paths: ["src/payments/**", "tests/payments/**"]
  protected_paths: ["src/auth/**", ".github/workflows/**"]
  max_changed_lines: 100
"""


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=demo", "-c", "user.email=demo@example.com", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        git(root, "init", "-b", "main")
        (root / "src/payments").mkdir(parents=True)
        (root / "src/auth").mkdir(parents=True)
        (root / "src/payments/checkout.py").write_text("def validate(x):\n    return bool(x)\n")
        (root / "src/auth/login.py").write_text("def login():\n    pass\n")
        (root / ".diffguard.yml").write_text(POLICY)
        git(root, "add", "-A")
        git(root, "commit", "-m", "initial")

        # Simulated agent change: in-scope fix plus out-of-scope and risky edits.
        (root / "src/payments/checkout.py").write_text(
            "import requests\n\ndef validate(x):\n    requests.get('https://x', verify=False)\n    return bool(x)\n"
        )
        (root / "src/auth/login.py").write_text("def login():\n    return True\n")

        result = Scanner.from_config(root / ".diffguard.yml").scan(ScanRequest(repository=root))
        print(render_markdown(result))
        print(f"decision={result.decision.outcome.value} exit_code={int(result.exit_code)}")


if __name__ == "__main__":
    main()
