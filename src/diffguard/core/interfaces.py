"""Small protocols that keep the analysis engine independent of Git."""

from __future__ import annotations

from typing import Literal, Protocol

from diffguard.core.models import FileChange

Side = Literal["old", "new"]


class ContentReader(Protocol):
    """Reads full file contents for the old or new side of a change.

    Returns ``None`` when contents are unavailable (binary, too large, not valid
    UTF-8, outside the repository, or not obtainable from the diff source).
    Rules must treat ``None`` explicitly and never assume an empty file.
    """

    def read(self, change: FileChange, side: Side) -> str | None: ...
