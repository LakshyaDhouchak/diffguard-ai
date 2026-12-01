import pytest

from diffguard.core.enums import ChangeType, LineKind
from diffguard.core.exceptions import DiffParseError
from diffguard.git.diff_parser import parse_diff
from tests.conftest import delete_file_diff, hunk_diff, new_file_diff


def test_empty_diff():
    assert parse_diff("").files == ()
    assert parse_diff("  \n").files == ()


def test_modified_file_tracks_line_numbers():
    text = (
        "diff --git a/f.py b/f.py\nindex 1..2 100644\n--- a/f.py\n+++ b/f.py\n"
        "@@ -1,3 +1,3 @@ def x\n a\n-b\n+B\n c\n"
        "@@ -10,1 +10,2 @@\n z\n+new\n"
    )
    (change,) = parse_diff(text).files
    assert change.change_type is ChangeType.MODIFIED
    assert len(change.hunks) == 2
    removed = list(change.removed_lines())
    added = list(change.added_lines())
    assert [(ln.content, ln.old_lineno) for ln in removed] == [("b", 2)]
    assert [(ln.content, ln.new_lineno) for ln in added] == [("B", 2), ("new", 11)]
    assert change.hunks[0].section == "def x"


def test_added_and_deleted():
    doc = parse_diff(new_file_diff("a.txt", ["x", "y"]) + delete_file_diff("b.txt", ["q"]))
    a, b = doc.files
    assert (a.change_type, a.old_path, a.new_path, a.added_count) == (ChangeType.ADDED, None, "a.txt", 2)
    assert (b.change_type, b.old_path, b.new_path, b.removed_count) == (ChangeType.DELETED, "b.txt", None, 1)


def test_rename_and_copy():
    text = (
        "diff --git a/old name.py b/new name.py\nsimilarity index 90%\n"
        "rename from old name.py\nrename to new name.py\n"
        "diff --git a/s.py b/c.py\nsimilarity index 100%\ncopy from s.py\ncopy to c.py\n"
    )
    r, c = parse_diff(text).files
    assert (r.change_type, r.old_path, r.new_path, r.similarity) == (
        ChangeType.RENAMED,
        "old name.py",
        "new name.py",
        90,
    )
    assert r.touched_paths == ("old name.py", "new name.py")
    assert (c.change_type, c.touched_paths) == (ChangeType.COPIED, ("c.py",))


def test_quoted_and_unicode_paths():
    text = 'diff --git "a/caf\\303\\251 x.txt" "b/caf\\303\\251 x.txt"\nnew file mode 100644\nindex 0..1\n'
    (change,) = parse_diff(text).files
    assert change.new_path == "caf\u00e9 x.txt"


def test_path_with_spaces_and_b_slash():
    text = "diff --git a/dir b/x y.txt b/dir b/x y.txt\nnew file mode 100644\n"
    (change,) = parse_diff(text).files
    assert change.new_path == "dir b/x y.txt"


def test_binary_and_mode_change():
    text = (
        "diff --git a/i.png b/i.png\nindex 1..2 100644\nBinary files a/i.png and b/i.png differ\n"
        "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n"
    )
    img, sh = parse_diff(text).files
    assert img.is_binary and img.change_type is ChangeType.MODIFIED
    assert sh.change_type is ChangeType.MODE_CHANGED and sh.new_mode == "100755"


def test_git_binary_patch_skipped():
    text = (
        "diff --git a/i.bin b/i.bin\nnew file mode 100644\nindex 0..1\nGIT binary patch\nliteral 3\nKcmZ\n\n"
        + hunk_diff("a.py", ["x"], ["y"])
    )
    a, b = parse_diff(text).files
    assert a.is_binary and b.path == "a.py"


def test_no_newline_marker_and_crlf():
    text = "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\r\n\\ No newline at end of file\n+b\r\n"
    (change,) = parse_diff(text).files
    assert [ln.content for ln in change.added_lines()] == ["b"]


def test_preamble_ignored():
    text = "commit abc\nAuthor: x\n\n" + hunk_diff("a.py", ["x"], ["y"])
    assert len(parse_diff(text).files) == 1


@pytest.mark.parametrize(
    "text",
    [
        "this is not a diff\n",
        "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
        "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n a\n-b\n",  # truncated
        "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n+b\n+extra\n",  # miscount
        "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1 @@\n-a\n?b\n",
        "diff --cc f\n",
        "diff --git f g\n",
        "diff --git a/f b/f\nweird header\n",
        "diff --git a/f b/f\n@@ -1 +1 @@\n-a\n+b\n",
        "diff --git a/f b/f\n--- a/f\n",
        "diff --git a/f b/f\x00\n",
        'diff --git "a/f b/f\n',
    ],
)
def test_malformed_input_raises(text):
    with pytest.raises(DiffParseError):
        parse_diff(text)


def test_line_kinds():
    (change,) = parse_diff(hunk_diff("a", ["o"], ["n"])).files
    kinds = [ln.kind for h in change.hunks for ln in h.lines]
    assert kinds == [LineKind.REMOVED, LineKind.ADDED]
