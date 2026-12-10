import pytest

from vulnsift.context import MAX_LINES, WINDOW, ContextError, get_context
from vulnsift.scanner import Finding

PYTHON_FILE = '''\
from flask import request
import sqlite3


def helper():
    return 1


@app.route("/user")
def find_user():
    name = request.args.get("name")

    def inner():
        return name

    return db.execute("SELECT ... '" + name + "'")
'''


def finding_at(path, line, end_line=None):
    return Finding(path=str(path), start_line=line, end_line=end_line or line)


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text)
    return path


def test_uses_enclosing_function_including_decorator(tmp_path):
    path = write(tmp_path, "app.py", PYTHON_FILE)
    context = get_context(finding_at(path, 16))  # the db.execute line

    assert context.function_name == "find_user"
    assert context.first_line == 9  # the @app.route decorator
    assert context.last_line == 16
    assert '@app.route("/user")' in context.snippet
    assert "def helper" not in context.snippet


def test_marks_flagged_line(tmp_path):
    path = write(tmp_path, "app.py", PYTHON_FILE)
    snippet = get_context(finding_at(path, 16)).snippet.splitlines()

    flagged = [line for line in snippet if line.startswith(">>")]
    assert len(flagged) == 1
    assert "db.execute" in flagged[0]
    assert "16 |" in flagged[0]


def test_picks_innermost_function(tmp_path):
    path = write(tmp_path, "app.py", PYTHON_FILE)
    assert get_context(finding_at(path, 14)).function_name == "inner"


def test_collects_imports(tmp_path):
    path = write(tmp_path, "app.py", PYTHON_FILE)
    assert get_context(finding_at(path, 16)).imports == [
        "from flask import request",
        "import sqlite3",
    ]


def test_falls_back_to_window_outside_functions(tmp_path):
    path = write(tmp_path, "app.py", "\n".join(f"x{i} = {i}" for i in range(1, 101)))
    context = get_context(finding_at(path, 50))

    assert context.function_name is None
    assert (context.first_line, context.last_line) == (50 - WINDOW, 50 + WINDOW)


def test_non_python_file_uses_window(tmp_path):
    path = write(tmp_path, "app.js", "\n".join(f"line {i};" for i in range(1, 11)))
    context = get_context(finding_at(path, 5))

    assert context.function_name is None
    assert context.imports == []
    assert (context.first_line, context.last_line) == (1, 10)  # clamped to the file


def test_invalid_python_falls_back_to_window(tmp_path):
    path = write(tmp_path, "broken.py", "def oops(:\n    pass\n")
    assert get_context(finding_at(path, 1)).function_name is None


def test_caps_very_long_functions(tmp_path):
    body = "\n".join(f"    x{i} = {i}" for i in range(400))
    path = write(tmp_path, "big.py", f"def huge():\n{body}\n")
    context = get_context(finding_at(path, 300))

    assert context.last_line - context.first_line + 1 == MAX_LINES
    assert context.first_line <= 300 <= context.last_line


def test_missing_file_raises(tmp_path):
    with pytest.raises(ContextError):
        get_context(finding_at(tmp_path / "gone.py", 1))
