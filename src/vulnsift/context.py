"""Step 3: pull the code around each finding so the AI can judge it.

A flagged line alone is rarely enough. To decide whether
`db.execute("..." + name)` is dangerous, you need to see where `name`
comes from, which usually means the whole enclosing function. For Python
files we find that function exactly; for other languages (or code outside
any function) we fall back to a window of lines around the finding.
"""

import ast
from dataclasses import dataclass, field
from pathlib import Path

from vulnsift.scanner import Finding

WINDOW = 15  # lines above and below the finding when there's no function to use
MAX_LINES = 150  # cap, so one giant function can't blow up the cost of a call


class ContextError(Exception):
    """The flagged file couldn't be read."""


@dataclass
class CodeContext:
    path: str
    first_line: int
    last_line: int
    snippet: str  # numbered lines, with ">>" marking the flagged ones
    function_name: str | None = None  # None when the finding isn't inside a function
    imports: list[str] = field(default_factory=list)  # the file's import lines (Python only)


def _enclosing_function(tree: ast.AST, line: int) -> tuple[str, int, int] | None:
    """Return (name, first line, last line) of the innermost function containing `line`."""
    best = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Start at the decorators: `@app.route(...)` is a strong hint that
        # the function handles web requests, i.e. user input.
        first = min([node.lineno] + [d.lineno for d in node.decorator_list])
        last = node.end_lineno or node.lineno
        if first <= line <= last and (best is None or last - first < best[2] - best[1]):
            best = (node.name, first, last)
    return best


def _imports(tree: ast.Module, lines: list[str]) -> list[str]:
    """The file's top-level import lines, e.g. `from flask import request`."""
    found = []
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            found.extend(lines[node.lineno - 1 : (node.end_lineno or node.lineno)])
    return [line.strip() for line in found]


def _number_lines(lines: list[str], first: int, last: int, flagged: range) -> str:
    """Format lines `first`..`last` (1-based) with line numbers and ">>" on flagged ones."""
    out = []
    for number in range(first, last + 1):
        marker = ">>" if number in flagged else "  "
        out.append(f"{marker} {number:>4} | {lines[number - 1]}")
    return "\n".join(out)


def get_context(finding: Finding) -> CodeContext:
    """Return the code around `finding`: its enclosing function, or a window of lines."""
    try:
        text = Path(finding.path).read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise ContextError(f"Couldn't read {finding.path}: {error}") from error

    lines = text.splitlines()
    total = len(lines)
    start = max(1, min(finding.start_line, total))
    end = max(start, min(finding.end_line, total))

    function = None
    imports: list[str] = []
    if finding.path.endswith(".py"):
        try:
            tree = ast.parse(text)
            function = _enclosing_function(tree, start)
            imports = _imports(tree, lines)
        except SyntaxError:
            pass  # not valid Python (e.g. a template); fall back to a line window

    if function:
        name, first, last = function
    else:
        name, first, last = None, start - WINDOW, end + WINDOW

    # Clamp to the file, then cap the size by trimming around the finding.
    first, last = max(1, first), min(total, last)
    if last - first + 1 > MAX_LINES:
        half = MAX_LINES // 2
        first = max(first, start - half)
        last = min(last, first + MAX_LINES - 1)

    return CodeContext(
        path=finding.path,
        first_line=first,
        last_line=last,
        snippet=_number_lines(lines, first, last, range(start, end + 1)),
        function_name=name,
        imports=imports,
    )
