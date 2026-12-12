import re
from pathlib import Path

import promptgate


def test_version_matches_pyproject() -> None:
    """__version__ is hard-coded and must be bumped together with pyproject.toml."""
    pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
    assert match is not None
    assert promptgate.__version__ == match.group(1)
