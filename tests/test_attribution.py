"""Attribution and documentation presence tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

PUBLIC_FILES = [
    ROOT / "README.md",
    ROOT / "LICENSE",
    ROOT / "pyproject.toml",
    ROOT / "CHANGELOG.md",
    ROOT / "SECURITY.md",
    ROOT / "PLAN.md",
    ROOT / "docs" / "MARKET_RESEARCH.md",
    ROOT / "docs" / "ARCHITECTURE.md",
    ROOT / ".github" / "workflows" / "ci.yml",
]

FORBIDDEN = re.compile(r"\b(?:Holding|Corp|Corporation|Inc\.|LLC)\b")


@pytest.mark.parametrize("path", PUBLIC_FILES, ids=lambda path: path.name)
def test_public_files_exist_and_are_attributed(path: Path) -> None:
    assert path.is_file(), f"missing public file {path}"
    text = path.read_text(encoding="utf-8")
    assert "Baysöz Labs" in text
    assert "baysozlabs@proton.me" in text


@pytest.mark.parametrize("path", PUBLIC_FILES, ids=lambda path: path.name)
def test_public_files_have_no_legal_suffixes(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not FORBIDDEN.search(text), f"illegal vendor suffix in {path}"


def test_python_sources_are_attributed() -> None:
    sources = sorted((ROOT / "src").rglob("*.py"))
    assert sources
    for source in sources:
        text = source.read_text(encoding="utf-8")
        assert "Baysöz Labs" in text
        assert "baysozlabs@proton.me" in text


def test_metadata_version_and_entry_points() -> None:
    import baysoz_rwcanon

    assert baysoz_rwcanon.__version__ == "0.1.0"
    assert baysoz_rwcanon.VENDOR == "Baysöz Labs <baysozlabs@proton.me>"
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "baysoz-rwcanon" in pyproject
    assert "rwcanon" in pyproject
    assert "Baysöz Labs" in pyproject
