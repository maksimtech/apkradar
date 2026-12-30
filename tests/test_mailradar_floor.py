"""mailradar is required and locked at a version without GHSA-qv4j-hgc5-m844.

mailradar 2026.49.1 fixed the way it starts GnuPG on Windows. apkradar 2026.50.1
came out after it and still asked for `mailradar>=2026.47`, with 2026.49 in the
lock. pip leaves an installed package alone while the range allows it, so
`pip install --upgrade apkradar` kept the version with the flaw; and the Docker
image is built from the lock.

apkradar imports only `mailradar.checker`, which does not start GnuPG, but
installing apkradar also installs the `mailradar` command, which does.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXED = "2026.49.1"  # the first version outside the advisory's range


def number(version: str) -> tuple[int, ...]:
    assert re.fullmatch(r"\d+(\.\d+)+", version), f"not a release number: {version!r}"
    return tuple(int(part) for part in version.split("."))


def floor(requirements: list[str]) -> str:
    """The lowest mailradar the requirements let in. Only the plain form is read:
    a pin, an exclusion or no floor at all would need a second look at the range."""
    ours = [r for r in requirements if re.match(r"mailradar(?![\w.-])", r)]
    assert len(ours) == 1, f"mailradar has to be required once: {ours}"
    match = re.fullmatch(r"mailradar\s*>=\s*([\d.]+)", ours[0])
    assert match, f"{ours[0]!r} is not a plain `mailradar>=VERSION`"
    return match.group(1)


def is_fixed(version: str) -> bool:
    return number(version) >= number(FIXED)


def test_the_floor_shuts_out_the_versions_with_the_flaw():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    lowest = floor(project["dependencies"])
    assert is_fixed(lowest), f"pyproject.toml lets in mailradar {lowest}: GHSA-qv4j-hgc5-m844 is fixed in {FIXED}"


def test_the_lock_holds_a_version_without_the_flaw():
    packages = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]
    locked = [p["version"] for p in packages if p["name"] == "mailradar"]
    assert locked, "uv.lock has no mailradar"
    assert all(map(is_fixed, locked)), f"uv.lock holds mailradar {locked}: GHSA-qv4j-hgc5-m844 is fixed in {FIXED}"


@pytest.mark.parametrize(
    ("version", "expected"),
    [("2026.9.2", False), ("2026.47", False), ("2026.49", False), ("2026.49.1", True), ("2026.50", True)],
)
def test_versions_are_compared_as_numbers(version, expected):
    assert is_fixed(version) is expected


@pytest.mark.parametrize("requirement", ["mailradar", "mailradar==2026.49", "mailradar>=2026.47,!=2026.49"])
def test_a_requirement_that_is_not_a_plain_floor_is_refused(requirement):
    with pytest.raises(AssertionError, match="is not a plain"):
        floor(["httpx>=0.24.0", requirement])
