"""Opt-in checks against real apps, kept outside the repository.

Real app files and what they were found to contain cannot be committed: they
are third-party binaries, and the list of apps someone installs says something
about them. So these tests read a folder named by APKRADAR_REALDATA and skip
when it is not set, which is always the case in CI.

Each subfolder that holds an `expected.json` is one case:

    {
      "apk": "apk/base.apk",                 # relative to the subfolder
      "source": "where the values below come from",
      "sha256": "...",                        # of the app file
      "package": "...", "version_name": "...", "version_code": "...",
      "score": 30, "grade": "CRITICAL",
      "tracker_packages": ["..."],            # sorted
      "sensitive_permissions": ["CAMERA"],    # last segment, sorted
      "extra_eu_transfers": ["..."]           # entities, sorted
    }

The values should come from an earlier, independent run (a saved report, a
manual reading), not from the run the test checks; otherwise the test can only
confirm itself. A difference is either a regression or a deliberate change of
the rules, and in the second case the expectation is updated with a new source.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath

import pytest

from apkradar.scanner import scan

ROOT = os.environ.get("APKRADAR_REALDATA", "")

KEYS = {
    "apk", "source", "sha256", "package", "version_name", "version_code",
    "score", "grade", "tracker_packages", "sensitive_permissions", "extra_eu_transfers",
}

not_set = pytest.mark.skipif(not ROOT, reason="APKRADAR_REALDATA is not set")


def _cases() -> list:
    if not ROOT:
        return [pytest.param(None, marks=not_set, id="unset")]
    if not Path(ROOT).is_dir():
        return []  # test_the_folder_holds_cases says why
    return [pytest.param(p, id=p.name) for p in sorted(Path(ROOT).iterdir()) if (p / "expected.json").is_file()]


def _load(case: Path) -> dict:
    expected = json.loads((case / "expected.json").read_text(encoding="utf-8"))
    assert set(expected) == KEYS, f"{case.name}: keys differ from the schema: {sorted(set(expected) ^ KEYS)}"
    return expected


def _app_file(case: Path, expected: dict) -> Path:
    relative = PurePosixPath(expected["apk"])
    # Inside the case folder only: the folder is data, and data does not get
    # to point the test at any file on the machine.
    assert not relative.is_absolute() and ".." not in relative.parts and relative.parts, expected["apk"]
    return case.joinpath(*relative.parts)


@not_set
def test_the_folder_holds_cases():
    assert Path(ROOT).is_dir(), f"APKRADAR_REALDATA is not a folder: {ROOT}"
    assert [c for c in _cases() if c.values[0] is not None], f"no subfolder of {ROOT} holds an expected.json"


@pytest.mark.parametrize("case", _cases())
def test_the_app_file_is_unchanged(case):
    expected = _load(case)
    digest = hashlib.sha256(_app_file(case, expected).read_bytes()).hexdigest()
    assert digest == expected["sha256"].lower()


@pytest.mark.parametrize("case", _cases())
def test_the_audit_matches_the_recorded_one(case):
    expected = _load(case)
    result = scan(str(_app_file(case, expected)))
    assert result.error is None, result.error
    found = {
        "package": result.package_name,
        "version_name": result.version_name,
        "version_code": result.version_code,
        "score": result.score,
        "grade": result.score_label,
        "tracker_packages": sorted(t.package for t in result.trackers),
        "sensitive_permissions": sorted(p.permission.rsplit(".", 1)[-1] for p in result.sensitive_permissions),
        "extra_eu_transfers": sorted(t.entity for t in result.extra_eu_transfers),
    }
    # One comparison of the whole record, so a failure shows every field that moved.
    assert found == {key: expected[key] for key in found}
