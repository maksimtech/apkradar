"""
Which adb `observe-device` starts: the one in a folder PATH names in full, or the
one `--adb` gives the path of, and no other.

Every adb here is a stand-in built by the test. It writes its own path to a file
when it is started and answers with a fixed text, without reading its input. No
phone is looked for and no adb server is started. The last test alone starts the
installed adb, to ask for its version, which needs neither.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from apkradar import device
from apkradar.cli import app

WINDOWS = sys.platform == "win32"
SUFFIX = ".exe" if WINDOWS else ""
MARKS = "APKRADAR_TEST_MARKS"
ANSWER = "stand-in adb"

# Windows starts a bare name only from an .exe, so a script will not do there
CSHARP = f"""
using System; using System.IO; using System.Reflection;
class StandIn {{ static int Main() {{
  File.AppendAllText(Environment.GetEnvironmentVariable("{MARKS}"),
                     Assembly.GetExecutingAssembly().Location + Environment.NewLine);
  Console.Write("{ANSWER}");
  return 0; }} }}
"""
SHELL = f"""#!/bin/sh
printf '%s\\n' "$0" >>"${MARKS}"
printf '%s' '{ANSWER}'
"""


@pytest.fixture(scope="session")
def stand_in(tmp_path_factory) -> Path:
    """The program every adb of this file is a copy of."""
    folder = tmp_path_factory.mktemp("stand-in")
    if not WINDOWS:
        program = folder / "standin"
        program.write_text(SHELL, encoding="utf-8", newline="\n")
        program.chmod(0o755)
        return program
    # The C# compiler that is part of Windows (.NET Framework 4)
    compiler = Path(os.environ["SYSTEMROOT"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
    source, program = folder / "standin.cs", folder / "standin.exe"
    source.write_text(CSHARP, encoding="utf-8")
    subprocess.run([str(compiler), "/nologo", f"/out:{program}", str(source)],
                   check=True, capture_output=True, timeout=120)
    return program


class Folders:
    """The folder a test runs in, another one, and which stand-ins were started."""

    def __init__(self, root: Path, stand_in: Path):
        self.stand_in = stand_in
        self.here = root / "downloads"
        # A space in the path, as in C:\Program Files\Android\platform-tools
        self.installed = root / "Program Files" / "Android" / "platform-tools"
        self.marks = root / "marks.txt"
        for folder in (self.here, self.here / "tools", self.installed):
            folder.mkdir(parents=True)

    def put(self, folder: Path) -> Path:
        return Path(shutil.copy(self.stand_in, folder / f"adb{SUFFIX}"))

    @property
    def started(self) -> list[Path]:
        if not self.marks.exists():
            return []
        return [Path(line) for line in self.marks.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def folders(tmp_path, stand_in, monkeypatch) -> Folders:
    """A current folder that holds an adb, with PATH naming no folder that exists."""
    made = Folders(tmp_path, stand_in)
    made.put(made.here)
    made.put(made.here / "tools")
    monkeypatch.setenv(MARKS, str(made.marks))
    # Set to anything, it changes how Windows looks a bare name up
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path / "missing"))
    monkeypatch.chdir(made.here)
    return made


def _observe(folders: Folders, *extra: str):
    return CliRunner().invoke(app, ["observe-device", "com.example.app", "--out", str(folders.here / "out"), *extra],
                              terminal_width=300)


# How an adb is asked for by its bare name
NAMES = {
    "the default": (),
    "by name": (("adb",),),
    "by file name": ((f"adb{SUFFIX}",),),
}

# What PATH says before the folders that are really there
ENTRIES = {
    "nothing": None,
    "empty": "",
    "dot": ".",
    "relative": "tools",
}


def _path(folders: Folders, entry: str, *after: Path) -> str:
    first = [] if ENTRIES[entry] is None else [ENTRIES[entry]]
    return os.pathsep.join([*first, *map(str, after)]) or str(folders.here.parent / "missing")


def test_the_stand_in_leaves_a_mark_when_it_is_started(folders):
    """The control: without it, "no mark" below could mean the stand-in does not work."""
    program = folders.here / f"adb{SUFFIX}"
    done = subprocess.run([str(program)], capture_output=True, timeout=30)

    assert done.stdout.decode() == ANSWER
    assert folders.started == [program]


@pytest.mark.skipif(not WINDOWS, reason="only Windows looks a bare name up in the current folder with PATH silent")
def test_windows_starts_a_bare_name_from_the_current_folder(folders):
    """The control of the "nothing" cases: the system, asked for a bare name, does start the one that is here."""
    subprocess.run(["adb"], capture_output=True, timeout=30)

    assert folders.started == [folders.here / "adb.exe"]


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("name", NAMES)
def test_no_program_of_the_current_folder_is_started(folders, monkeypatch, name, entry):
    monkeypatch.setenv("PATH", _path(folders, entry))

    with pytest.raises(device.DeviceError, match="cannot run adb"):
        device.Device(*NAMES[name]).adb("version")
    assert folders.started == []


@pytest.mark.parametrize("entry", ENTRIES)
def test_the_command_without_adb_stops_and_says_so(folders, monkeypatch, entry):
    """No adb in PATH: exit code 1, nothing started, and no report as if a phone had been read."""
    monkeypatch.setenv("PATH", _path(folders, entry))

    outcome = _observe(folders)

    assert outcome.exit_code == 1, outcome.output
    assert "cannot run adb" in outcome.output and "--adb" in outcome.output
    assert "Hosts contacted" not in outcome.output and "Brought back" not in outcome.output
    assert folders.started == []


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("name", NAMES)
def test_the_installed_program_is_started_from_its_full_path(folders, monkeypatch, name, entry):
    """The inverse: adb is still found, in a folder with a space in its name, whatever PATH says before it."""
    installed = folders.put(folders.installed)
    monkeypatch.setenv("PATH", _path(folders, entry, folders.installed))

    assert device.Device(*NAMES[name], serial="NONE").shell("id").stdout == ANSWER
    assert folders.started == [installed]


def test_the_command_starts_the_installed_program(folders, monkeypatch):
    installed = folders.put(folders.installed)
    monkeypatch.setenv("PATH", str(folders.installed))

    outcome = _observe(folders)

    # The stand-in lists no app: the run ends there, after that one call
    assert outcome.exit_code == 1 and "is not installed on the device" in outcome.output
    assert folders.started == [installed]


def test_a_folder_path_names_in_full_counts_even_when_it_is_the_current_one(folders, monkeypatch):
    """Naming it in full in PATH is the user's choice, as in Go's os/exec since 1.19."""
    monkeypatch.setenv("PATH", str(folders.here))

    assert device.Device().adb("version").stdout == ANSWER
    assert folders.started == [folders.here / f"adb{SUFFIX}"]


def test_a_path_given_with_adb_is_the_one_started(folders, monkeypatch):
    """--adb with a path is not looked up: that program is started, whatever PATH holds."""
    folders.put(folders.installed)
    monkeypatch.setenv("PATH", str(folders.installed))
    given = folders.here / "tools" / f"adb{SUFFIX}"

    _observe(folders, "--adb", str(given))
    _observe(folders, "--adb", os.path.join("tools", f"adb{SUFFIX}"))

    assert [program.resolve() for program in folders.started] == [given.resolve()] * 2


@pytest.mark.skipif(shutil.which("adb") is None, reason="adb is not installed on this machine")
def test_the_adb_installed_on_this_machine_is_found(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    monkeypatch.setenv("ANDROID_USER_HOME", str(empty))

    program = device._program("adb")

    assert os.path.isabs(program)
    assert os.path.samefile(program, shutil.which("adb"))
    done = subprocess.run([program, "version"], capture_output=True, timeout=30)
    assert done.stdout.startswith(b"Android Debug Bridge")
