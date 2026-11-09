"""Dependency inputs and the (not yet satisfied) hashed-lock gate.

Real hashed locks must be generated in the authorized Windows VM with the
deployment Python version. Nothing here installs packages, contacts PyPI or
fabricates a lock; an unpinned ``requirements.txt`` is reported as an
INCOMPLETE lock gate (a skip with an explicit reason), never as a pass.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Set, Tuple

import pytest

REPO = Path(__file__).resolve().parent.parent
RUNTIME_IN = REPO / "requirements.in"
DEV_IN = REPO / "requirements-dev.in"
RUNTIME_LOCK = REPO / "requirements.txt"
DEV_LOCK = REPO / "requirements-dev.txt"

RUNTIME_PACKAGES = {"fastapi", "uvicorn", "jinja2", "pydantic", "python-multipart",
                    "openai", "python-dotenv"}
DEV_ONLY_PACKAGES = {"pytest", "pip-tools"}

_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_PINNED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]+\])?==[^\s=;,]+")
_HASH = re.compile(r"--hash=sha256:[0-9a-f]{64}")


def logical_lines(text: str) -> List[str]:
    """Join backslash continuations and drop comments and blank lines."""
    lines, current = [], ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if current:
            current += " " + stripped.rstrip("\\").strip()
        elif stripped and not stripped.startswith("#"):
            current = stripped.rstrip("\\").strip()
        else:
            continue
        if not stripped.endswith("\\"):
            lines.append(current)
            current = ""
    if current:
        lines.append(current)
    return [ln.split(" #")[0].strip() for ln in lines]


def requirement_lines(path: Path) -> List[str]:
    return [ln for ln in logical_lines(path.read_text(encoding="utf-8"))
            if not ln.startswith("-")]


def package_names(path: Path) -> Set[str]:
    names = set()
    for line in requirement_lines(path):
        match = _NAME.match(line)
        if match:
            names.add(match.group(1).lower().replace("_", "-"))
    return names


def lock_status(path: Path) -> Tuple[bool, List[str]]:
    """(complete, problems). Complete means every requirement is pinned with
    == and carries at least one sha256 hash, and there is at least one."""
    problems: List[str] = []
    lines = requirement_lines(path)
    if not lines:
        problems.append("no requirements")
    for line in lines:
        if not _PINNED.match(line):
            problems.append(f"not pinned with ==: {line.split()[0]}")
        if not _HASH.search(line):
            problems.append(f"no sha256 hash: {line.split()[0]}")
    return (not problems), problems


# ------------------------- classifier (synthetic files) -------------------

GOOD = ("fastapi==0.115.0 \\\n    --hash=sha256:" + "a" * 64 + " \\\n"
        "    --hash=sha256:" + "b" * 64 + "\n"
        "# comment\njinja2==3.1.4 --hash=sha256:" + "c" * 64 + "\n")


def test_classifier_accepts_a_pinned_hashed_file(tmp_path):
    path = tmp_path / "lock.txt"
    path.write_text(GOOD)
    assert lock_status(path) == (True, [])


@pytest.mark.parametrize("text", [
    "fastapi>=0.110\nuvicorn[standard]>=0.29\n",                 # shape of the current file
    "fastapi\nuvicorn\n",
    "fastapi==0.115.0\n",                                        # pinned, no hash
    "fastapi>=0.115.0 --hash=sha256:" + "a" * 64 + "\n",         # hash, not pinned
    "fastapi==0.115.0 --hash=sha256:short\n",                    # malformed hash
    "# only a comment\n\n",                                      # empty
    GOOD + "extra-pkg>=1.0\n",                                   # one bad line spoils it
])
def test_classifier_rejects_incomplete_locks(tmp_path, text):
    path = tmp_path / "lock.txt"
    path.write_text(text)
    complete, problems = lock_status(path)
    assert complete is False and problems


# ------------------------------ input structure ---------------------------

def test_runtime_input_has_runtime_packages_only():
    names = package_names(RUNTIME_IN)
    assert names == RUNTIME_PACKAGES
    assert not names & DEV_ONLY_PACKAGES


def test_runtime_input_uses_plain_uvicorn():
    lines = requirement_lines(RUNTIME_IN)
    uvicorn = [ln for ln in lines if ln.lower().startswith("uvicorn")]
    assert len(uvicorn) == 1 and "[" not in uvicorn[0]


def test_runtime_input_does_not_include_other_files():
    assert not any(ln.startswith(("-r", "-c")) for ln in
                   logical_lines(RUNTIME_IN.read_text(encoding="utf-8")))


def test_dev_input_is_constrained_by_the_runtime_lock_and_is_dev_only():
    text = DEV_IN.read_text(encoding="utf-8")
    options = [ln for ln in logical_lines(text) if ln.startswith("-")]
    assert options == ["-c requirements.txt"]
    names = package_names(DEV_IN)
    assert names == DEV_ONLY_PACKAGES
    assert not names & RUNTIME_PACKAGES


def test_compile_commands_are_documented_in_inputs_and_readme():
    runtime = RUNTIME_IN.read_text(encoding="utf-8")
    dev = DEV_IN.read_text(encoding="utf-8")
    readme = (REPO / "Readme.md").read_text(encoding="utf-8")
    assert ("pip-compile --generate-hashes --strip-extras requirements.in "
            "-o requirements.txt") in runtime
    assert ("pip-compile --generate-hashes --allow-unsafe --strip-extras requirements-dev.in "
            "-o requirements-dev.txt") in dev
    assert "pip install --require-hashes" in runtime and "--require-hashes" in dev
    for command in ("pip-compile --generate-hashes --strip-extras requirements.in",
                    "pip-compile --generate-hashes --allow-unsafe --strip-extras requirements-dev.in",
                    "pip install --require-hashes -r requirements.txt -r requirements-dev.txt"):
        assert command in readme


def test_no_fabricated_dev_lock():
    if DEV_LOCK.exists():
        complete, problems = lock_status(DEV_LOCK)
        assert complete, f"requirements-dev.txt exists but is not a real lock: {problems}"


def test_readme_states_lock_gate_incomplete_while_runtime_file_is_unlocked():
    complete, _ = lock_status(RUNTIME_LOCK) if RUNTIME_LOCK.exists() else (False, [])
    readme = (REPO / "Readme.md").read_text(encoding="utf-8")
    if not complete:
        assert "INCOMPLETE" in readme and "not a lock" in readme


# ------------------- documentation accuracy (Task 0) -----------------------

def _rollback_section() -> str:
    readme = (REPO / "Readme.md").read_text(encoding="utf-8")
    start = readme.index("### Rolling back")
    end = readme.index("\n---", start)
    return " ".join(readme[start:end].split()).lower()


def test_readme_rollback_requires_restoring_backup_and_matching_code_together():
    readme = " ".join((REPO / "Readme.md").read_text(encoding="utf-8").split()).lower()
    section = _rollback_section()
    assert "safe at any time" not in readme
    assert "restore the matching pre-migration database backup" in section
    assert "matching code version and a matching database together" in section
    assert "refuses" in section and "newer" in section
    assert "stop seaia" in section and "verify compatibility before startup" in section


def test_dependency_inputs_do_not_claim_the_locks_are_missing():
    for path in (RUNTIME_IN, DEV_IN):
        text = path.read_text(encoding="utf-8").lower()
        assert "not yet a lock" not in text
        assert "does not exist yet" not in text
        assert "unpinned" not in text


# ----------------------------- the actual gate ----------------------------

def test_hashed_lock_gate():
    """REQUIRED GATE for Task 7: real hashed locks generated in the Windows VM.

    While requirements.txt is unpinned or unhashed this test SKIPS with an
    explicit reason (reported by ``-ra``). It never passes an unpinned file
    off as a valid lock.
    """
    if not RUNTIME_LOCK.exists():
        pytest.skip("REQUIRED GATE INCOMPLETE: requirements.txt does not exist; "
                    "generate the hashed lock in the authorized Windows VM")
    complete, problems = lock_status(RUNTIME_LOCK)
    if not complete:
        pytest.skip("REQUIRED GATE INCOMPLETE: requirements.txt is not a hashed "
                    f"lock ({len(problems)} problem(s), e.g. {problems[0]}); "
                    "generate it with pip-compile --generate-hashes in the "
                    "authorized Windows VM")
    names = package_names(RUNTIME_LOCK)
    assert RUNTIME_PACKAGES <= names                      # every runtime input is locked
    assert not names & DEV_ONLY_PACKAGES                  # no dev tools in the runtime lock
    assert DEV_LOCK.exists(), "runtime lock exists but requirements-dev.txt does not"
    dev_complete, dev_problems = lock_status(DEV_LOCK)
    assert dev_complete, dev_problems
    assert DEV_ONLY_PACKAGES <= package_names(DEV_LOCK)
