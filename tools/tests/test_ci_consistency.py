"""The CI consistency check: pins against locks, inline workflow pins
against requirements, and the fuzz target list against the nightly matrix.
Each drift it catches happened once; these pin the catching."""

import importlib.util
import pathlib

_SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "check_ci_consistency.py"
_spec = importlib.util.spec_from_file_location("check_ci_consistency", _SCRIPT)
assert _spec is not None and _spec.loader is not None
check_ci_consistency = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_ci_consistency)


def _tree(tmp_path, *, lock_version="1.0", workflow_pin="1.0", nightly=("alpha", "beta")):
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools" / "requirements.txt").write_text("widget==1.0\n")
    (tmp_path / "tools" / "requirements.lock").write_text(
        f"widget=={lock_version} \\\n    --hash=sha256:abc\n"
    )
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(f"run: pip install widget=={workflow_pin}\n")
    matrix = "".join(f"          - {target}\n" for target in nightly)
    (workflows / "fuzz-nightly.yml").write_text(f"        target:\n{matrix}")
    fuzz = tmp_path / "tests" / "fuzz"
    fuzz.mkdir(parents=True)
    (fuzz / "CMakeLists.txt").write_text(
        "set(ARAPUCA_FUZZ_TARGETS\n    alpha        # 1\n    beta)        # 2\n"
    )
    return tmp_path


def test_a_consistent_tree_passes(tmp_path):
    assert check_ci_consistency.check(_tree(tmp_path)) == []


def test_a_lock_left_behind_by_its_pin_is_caught(tmp_path):
    problems = check_ci_consistency.check(_tree(tmp_path, lock_version="0.9"))
    assert any("regenerate the lock" in problem for problem in problems)


def test_an_inline_workflow_pin_that_disagrees_is_caught(tmp_path):
    problems = check_ci_consistency.check(_tree(tmp_path, workflow_pin="0.9"))
    assert any("ci.yml installs widget==0.9" in problem for problem in problems)


def test_a_fuzz_target_missing_from_the_nightly_is_caught(tmp_path):
    problems = check_ci_consistency.check(_tree(tmp_path, nightly=("alpha",)))
    assert any("beta is not in the nightly" in problem for problem in problems)


def test_the_repository_itself_agrees():
    root = pathlib.Path(__file__).resolve().parents[2]
    assert check_ci_consistency.check(root) == []
    assert len(check_ci_consistency.fuzz_targets(root)) == 18
