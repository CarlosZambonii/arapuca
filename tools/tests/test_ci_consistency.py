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
    (workflows / "ci.yml").write_text(
        f"run: pip install widget=={workflow_pin}\ncosign-release: v3.1.4\n"
    )
    (workflows / "docker.yml").write_text(
        "on:\n  pull_request:\n    paths:\n"
        '      - "src/**"\n      - "config/**"\n'
        "cosign-release: v3.1.4\n"
    )
    ansible = tmp_path / "deploy" / "ansible"
    ansible.mkdir(parents=True)
    (ansible / "site.yml").write_text(
        'arapuca_cosign_version: "v3.1.4"\n'
        'arapuca_cosign_sha256: "'
        "424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa"
        '"\n'
    )
    docker = tmp_path / "deploy" / "docker"
    docker.mkdir(parents=True)
    (docker / "Dockerfile").write_text("COPY src/ /src/\nCOPY config/ /config/\n")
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


def _docker_tree(tmp_path, dockerfile, paths):
    root = _tree(tmp_path)
    (root / "deploy" / "docker" / "Dockerfile").write_text(dockerfile)
    listed = "".join(f'      - "{path}"\n' for path in paths)
    (root / ".github" / "workflows" / "docker.yml").write_text(
        "on:\n  pull_request:\n    paths:\n" + listed + "cosign-release: v3.1.4\n"
    )
    return root


def test_copy_flags_json_and_comments_are_not_sources(tmp_path):
    root = _docker_tree(
        tmp_path,
        "# COPY secret/ /secret/\n"
        "COPY --chown=10001:10001 config/ /etc/arapuca/\n"
        'COPY ["src/", "/src/"]\n',
        ["config/**", "src/**"],
    )
    assert check_ci_consistency.check_docker_paths(root) == []


def test_copy_continuation_and_bare_directory_and_glob(tmp_path):
    root = _docker_tree(
        tmp_path,
        "COPY src \\\n     include/ \\\n     /src/\nCOPY config/*.yaml /etc/arapuca/\n",
        ["src/**", "include/**", "config/**"],
    )
    assert check_ci_consistency.check_docker_paths(root) == []


def test_copy_source_missing_from_paths_is_still_caught(tmp_path):
    root = _docker_tree(tmp_path, "COPY --chown=1:1 tools/ /tools/\n", ["src/**"])
    problems = check_ci_consistency.check_docker_paths(root)
    assert any("tools" in problem for problem in problems)


def test_every_cosign_mention_must_agree_not_only_the_first(tmp_path):
    root = _tree(tmp_path)
    ci = root / ".github" / "workflows" / "ci.yml"
    ci.write_text(ci.read_text() + "cosign-release: v9.9.9\n")
    problems = check_ci_consistency.check_cosign_version(root)
    assert any("disagree" in problem for problem in problems)


def test_the_ansible_cosign_sha_is_checked_against_the_recorded_release(tmp_path):
    root = _tree(tmp_path)
    site = root / "deploy" / "ansible" / "site.yml"
    site.write_text('arapuca_cosign_version: "v3.1.4"\narapuca_cosign_sha256: "' + "0" * 64 + '"\n')
    for name in ("ci.yml", "docker.yml"):
        workflow = root / ".github" / "workflows" / name
        workflow.write_text(workflow.read_text().replace("v1.0.0", "v3.1.4"))
    problems = check_ci_consistency.check_cosign_version(root)
    assert any("sha256" in problem for problem in problems)
