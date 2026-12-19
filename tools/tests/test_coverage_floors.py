"""The per-file coverage floors: a new source file without a floor, and
duplicated entries, must fail rather than pass in silence."""

import importlib.util
import pathlib

_SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "check_coverage_floors.py"
_spec = importlib.util.spec_from_file_location("check_coverage_floors", _SCRIPT)
assert _spec is not None and _spec.loader is not None
floors = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(floors)


def _xml(tmp_path, classes):
    body = "".join(
        f'<class filename="{name}" line-rate="{line}" branch-rate="{branch}"/>'
        for name, line, branch in classes
    )
    path = tmp_path / "coverage.xml"
    path.write_text(
        f"<coverage><packages><package><classes>{body}</classes></package></packages></coverage>"
    )
    return path


def _floors(tmp_path, text):
    path = tmp_path / "floors.tsv"
    path.write_text(text)
    return path


def test_a_new_source_file_without_a_floor_fails(tmp_path, capsys):
    xml = _xml(tmp_path, [("src/known.cpp", 0.9, 0.9), ("src/brand_new.cpp", 0.1, 0.1)])
    tsv = _floors(tmp_path, "src/known.cpp 80 80\n")
    assert floors.main(["check", str(xml), str(tsv)]) == 1
    assert "brand_new" in capsys.readouterr().out


def test_the_entry_point_is_the_one_exemption(tmp_path):
    xml = _xml(tmp_path, [("src/known.cpp", 0.9, 0.9), ("src/main.cpp", 0.0, 0.0)])
    tsv = _floors(tmp_path, "src/known.cpp 80 80\n")
    assert floors.main(["check", str(xml), str(tsv)]) == 0


def test_a_duplicate_floor_is_refused(tmp_path):
    xml = _xml(tmp_path, [("src/known.cpp", 0.9, 0.9)])
    tsv = _floors(tmp_path, "src/known.cpp 80 80\nsrc/known.cpp 10 10\n")
    try:
        floors.main(["check", str(xml), str(tsv)])
    except ValueError:
        pass
    else:
        raise AssertionError("a duplicated floor must not silently win")


def test_a_duplicate_measurement_is_refused(tmp_path):
    xml = _xml(tmp_path, [("src/known.cpp", 0.9, 0.9), ("src/known.cpp", 0.1, 0.1)])
    tsv = _floors(tmp_path, "src/known.cpp 80 80\n")
    assert floors.main(["check", str(xml), str(tsv)]) == 1
