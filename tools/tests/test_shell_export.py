"""The fake filesystem the page walks, and the guard that keeps it honest."""

import json
import pathlib

import shell_export

REPO = pathlib.Path(__file__).resolve().parents[2]


def _tree():
    return {
        "root": {
            "etc": {
                "type": "dir",
                "children": {
                    "hostname": {"type": "file", "content": "srv-web-03\n"},
                    "shadow": {
                        "type": "file",
                        "mode": "-rw-r-----",
                        "group": "shadow",
                        "content": "root:!:19000:0:99999:7:::\n",
                    },
                },
            },
            "tmp": {"type": "dir", "mode": "drwxrwxrwt"},
        }
    }


def test_build_flattens_the_tree_to_absolute_paths():
    files = shell_export.build(_tree())["files"]
    assert set(files) == {"/", "/etc", "/etc/hostname", "/etc/shadow", "/tmp"}
    assert files["/etc/hostname"]["content"] == "srv-web-03\n"
    assert files["/etc/hostname"]["size"] == len("srv-web-03\n")


def test_build_lists_children_in_order():
    files = shell_export.build(_tree())["files"]
    assert files["/"]["children"] == ["etc", "tmp"]
    assert files["/etc"]["children"] == ["hostname", "shadow"]


def test_build_applies_the_same_defaults_as_the_daemon():
    # include/arapuca/ssh/vfs.hpp: root:root, a fixed mtime, and the mode a
    # node gets when it does not say.
    files = shell_export.build(_tree())["files"]
    assert files["/etc"]["mode"] == shell_export.DIR_MODE
    assert files["/etc/hostname"]["mode"] == shell_export.FILE_MODE
    assert files["/tmp"]["mode"] == "drwxrwxrwt"  # the node's own
    assert files["/etc/shadow"]["group"] == "shadow"
    assert files["/etc/hostname"]["owner"] == "root"
    assert files["/etc/hostname"]["mtime"] == shell_export.DEFAULT_MTIME


def test_build_truncates_a_file_too_large_for_a_phone():
    tree = {"root": {"big": {"type": "file", "content": "x" * (shell_export.MAX_FILE_BYTES + 50)}}}
    entry = shell_export.build(tree)["files"]["/big"]
    assert entry["content"].endswith(shell_export.TRUNCATION_NOTE)
    ceiling = shell_export.MAX_FILE_BYTES + len(shell_export.TRUNCATION_NOTE)
    assert len(entry["content"]) <= ceiling


def test_build_truncates_by_bytes_not_characters():
    # "é" is two bytes in UTF-8. A character count would let a file of them
    # through at twice the budget; a byte cut that lands inside one must not
    # leave half a character on the page.
    limit = shell_export.MAX_FILE_BYTES
    content = "a" * (limit - 1) + "é" + "b" * 10
    entry = shell_export.build({"root": {"big": {"type": "file", "content": content}}})["files"][
        "/big"
    ]
    # The "é" straddles the cut at limit - 1, so it is dropped whole.
    assert entry["content"] == "a" * (limit - 1) + shell_export.TRUNCATION_NOTE
    assert len(entry["content"].encode("utf-8")) == limit - 1 + len(
        shell_export.TRUNCATION_NOTE.encode("utf-8")
    )
    entry["content"].encode("utf-8").decode("utf-8")  # no half character survives


def test_build_truncates_a_multibyte_tail_cleanly():
    # A file that is all two byte characters: the cut lands mid character.
    content = "é" * (shell_export.MAX_FILE_BYTES // 2 + 10)
    entry = shell_export.build({"root": {"big": {"type": "file", "content": content}}})["files"][
        "/big"
    ]
    head = entry["content"][: -len(shell_export.TRUNCATION_NOTE)]
    assert head == "é" * (shell_export.MAX_FILE_BYTES // 2)
    assert len(head.encode("utf-8")) == shell_export.MAX_FILE_BYTES


def test_build_takes_the_hostname_from_the_filesystem():
    tree = _tree()
    tree["root"]["etc"]["children"]["hostname"]["content"] = "other-host\n"
    assert shell_export.build(tree)["hostname"] == "other-host"


def test_build_without_a_hostname_file_keeps_the_daemon_default():
    tree = {"root": {"etc": {"type": "dir", "children": {}}}}
    assert shell_export.build(tree)["hostname"] == "srv-web-03"


def test_build_renames_the_host_when_told_to():
    # A sensor configured as another host: the export renames it in every
    # file, as Vfs::rename_host does for the daemon, so the page and the
    # honeypot do not name different hosts.
    tree = _tree()
    tree["root"]["etc"]["children"]["hosts"] = {
        "type": "file",
        "content": "127.0.0.1 localhost\n127.0.1.1 srv-web-03\n",
    }
    payload = shell_export.build(tree, hostname="srv-au-01")
    assert payload["hostname"] == "srv-au-01"
    assert payload["files"]["/etc/hostname"]["content"] == "srv-au-01\n"
    assert payload["files"]["/etc/hosts"]["content"] == (
        "127.0.0.1 localhost\n127.0.1.1 srv-au-01\n"
    )
    assert payload["files"]["/etc/shadow"]["content"].startswith("root:!:19000")


def test_the_committed_export_matches_the_filesystem_the_daemon_loads():
    """The page claims its terminal answers what the honeypot would answer.

    That is only true while web/data/shell.json is what config/filesystem.yaml
    says. Regenerate with `python tools/shell_export.py` when this fails.
    """
    yaml = __import__("yaml")
    source = REPO / "config" / "filesystem.yaml"
    committed = REPO / "web" / "data" / "shell.json"

    expected = shell_export.build(yaml.safe_load(source.read_text(encoding="utf-8")))
    actual = json.loads(committed.read_text(encoding="utf-8"))
    assert actual == expected


def test_links_and_program_sizes_reach_the_page() -> None:
    tree = {
        "root": {
            "bin": {"type": "link", "target": "usr/bin"},
            "ls": {"type": "file", "mode": "-rwxr-xr-x", "size": 138208, "elf": True},
        }
    }
    files = shell_export.build(tree)["files"]
    assert files["/bin"]["link"] == "usr/bin"
    assert files["/bin"]["mode"] == shell_export.LINK_MODE
    assert files["/bin"]["size"] == len("usr/bin")
    # The page has no use for the ELF header bytes, only for the size.
    assert files["/ls"]["content"] == ""
    assert files["/ls"]["size"] == 138208


def test_a_truncated_file_keeps_its_real_size():
    tree = {"root": {"big": {"type": "file", "content": "x" * 20000}}}
    payload = shell_export.build(tree)
    entry = payload["files"]["/big"]
    assert entry["size"] == 20000
    assert "truncated" in entry["content"]


def test_a_child_name_that_collides_or_escapes_is_refused():
    for name in ("a/b", ".", ".."):
        tree = {"root": {name: {"type": "file", "content": "x"}}}
        try:
            shell_export.build(tree)
        except SystemExit:
            pass
        else:
            raise AssertionError(f"child name {name!r} must be refused")


def test_renaming_the_host_renames_link_targets():
    tree = {
        "root": {
            "etc": {
                "type": "dir",
                "children": {
                    "hostname": {"type": "file", "content": "srv-old\n"},
                    "link": {"type": "link", "target": "/srv/srv-old/data"},
                },
            }
        }
    }
    payload = shell_export.build(tree, hostname="srv-new")
    assert payload["files"]["/etc/link"]["link"] == "/srv/srv-new/data"
