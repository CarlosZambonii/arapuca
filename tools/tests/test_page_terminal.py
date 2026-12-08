"""The page's demo terminal against the honeypot it imitates.

web/app.js answers about forty commands itself, with fixed text, so a
visitor can try the shell without connecting. Those answers were copied
from the daemon once and nothing compared them after. These tests hold the
identity values to the daemon's own sources, so a change to the fake host
on one side fails here until the other side follows.

The page's clock is frozen on purpose (it replays a captured session) and
is not compared.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[2]
PAGE = (REPO / "web" / "app.js").read_text(encoding="utf-8")
REGISTRY = (REPO / "src" / "ssh" / "command_registry.cpp").read_text(encoding="utf-8")
SSH = (REPO / "src" / "ssh" / "ssh_service.cpp").read_text(encoding="utf-8")
FILESYSTEM = (REPO / "config" / "filesystem.yaml").read_text(encoding="utf-8")


def _one(pattern: str, text: str, what: str) -> str:
    found = re.findall(pattern, text)
    assert len(found) == 1, f"expected one {what}, found {found!r}"
    return found[0]


def test_the_kernel_release_is_the_daemons():
    page = _one(r'var kernel = "([^"]+)";', PAGE, "kernel in the page's uname")
    assert f'"{page}",' in REGISTRY, "uname -r in command_registry.cpp differs"
    assert f"Linux version {page} " in FILESYSTEM, "/proc/version differs"


def test_the_kernel_build_is_the_daemons():
    page = _one(r'kernel \+\s*"\s(#\d+-Ubuntu SMP [^"]+?) x86_64', PAGE, "kernel build")
    assert f'"{page}",' in REGISTRY, "uname -v in command_registry.cpp differs"


def test_the_login_banner_is_the_daemons():
    page = _one(r'"(Welcome to Ubuntu [^"]+)"', PAGE, "welcome line in the page")
    assert f'"{page}\\r\\n"' in SSH, "the SSH login banner differs"
    release = _one(r"Welcome to Ubuntu (\S+ LTS)", page, "release in the banner")
    assert f'PRETTY_NAME="Ubuntu {release}"' in FILESYSTEM, "/etc/os-release differs"


def test_the_memory_total_is_the_daemons():
    page = _one(r'"Mem:\s+(\d+)\s', PAGE, "free's total in kB")
    meminfo = _one(r"MemTotal:\s+(\d+) kB", FILESYSTEM, "MemTotal in /proc/meminfo")
    assert page == meminfo, "free in the page and /proc/meminfo disagree"


def test_the_identity_is_root():
    page = _one(r'out\("(uid=[^"\\]+)\\n"\)', PAGE, "id output in the page")
    assert page == "uid=0(root) gid=0(root) groups=0(root)"
