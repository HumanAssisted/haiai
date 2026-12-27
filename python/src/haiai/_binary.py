"""
Locate and execute the bundled haiai Rust CLI binary.

Resolution order:
1. HAIAI_BINARY_PATH environment variable
2. Bundled binary in haiai/bin/ (installed via platform-specific wheel)
3. Project-local binary: walk up from cwd looking for .cargo-local/bin/haiai
4. Binary on system PATH (only if version matches the SDK)
"""

import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

# Must match the version in pyproject.toml.
_SDK_VERSION = "0.4.1"

# Maps (system, machine) to the binary name used in the wheel
_PLATFORM_BINARY = {
    ("Darwin", "arm64"): "haiai",
    ("Darwin", "x86_64"): "haiai",
    ("Linux", "x86_64"): "haiai",
    ("Linux", "aarch64"): "haiai",
    ("Windows", "AMD64"): "haiai.exe",
}

_VERSION_RE = re.compile(r"haiai (\d+\.\d+\.\d+)")
_PROBE_ENV_VAR = "_HAIAI_BINARY_PROBE"


def _current_script_path() -> Path | None:
    """Resolve sys.argv[0] if it points to an existing file on disk."""
    argv0 = sys.argv[0] if sys.argv else ""
    if not argv0:
        return None
    raw = Path(argv0)
    if not raw.is_file():
        located = shutil.which(argv0)
        if not located:
            return None
        raw = Path(located)
    try:
        return raw.resolve()
    except OSError:
        return raw


def _is_python_wrapper_script(candidate: Path) -> bool:
    """Return True if *candidate* is a console-script wrapper for haiai._binary."""
    try:
        st = candidate.stat()
        if not stat.S_ISREG(st.st_mode):
            return False
        with candidate.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return False
    return head.startswith(b"#!") and b"haiai._binary" in head


def _is_self_wrapper(candidate: Path, self_path: Path | None) -> bool:
    """Return True if *candidate* resolves to the running script or a haiai._binary wrapper."""
    if self_path is not None:
        try:
            if candidate.resolve() == self_path:
                return True
        except OSError:
            pass
    return _is_python_wrapper_script(candidate)


def _find_in_directory(directory: Path, cmd: str) -> Path | None:
    """Find executable *cmd* directly inside *directory* without consulting CWD."""
    if sys.platform == "win32":
        pathext = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep)
        has_ext = Path(cmd).suffix != ""
        names = [cmd] if has_ext else [cmd, *(f"{cmd}{ext}" for ext in pathext if ext)]
    else:
        names = [cmd]

    for name in names:
        candidate = directory / name
        try:
            st = candidate.stat()
            if stat.S_ISREG(st.st_mode) and os.access(candidate, os.X_OK):
                return candidate
        except OSError:
            continue
    return None


def _iter_path_binaries(cmd: str) -> list[Path]:
    """Return executable candidates for *cmd* on PATH in search order.

    Starts with ``shutil.which(cmd)`` so tests patching ``shutil.which`` continue
    to work, then scans remaining PATH directories so a Python wrapper earlier on
    PATH cannot shadow a real native binary later on PATH.
    """
    seen: set[Path] = set()
    candidates: list[Path] = []

    def _add(raw: str | Path | None) -> None:
        if not raw:
            return
        raw_str = str(raw)
        # Preserve an absolute path when a relative PATH entry (such as `.`) produced
        # `./haiai`, which Path("./haiai") would otherwise normalize to bare `haiai`.
        p = (
            Path(os.path.abspath(raw_str))
            if not os.path.isabs(raw_str)
            else Path(raw_str)
        )
        try:
            key = p.resolve()
        except OSError:
            key = p
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    first = shutil.which(cmd)
    _add(first)

    if first is not None:
        path_env = os.environ.get("PATH", "")
        if path_env:
            for entry in path_env.split(os.pathsep):
                # On POSIX an empty PATH component means the current directory; on
                # Windows empty components are ignored.
                if not entry:
                    if sys.platform == "win32":
                        continue
                    directory = Path.cwd().resolve()
                else:
                    directory = Path(os.path.abspath(entry))
                _add(_find_in_directory(directory, cmd))

    return candidates


def _get_binary_version(binary: Path) -> str | None:
    """Run `haiai --version` and return the version string, or None on failure."""
    env = os.environ.copy()
    env[_PROBE_ENV_VAR] = "1"
    try:
        out = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
        )
        if out.returncode != 0:
            return None
        m = _VERSION_RE.search(out.stdout)
        return m.group(1) if m else None
    except Exception:
        return None


def _walk_up_for_cargo_local(bin_name: str) -> Path | None:
    """Walk up from cwd looking for .cargo-local/bin/<bin_name>."""
    cur = Path.cwd().resolve()
    for _ in range(20):  # cap depth
        candidate = cur / ".cargo-local" / "bin" / bin_name
        if candidate.is_file():
            return candidate
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def find_binary() -> Path | None:
    """Find the haiai binary, returning its path or None."""
    bin_name = _PLATFORM_BINARY.get((platform.system(), platform.machine()), "haiai")

    # 1. Environment override (trusted -- skip version check)
    env_path = os.environ.get("HAIAI_BINARY_PATH")
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p

    # 2. Bundled binary in package
    bundled = Path(__file__).parent / "bin" / bin_name
    if bundled.is_file():
        return bundled

    # 3. Project-local .cargo-local/bin/haiai
    local = _walk_up_for_cargo_local(bin_name)
    if local:
        return local

    # 4. System PATH -- only accept if major.minor matches the SDK
    if os.environ.get(_PROBE_ENV_VAR) == "1":
        return None

    self_path = _current_script_path()
    sdk_major_minor = ".".join(_SDK_VERSION.split(".")[:2])
    for p in _iter_path_binaries("haiai"):
        if _is_self_wrapper(p, self_path):
            continue
        ver = _get_binary_version(p)
        if ver and ".".join(ver.split(".")[:2]) == sdk_major_minor:
            return p
        # Version mismatch -- warn and continue checking later PATH entries
        if ver:
            print(
                f"haiai: skipping PATH binary {p} (v{ver}) -- "
                f"SDK requires v{sdk_major_minor}.x",
                file=sys.stderr,
            )

    return None


def run_binary(extra_args: list[str] | None = None) -> int:
    """Find and exec the haiai binary with sys.argv (or extra_args).

    Returns the process exit code. Raises FileNotFoundError if no binary found.
    """
    if os.environ.get(_PROBE_ENV_VAR) == "1":
        raise FileNotFoundError(
            "haiai binary probe invoked the Python wrapper recursively; "
            "no native haiai binary is available."
        )

    binary = find_binary()
    if binary is None:
        raise FileNotFoundError(
            f"haiai binary not found for {platform.system()}-{platform.machine()}. "
            "Install a platform-specific wheel or set HAIAI_BINARY_PATH."
        )

    self_path = _current_script_path()
    if self_path is not None:
        try:
            same_as_self = binary.resolve() == self_path
        except OSError:
            same_as_self = False
        if same_as_self:
            raise FileNotFoundError(
                f"Refusing to exec Python wrapper {binary} recursively; "
                "install a platform-specific wheel or set HAIAI_BINARY_PATH."
            )

    args = extra_args if extra_args is not None else sys.argv[1:]

    if sys.platform != "win32":
        # On Unix, exec replaces the process
        os.execv(str(binary), [str(binary)] + args)
        # unreachable
    else:
        # On Windows, use subprocess
        result = subprocess.run([str(binary)] + args)
        return result.returncode

    return 0  # unreachable on Unix


def main() -> None:
    """Entry point for the `haiai` console script — delegates to the Rust binary."""
    sys.exit(run_binary())


def main_mcp() -> None:
    """Entry point for `haiai mcp` — delegates to `haiai mcp`."""
    sys.exit(run_binary(extra_args=["mcp"] + sys.argv[1:]))
