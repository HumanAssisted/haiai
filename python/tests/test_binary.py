"""Tests for the binary wrapper module."""

import platform
import sys
from pathlib import Path
from unittest.mock import patch

import pytest


def test_binary_module_imports():
    """_binary module should import without errors."""


def test_find_binary_env_override(tmp_path):
    """HAIAI_BINARY_PATH env var should take precedence."""
    from haiai._binary import find_binary

    fake_bin = tmp_path / "haiai"
    fake_bin.write_text("#!/bin/sh\necho test")
    fake_bin.chmod(0o755)

    with patch.dict("os.environ", {"HAIAI_BINARY_PATH": str(fake_bin)}):
        result = find_binary()
        assert result == fake_bin


def test_find_binary_env_override_missing():
    """HAIAI_BINARY_PATH pointing to nonexistent file should be skipped."""
    from haiai._binary import find_binary

    with patch.dict("os.environ", {"HAIAI_BINARY_PATH": "/nonexistent/haiai"}):
        # Should not return the nonexistent path — may return None or a fallback
        result = find_binary()
        assert result is None or str(result) != "/nonexistent/haiai"


def test_find_binary_bundled(tmp_path):
    """Should find binary in the package bin/ directory."""
    from haiai import _binary

    system = platform.system()
    machine = platform.machine()
    bin_name = _binary._PLATFORM_BINARY.get((system, machine))
    if bin_name is None:
        pytest.skip(f"No binary mapping for {system}-{machine}")

    fake_bin = tmp_path / bin_name
    fake_bin.write_text("#!/bin/sh\necho test")
    fake_bin.chmod(0o755)

    with patch.dict("os.environ", {}, clear=False):
        # Remove env override if set
        import os

        os.environ.pop("HAIAI_BINARY_PATH", None)

        with patch.object(_binary, "__file__", str(tmp_path / "_binary.py")):
            # Patch __file__ so bin/ resolves to tmp_path/bin/
            # Actually, _binary looks for Path(__file__).parent / "bin" / bin_name
            # So we need tmp_path / "bin" / bin_name
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            bundled = bin_dir / bin_name
            bundled.write_text("#!/bin/sh\necho test")
            bundled.chmod(0o755)

            result = _binary.find_binary()
            assert result is not None


def test_find_binary_returns_none_when_nothing_available():
    """Should return None when no binary is available anywhere."""
    from haiai._binary import find_binary

    with patch.dict("os.environ", {}, clear=False):
        import os

        os.environ.pop("HAIAI_BINARY_PATH", None)

        with patch("shutil.which", return_value=None):
            # Also ensure bundled doesn't exist
            with patch("pathlib.Path.is_file", return_value=False):
                result = find_binary()
                assert result is None


def test_platform_binary_covers_common_platforms():
    """All 5 target platforms should have binary name mappings."""
    from haiai._binary import _PLATFORM_BINARY

    expected = [
        ("Darwin", "arm64"),
        ("Darwin", "x86_64"),
        ("Linux", "x86_64"),
        ("Linux", "aarch64"),
        ("Windows", "AMD64"),
    ]
    for key in expected:
        assert key in _PLATFORM_BINARY, f"Missing platform: {key}"


def test_main_raises_when_no_binary():
    """main() should raise FileNotFoundError when no binary exists."""
    from haiai._binary import main

    with patch("haiai._binary.find_binary", return_value=None):
        with pytest.raises(FileNotFoundError, match="haiai binary not found"):
            main()


# ---------------------------------------------------------------------------
# Resolution logic tests
# ---------------------------------------------------------------------------


def _make_stub(p: Path, version: str = "0.2.0") -> Path:
    """Create a stub haiai binary that prints the given version string."""
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f'#!/bin/sh\necho "haiai {version}"\n')
    p.chmod(0o755)
    return p


class TestWalkUpForCargoLocal:
    """Tests for _walk_up_for_cargo_local (step 3)."""

    def test_finds_in_cwd(self, tmp_path):
        from haiai._binary import _walk_up_for_cargo_local

        stub = _make_stub(tmp_path / ".cargo-local" / "bin" / "haiai")

        with patch.object(Path, "cwd", return_value=tmp_path):
            assert _walk_up_for_cargo_local("haiai") == stub

    def test_finds_in_ancestor(self, tmp_path):
        from haiai._binary import _walk_up_for_cargo_local

        stub = _make_stub(tmp_path / ".cargo-local" / "bin" / "haiai")
        nested = tmp_path / "a" / "b" / "c"
        nested.mkdir(parents=True)

        with patch.object(Path, "cwd", return_value=nested):
            assert _walk_up_for_cargo_local("haiai") == stub

    def test_returns_none_when_absent(self, tmp_path):
        from haiai._binary import _walk_up_for_cargo_local

        with patch.object(Path, "cwd", return_value=tmp_path):
            assert _walk_up_for_cargo_local("haiai") is None

    def test_skips_directory_named_haiai(self, tmp_path):
        from haiai._binary import _walk_up_for_cargo_local

        # .cargo-local/bin/haiai exists but is a directory, not a file
        (tmp_path / ".cargo-local" / "bin" / "haiai").mkdir(parents=True)

        with patch.object(Path, "cwd", return_value=tmp_path):
            assert _walk_up_for_cargo_local("haiai") is None


class TestGetBinaryVersion:
    """Tests for _get_binary_version."""

    @pytest.mark.skipif(sys.platform == "win32", reason="Shell stubs need Unix")
    def test_parses_version(self, tmp_path):
        from haiai._binary import _get_binary_version

        stub = _make_stub(tmp_path / "haiai", "1.23.456")
        assert _get_binary_version(stub) == "1.23.456"

    @pytest.mark.skipif(sys.platform == "win32", reason="Shell stubs need Unix")
    def test_returns_none_on_garbage(self, tmp_path):
        from haiai._binary import _get_binary_version

        stub = tmp_path / "haiai"
        stub.write_text('#!/bin/sh\necho "not a version"\n')
        stub.chmod(0o755)
        assert _get_binary_version(stub) is None

    @pytest.mark.skipif(sys.platform == "win32", reason="Shell stubs need Unix")
    def test_returns_none_on_nonzero_exit(self, tmp_path):
        from haiai._binary import _get_binary_version

        stub = tmp_path / "haiai"
        stub.write_text('#!/bin/sh\necho "haiai 0.4.1"\nexit 1\n')
        stub.chmod(0o755)
        assert _get_binary_version(stub) is None

    def test_returns_none_for_missing(self):
        from haiai._binary import _get_binary_version

        assert _get_binary_version(Path("/nonexistent/haiai")) is None


class TestFindBinaryResolution:
    """Integration tests for find_binary resolution priority and version guard."""

    def _no_env(self):
        """Context manager: clear HAIAI_BINARY_PATH."""
        import os

        return patch.dict(
            "os.environ",
            {k: v for k, v in os.environ.items() if k != "HAIAI_BINARY_PATH"},
            clear=True,
        )

    def _no_bundled(self):
        """Context manager: make bundled-binary check fail."""
        from haiai import _binary

        return patch.object(_binary, "__file__", "/nonexistent/_binary.py")

    # -- Priority --

    def test_env_beats_cargo_local(self, tmp_path):
        from haiai._binary import find_binary

        env_bin = _make_stub(tmp_path / "env" / "haiai")
        _make_stub(tmp_path / ".cargo-local" / "bin" / "haiai")

        with patch.dict("os.environ", {"HAIAI_BINARY_PATH": str(env_bin)}):
            with patch.object(Path, "cwd", return_value=tmp_path):
                assert find_binary() == env_bin

    def test_cargo_local_beats_path(self, tmp_path):
        from haiai import _binary

        cargo_bin = _make_stub(tmp_path / "project" / ".cargo-local" / "bin" / "haiai")
        path_bin = _make_stub(tmp_path / "sys" / "haiai")

        with self._no_env(), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path / "project"):
                with patch("shutil.which", return_value=str(path_bin)):
                    assert _binary.find_binary() == cargo_bin

    # -- Version guard (step 4) --

    def test_path_accepted_when_version_matches(self, tmp_path):
        from haiai import _binary

        path_bin = _make_stub(tmp_path / "sys" / "haiai")

        with self._no_env(), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                with patch("shutil.which", return_value=str(path_bin)):
                    with patch(
                        "haiai._binary._get_binary_version",
                        return_value=_binary._SDK_VERSION,
                    ):
                        assert _binary.find_binary() == Path(str(path_bin))

    def test_path_rejected_when_version_mismatches(self, tmp_path):
        from haiai import _binary

        old_bin = _make_stub(tmp_path / "sys" / "haiai", "0.1.4")

        with self._no_env(), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                with patch("shutil.which", return_value=str(old_bin)):
                    with patch(
                        "haiai._binary._get_binary_version",
                        return_value="0.1.4",
                    ):
                        assert _binary.find_binary() is None

    def test_path_mismatch_warns_on_stderr(self, tmp_path, capsys):
        from haiai import _binary

        old_bin = _make_stub(tmp_path / "sys" / "haiai", "0.1.4")

        with self._no_env(), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                with patch("shutil.which", return_value=str(old_bin)):
                    with patch(
                        "haiai._binary._get_binary_version",
                        return_value="0.1.4",
                    ):
                        _binary.find_binary()
                        err = capsys.readouterr().err
                        assert "skipping PATH binary" in err
                        assert "0.1.4" in err

    def test_path_skipped_when_version_unknown(self, tmp_path):
        """PATH binary that returns no parseable version should be skipped."""
        from haiai import _binary

        with self._no_env(), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                with patch("shutil.which", return_value="/usr/bin/haiai"):
                    with patch(
                        "haiai._binary._get_binary_version",
                        return_value=None,
                    ):
                        assert _binary.find_binary() is None

    def test_path_major_minor_exact_match_not_prefix(self, tmp_path):
        """0.40.0 must not match SDK 0.4.x via naive string prefix."""
        from haiai import _binary

        major, minor = _binary._SDK_VERSION.split(".")[:2]
        wrong_minor = f"{major}.{minor}0.0"
        path_bin = _make_stub(tmp_path / "sys" / "haiai", wrong_minor)

        with self._no_env(), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                with patch("shutil.which", return_value=str(path_bin)):
                    with patch(
                        "haiai._binary._get_binary_version",
                        return_value=wrong_minor,
                    ):
                        assert _binary.find_binary() is None

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX scripts need Unix")
    def test_path_skips_python_wrapper_and_finds_later_native_binary(self, tmp_path):
        """A console-script wrapper earlier on PATH must not recurse or shadow a real binary."""
        import os

        from haiai import _binary

        wrapper_dir = tmp_path / "venv_bin"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "haiai"
        wrapper.write_text(
            f"#!{sys.executable}\nfrom haiai._binary import main\nif __name__ == '__main__':\n    main()\n"
        )
        wrapper.chmod(0o755)

        native_dir = tmp_path / "native_bin"
        native_bin = _make_stub(native_dir / "haiai", _binary._SDK_VERSION)

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("HAIAI_BINARY_PATH", _binary._PROBE_ENV_VAR)
        }
        env["PATH"] = f"{wrapper_dir}{os.pathsep}{native_dir}"

        with patch.dict("os.environ", env, clear=True), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                assert _binary.find_binary() == native_bin

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX scripts need Unix")
    def test_wrapper_alone_on_path_fails_fast_without_recursion(self, tmp_path):
        """Running the wrapper when it is the only `haiai` on PATH must fail fast, never recurse."""
        import os
        import subprocess
        import time

        from haiai import _binary

        src_dir = Path(_binary.__file__).resolve().parent.parent
        wrapper_dir = tmp_path / "venv_bin"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "haiai"
        # Mirror a pip/uv console script pointing at a package without a bundled binary.
        wrapper.write_text(
            f"#!{sys.executable}\n"
            f"import sys\n"
            f"sys.path.insert(0, {str(src_dir)!r})\n"
            f"from haiai import _binary\n"
            f"_binary.__file__ = '/nonexistent/_binary.py'\n"
            f"_binary.main()\n"
        )
        wrapper.chmod(0o755)

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("HAIAI_BINARY_PATH", _binary._PROBE_ENV_VAR)
        }
        env["PATH"] = str(wrapper_dir)

        started = time.monotonic()
        proc = subprocess.run(
            [str(wrapper), "--version"],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        elapsed = time.monotonic() - started
        assert proc.returncode != 0
        assert "haiai binary not found" in proc.stderr
        assert elapsed < 3.0, f"wrapper took {elapsed:.2f}s (possible recursion)"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX scripts need Unix")
    def test_opaque_wrapper_on_path_stopped_by_probe_env_guard(self, tmp_path):
        """Even a shell wrapper without 'haiai._binary' in its header cannot recurse."""
        import os
        import subprocess
        import time

        from haiai import _binary

        src_dir = Path(_binary.__file__).resolve().parent.parent
        wrapper_dir = tmp_path / "opaque_bin"
        wrapper_dir.mkdir()
        probe_log = tmp_path / "probe.log"
        # Use `from haiai import _binary as b` so _is_python_wrapper_script returns False
        # and the _HAIAI_BINARY_PROBE guard is genuinely exercised.
        wrapper = wrapper_dir / "haiai"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'echo "${{_HAIAI_BINARY_PROBE:-unset}}" >> "{probe_log}"\n'
            f'exec "{sys.executable}" -c '
            f'"import sys; sys.path.insert(0, {str(src_dir)!r}); '
            'from haiai import _binary as b; b.__file__=\'/nonexistent/_binary.py\'; b.main()" "$@"\n'
        )
        wrapper.chmod(0o755)
        assert _binary._is_python_wrapper_script(wrapper) is False

        launcher = tmp_path / "launcher.py"
        launcher.write_text(
            f"import sys\n"
            f"sys.path.insert(0, {str(src_dir)!r})\n"
            f"from haiai import _binary as b\n"
            f"b.__file__ = '/nonexistent/_binary.py'\n"
            f"b.main()\n"
        )

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("HAIAI_BINARY_PATH", _binary._PROBE_ENV_VAR)
        }
        env["PATH"] = str(wrapper_dir)

        started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, str(launcher), "--version"],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        elapsed = time.monotonic() - started
        assert proc.returncode != 0
        assert "haiai binary not found" in proc.stderr
        assert probe_log.read_text().splitlines() == ["1"]
        assert elapsed < 3.0, f"opaque wrapper took {elapsed:.2f}s (possible recursion)"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX scripts need Unix")
    def test_relative_and_empty_path_entries_preserve_candidate_identity(
        self, tmp_path, monkeypatch
    ):
        """PATH with `.` or empty component must find native binary without re-invoking wrapper."""
        import os

        from haiai import _binary

        wrapper_dir = tmp_path / "wrapper_bin"
        wrapper_dir.mkdir()
        wrapper = wrapper_dir / "haiai"
        wrapper.write_text(
            f"#!{sys.executable}\nfrom haiai._binary import main\nmain()\n"
        )
        wrapper.chmod(0o755)

        native_dir = tmp_path / "cwd_bin"
        native_bin = _make_stub(native_dir / "haiai", _binary._SDK_VERSION)
        monkeypatch.chdir(native_dir)

        for path_value in (f"{wrapper_dir}:.", f"{wrapper_dir}:"):
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("HAIAI_BINARY_PATH", _binary._PROBE_ENV_VAR)
            }
            env["PATH"] = path_value
            with patch.dict("os.environ", env, clear=True), self._no_bundled():
                found = _binary.find_binary()
                assert found is not None
                assert found.resolve() == native_bin.resolve()

    def test_run_binary_refuses_to_exec_self_even_via_env_override(self, tmp_path):
        """HAIAI_BINARY_PATH pointing at the running wrapper must fail without exec/subprocess."""
        from haiai import _binary

        self_script = _make_stub(tmp_path / "haiai", _binary._SDK_VERSION)
        with (
            patch.dict("os.environ", {"HAIAI_BINARY_PATH": str(self_script)}),
            patch.object(sys, "argv", [str(self_script), "--version"]),
            patch("os.execv") as mock_execv,
            patch("subprocess.run") as mock_run,
        ):
            with pytest.raises(FileNotFoundError, match="Refusing to exec"):
                _binary.run_binary(["--version"])
            mock_execv.assert_not_called()
            mock_run.assert_not_called()

    @pytest.mark.skipif(sys.platform == "win32", reason="FIFOs require Unix")
    def test_wrapper_detector_skips_fifo(self, tmp_path):
        """Executable FIFO must not be opened by header inspection."""
        import os

        from haiai import _binary

        fifo = tmp_path / "haiai"
        os.mkfifo(fifo)
        fifo.chmod(0o755)
        assert _binary._is_python_wrapper_script(fifo) is False

    def test_probe_env_prevents_recursive_run_binary(self, tmp_path):
        """Setting the internal probe env var must skip PATH lookup and abort run_binary."""
        import os

        from haiai import _binary

        path_bin = _make_stub(tmp_path / "sys" / "haiai", _binary._SDK_VERSION)
        env = {k: v for k, v in os.environ.items() if k != "HAIAI_BINARY_PATH"}
        env[_binary._PROBE_ENV_VAR] = "1"

        with patch.dict("os.environ", env, clear=True), self._no_bundled():
            with patch.object(Path, "cwd", return_value=tmp_path):
                with patch("shutil.which", return_value=str(path_bin)):
                    assert _binary.find_binary() is None
            with pytest.raises(FileNotFoundError, match="recursively"):
                _binary.run_binary(["--version"])


def test_sdk_version_matches_pyproject():
    """_SDK_VERSION must stay in sync with pyproject.toml."""
    import re as _re
    from haiai._binary import _SDK_VERSION

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if not pyproject.is_file():
        pytest.skip("pyproject.toml not found")

    m = _re.search(r'^version\s*=\s*"([^"]+)"', pyproject.read_text(), _re.MULTILINE)
    assert m is not None, "version not found in pyproject.toml"
    assert _SDK_VERSION == m.group(1), (
        f"_SDK_VERSION={_SDK_VERSION!r} != pyproject.toml version={m.group(1)!r}"
    )
