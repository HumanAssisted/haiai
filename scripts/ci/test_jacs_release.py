"""Offline checks for the JACS publishing gate."""

import tempfile
from pathlib import Path
import unittest
from unittest.mock import call, patch

from check_jacs_release import check_pins, check_published, check_rust


class JacsReleaseCheck(unittest.TestCase):
    def test_requires_release_tag_and_all_floors(self):
        version = "0.17.1"
        tag = f"crate/v{version}"
        check_pins(tag, version, version, version)
        check_pins("crate/v0.18.0", "0.18.0", "0.18.0", version)
        for ref in ("main", "a" * 40, "crate/v0.17.2"):
            with self.assertRaisesRegex(SystemExit, "release tag"):
                check_pins(ref, version, version, version)
        for index in range(3):
            versions = [version] * 3
            versions[index] = "0.17.0"
            with self.assertRaisesRegex(SystemExit, "0.17.1"):
                check_pins(tag, *versions)

    def test_checks_aliased_rust_dependency_and_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            rust = Path(directory)
            manifest = rust / "sdk/Cargo.toml"
            manifest.parent.mkdir()
            dep = '[dependencies]\njacs-mcp = {package="jacs-mcp-compat", version="0.17.1"}'
            manifest.write_text(dep)
            lock = rust / "Cargo.lock"

            def package(name, version):
                return f'[[package]]\nname="{name}"\nversion="{version}"\n'

            # Source builds path-patch these dependencies and do not record registry checksums.
            path_pins = package("jacs-core", "0.17.1") + package(
                "jacs-mcp-compat", "0.17.1"
            )
            fips = package("fips204", "0.5.1")
            lock.write_text(path_pins + fips)
            crates = check_rust(rust, "0.17.1", "0.17.1")
            self.assertEqual(crates["jacs-mcp-compat"], "0.17.1")
            lock.write_text(path_pins)
            with self.assertRaisesRegex(SystemExit, "fips204"):
                check_rust(rust, "0.17.1", "0.17.1")
            lock.write_text(fips)
            with self.assertRaisesRegex(SystemExit, "jacs-mcp-compat"):
                check_rust(rust, "0.17.1", "0.17.1")
            lock.write_text(path_pins + package("fips204", "0.5.0"))
            with self.assertRaisesRegex(SystemExit, "fips204"):
                check_rust(rust, "0.17.1", "0.17.1")
            lock.write_text(path_pins + fips)
            manifest.write_text(
                dep.replace(
                    "[dependencies]", "[target.unix.build-dependencies]"
                ).replace("0.17.1", "0.17.0")
            )
            with self.assertRaisesRegex(SystemExit, "jacs-mcp-compat"):
                check_rust(rust, "0.17.1", "0.17.1")

    @patch("check_jacs_release.subprocess.run")
    @patch("check_jacs_release.metadata")
    def test_refuses_incomplete_registry_rollout(self, metadata, git):
        args = ("crate/v0.17.1", "0.17.1", "0.17.1", {"jacs-core": "0.17.1"})
        rust = {"version": {"num": "0.17.1", "yanked": False}}
        wheels = [
            {
                "packagetype": "bdist_wheel",
                "yanked": False,
                "filename": f"jacs-0.17.1-cp311-abi3-{platform}.whl",
            }
            for platform in (
                "manylinux_2_28_x86_64",
                "manylinux_2_28_aarch64",
                "musllinux_1_2_x86_64",
                "macosx_11_0_arm64",
                "macosx_10_12_x86_64",
            )
        ]
        python = {"urls": wheels}
        npm = {"version": "0.17.1", "dist": {"integrity": "digest"}}
        for target, url, response in [
            ("rust", "https://crates.io/api/v1/crates/jacs-core/0.17.1", rust),
            ("node", "https://registry.npmjs.org/@hai.ai%2fjacs/0.17.1", npm),
            ("python", "https://pypi.org/pypi/jacs/0.17.1/json", python),
        ]:
            with self.subTest(target=target):
                git.reset_mock()
                metadata.reset_mock()
                metadata.side_effect = [rust] if target == "rust" else [rust, response]
                check_published(*args, target)
                expected = [call("https://crates.io/api/v1/crates/jacs-core/0.17.1")]
                if target != "rust":
                    expected.append(call(url))
                self.assertEqual(metadata.call_args_list, expected)
                tags = ["refs/tags/crate/v0.17.1"]
                if target == "node":
                    tags.append("refs/tags/npm/v0.17.1")
                self.assertEqual([c.args[0][-1] for c in git.call_args_list], tags)

        metadata.side_effect = [rust, {"urls": wheels[:-1]}]
        with self.assertRaisesRegex(SystemExit, "PyPI"):
            check_published(*args, "python")
        for invalid in [{"version": "0.17.0"}, {"version": "0.17.1"}]:
            metadata.side_effect = [rust, invalid]
            with self.assertRaisesRegex(SystemExit, "npm"):
                check_published(*args, "node")
        for target in ("node", "python", "rust"):
            metadata.side_effect = [{"version": {"num": "0.17.1", "yanked": True}}]
            with self.assertRaisesRegex(SystemExit, "crates.io"):
                check_published(*args, target)

    def test_make_and_workflows_scope_release_checks(self):
        import subprocess

        root = Path(__file__).resolve().parents[2]

        def targets(task):
            plan = subprocess.check_output(["make", "-n", task], cwd=root, text=True)
            return [
                line.split()[-1].strip('"')
                for line in plan.splitlines()
                if "scripts/ci/check_jacs_release.py" in line
            ]

        languages = ["rust", "node", "python"]
        self.assertCountEqual(targets("check-jacs-release"), languages)
        for language in languages:
            task = f"check-jacs-release-{language}"
            self.assertEqual(targets(task), [language])
            workflow = root / f".github/workflows/publish-{language}.yml"
            self.assertIn(f"run: make {task}\n", workflow.read_text())


if __name__ == "__main__":
    unittest.main()
