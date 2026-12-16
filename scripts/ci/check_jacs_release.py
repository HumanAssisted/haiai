"""Release-only checks after make check-jacs-versions. Source CI can use SHAs."""

import json
from pathlib import Path
import re
import subprocess
import sys

try:
    import tomllib
except ModuleNotFoundError:
    raise SystemExit("JACS release checks require Python 3.11 or newer") from None


def at_least(version, minimum):
    return (
        re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        and tuple(map(int, version.split("."))) >= minimum
    )


def check_pins(ref, native, core, npm):
    if not all(at_least(v, (0, 17, 1)) for v in (native, core, npm)):
        raise SystemExit("Publishing requires JACS 0.17.1 or later on every surface")
    if ref not in (f"crate/v{native}", f"v{native}"):
        raise SystemExit("Publishing requires a matching JACS release tag")


def dependencies(manifest):
    for table in (manifest, *manifest.get("target", {}).values()):
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield from table.get(section, {}).items()


def check_rust(rust, native, core):
    # Publication strips [patch.crates-io]. Check the dependency floors used
    # without those patches, including the compatibility crate aliases.
    crates = {"jacs-core": core}
    for path in rust.glob("*/Cargo.toml"):
        for name, spec in dependencies(tomllib.loads(path.read_text())):
            if isinstance(spec, str):
                spec = {"version": spec}
            package = spec.get("package", name)
            if package != "jacs" and not package.startswith("jacs-"):
                continue
            expected = core if package == "jacs-core" else native
            if spec.get("version") not in (expected, f"={expected}") or (
                {"path", "git"} & spec.keys()
            ):
                raise SystemExit(f"{path} must use released {package} {expected}")
            crates[package] = expected
    # The source lock intentionally uses path patches for local JACS packages.
    missing = set(crates) | {"fips204"}
    for dep in tomllib.loads((rust / "Cargo.lock").read_text()).get("package", []):
        missing.discard(dep["name"])
        if dep["name"] == "fips204" and not at_least(dep["version"], (0, 5, 1)):
            raise SystemExit("Refresh Cargo.lock for fips204 before publishing")
        if dep["name"] in crates and dep["version"] != crates[dep["name"]]:
            raise SystemExit(f"Refresh Cargo.lock for {dep['name']} before publishing")
    if missing:
        raise SystemExit(f"Missing from Cargo.lock: {', '.join(sorted(missing))}")
    return crates


def metadata(url):
    agent = "haiai-release-check (https://github.com/HumanAssisted/haiai)"
    cmd = ["curl", "-fsS", "--retry", "2", "--max-time", "30", "-A", agent, url]
    return json.loads(subprocess.check_output(cmd))


def check_published(ref, native, npm, crates, target):
    # A tag alone can precede the availability of binary artifacts.
    if target not in ("rust", "node", "python"):
        raise SystemExit("Unknown JACS publication target")
    for tag in [ref, f"npm/v{npm}"] if target == "node" else [ref]:
        subprocess.run(
            [
                "git",
                "ls-remote",
                "--exit-code",
                "--refs",
                "https://github.com/HumanAssisted/JACS.git",
                f"refs/tags/{tag}",
            ],
            check=True,
        )
    # The Node and Python extensions also resolve the Rust workspace
    # with local patches removed. Validate its release before any upload.
    for name, version in crates.items():
        release = metadata(f"https://crates.io/api/v1/crates/{name}/{version}")[
            "version"
        ]
        if release["num"] != version or release["yanked"]:
            raise SystemExit(f"Missing active crates.io release for {name} {version}")
    if target == "node":
        package = metadata(f"https://registry.npmjs.org/@hai.ai%2fjacs/{npm}")
        if package.get("version") != npm or not (package.get("dist") or {}).get(
            "integrity"
        ):
            raise SystemExit(f"Missing npm release for @hai.ai/jacs {npm}")
    elif target == "python":
        check_wheels(native)


def check_wheels(native):
    wheels = metadata(f"https://pypi.org/pypi/jacs/{native}/json")["urls"]
    # Required JACS wheel matrix. ARM musllinux is optional upstream.
    required = {
        "manylinux_x86_64",
        "manylinux_aarch64",
        "musllinux_x86_64",
        "macosx_x86_64",
        "macosx_arm64",
    }
    for wheel in wheels:
        if wheel.get("packagetype") != "bdist_wheel" or wheel.get("yanked", True):
            continue
        for platform in (
            wheel["filename"].removesuffix(".whl").split("-")[-1].split(".")
        ):
            required.discard(re.sub(r"[0-9_]+_", "_", platform, count=1))
    if required:
        raise SystemExit(
            f"Missing active PyPI wheels for jacs {native}: {sorted(required)}"
        )


if __name__ == "__main__":
    ref, native, core, npm, target = sys.argv[1:]
    check_pins(ref, native, core, npm)
    try:
        check_published(
            ref, native, npm, check_rust(Path("rust"), native, core), target
        )
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"Could not verify JACS release at {error.cmd[-1]}") from None
