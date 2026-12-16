"""JACS config loader and module-level agent state.

ALL cryptographic operations delegate to JACS binding-core via JacsAgent.
There is zero local crypto in this module.

Usage::

    from haiai.config import load, get_config, get_agent

    load("./jacs.config.json")
    config = get_config()
    agent = get_agent()
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Optional

from haiai.models import AgentConfig

logger = logging.getLogger("haiai.config")

# ---------------------------------------------------------------------------
# Module-level state
# ---------------------------------------------------------------------------
_config: Optional[AgentConfig] = None
_agent: Any = None  # JacsAgent instance from JACS binding-core
_native_agent: Any = None  # Native SimpleAgent retained for lifecycle operations
_loaded_config_path: Optional[Path] = None
_loaded_config_is_canonical = False

_REQUIRED_FIELDS = ("jacsAgentName", "jacsAgentVersion", "jacsKeyDir")

# Canonical Rust-format JACS config fields (written by `haiai init` and JACS itself).
# Detection: presence of `jacs_agent_id_and_version` + `jacs_key_directory` means
# the config is in Rust-canonical format. The Python SDK previously only
# understood the Python-wrapper (camelCase) form and produced a false-green.
_CANONICAL_FIELDS = ("jacs_agent_id_and_version", "jacs_key_directory")


def _trim_trailing_newlines(value: str) -> str:
    return value.rstrip("\r\n")


def _is_disabled(flag_name: str) -> bool:
    value = os.environ.get(flag_name, "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _read_password_file_strict(file_path: Path) -> bytes:
    try:
        stat_result = file_path.lstat()
    except FileNotFoundError:
        raise FileNotFoundError(
            f"JACS_PASSWORD_FILE does not exist: {file_path}"
        ) from None
    except OSError as exc:
        raise ValueError(
            f"Failed to read JACS_PASSWORD_FILE ({file_path}): {exc}"
        ) from exc

    if file_path.is_symlink():
        raise ValueError(f"JACS_PASSWORD_FILE must not be a symlink: {file_path}")

    if not file_path.is_file():
        raise ValueError(f"JACS_PASSWORD_FILE must be a regular file: {file_path}")

    if os.name != "nt":
        mode = stat_result.st_mode & 0o777
        if mode & 0o077:
            raise ValueError(
                "JACS_PASSWORD_FILE has insecure permissions "
                f"({mode:o}): {file_path}. Restrict to owner-only "
                "(for example: chmod 600 /path/to/password.txt)."
            )

    try:
        file_contents = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            f"Failed to read JACS_PASSWORD_FILE ({file_path}): {exc}"
        ) from exc

    file_value = _trim_trailing_newlines(file_contents)
    if not file_value:
        raise ValueError(f"JACS_PASSWORD_FILE is empty: {file_path}")

    return file_value.encode("utf-8")


def load_private_key_password() -> bytes:
    """Resolve private-key password from configured secret sources.

    Available sources:
      - ``JACS_PRIVATE_KEY_PASSWORD`` (developer default)
      - ``JACS_PASSWORD_FILE``

    Exactly one source must be configured after source filters are applied.

    Optional source disable flags:
      - ``JACS_DISABLE_PASSWORD_ENV=1``
      - ``JACS_DISABLE_PASSWORD_FILE=1``

    Raises:
        FileNotFoundError: If ``JACS_PASSWORD_FILE`` is selected but missing.
        ValueError: If zero or multiple password sources are configured.
    """
    env_enabled = not _is_disabled("JACS_DISABLE_PASSWORD_ENV")
    file_enabled = not _is_disabled("JACS_DISABLE_PASSWORD_FILE")

    env_password = os.environ.get("JACS_PRIVATE_KEY_PASSWORD")
    password_file = os.environ.get("JACS_PASSWORD_FILE")

    configured_sources: list[str] = []
    if env_enabled and env_password:
        configured_sources.append("JACS_PRIVATE_KEY_PASSWORD")
    if file_enabled and password_file:
        configured_sources.append("JACS_PASSWORD_FILE")

    if len(configured_sources) > 1:
        raise ValueError(
            "Multiple password sources configured: "
            f"{', '.join(configured_sources)}. Configure exactly one."
        )

    if not configured_sources:
        raise ValueError(
            "Private key password required. Configure exactly one of "
            "JACS_PRIVATE_KEY_PASSWORD or JACS_PASSWORD_FILE."
        )

    selected = configured_sources[0]
    if selected == "JACS_PRIVATE_KEY_PASSWORD":
        assert env_password is not None
        return env_password.encode("utf-8")

    assert password_file is not None
    file_path = Path(password_file)
    return _read_password_file_strict(file_path)


def _create_jacs_config(
    name: str,
    version: str,
    key_dir: str,
    jacs_id: Optional[str],
    config_dir: Path,
) -> str:
    """Create a temporary JACS config file that JacsAgent.load() can consume.

    JacsAgent.load() expects a JSON config with specific field names.
    We build a config that points to the existing key files.

    Returns:
        Path to the generated config file (in config_dir).
    """
    key_dir_path = Path(key_dir)

    # Find the private key file (includes JACS-native naming)
    priv_candidates = [
        key_dir_path / "agent_private_key.pem",
        key_dir_path / "jacs.private.pem.enc",
        key_dir_path / f"{name}.private.pem",
        key_dir_path / "private_key.pem",
    ]
    priv_file = None
    for p in priv_candidates:
        if p.is_file():
            priv_file = p.name
            break

    # Find the public key file (includes JACS-native naming)
    pub_candidates = [
        key_dir_path / "agent_public_key.pem",
        key_dir_path / "jacs.public.pem",
        key_dir_path / f"{name}.public.pem",
        key_dir_path / "public_key.pem",
    ]
    pub_file = None
    for p in pub_candidates:
        if p.is_file():
            pub_file = p.name
            break

    # Resolve agent_id_and_version from the data directory.
    # JACS 0.9.7+ requires a non-empty value to load the agent document.
    agent_id_and_version = ""
    data_dir = config_dir / "jacs_data"
    agent_doc_dir = data_dir / "agent"
    if agent_doc_dir.is_dir():
        # First try matching by jacsId prefix
        if jacs_id:
            for f in sorted(
                agent_doc_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True
            ):
                if f.name.startswith(jacs_id + ":") and f.suffix == ".json":
                    agent_id_and_version = f.stem
                    break
        # Fallback: use the most recent agent document (single-agent scenario)
        if not agent_id_and_version:
            json_files = sorted(
                [f for f in agent_doc_dir.iterdir() if f.suffix == ".json"],
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if json_files:
                agent_id_and_version = json_files[0].stem

    jacs_config = {
        "jacs_agent_id_and_version": agent_id_and_version,
        "jacs_data_directory": str(data_dir),
        "jacs_key_directory": str(key_dir_path),
        "jacs_agent_private_key_filename": priv_file or "jacs.private.pem.enc",
        "jacs_agent_public_key_filename": pub_file or "jacs.public.pem",
        "jacs_agent_key_algorithm": "pq2025",
        "jacs_default_storage": "fs",
    }

    # Write the JACS config
    jacs_config_path = config_dir / ".jacs_agent_config.json"
    config_dir.mkdir(parents=True, exist_ok=True)
    with open(jacs_config_path, "w", encoding="utf-8") as f:
        json.dump(jacs_config, f, indent=2)

    return str(jacs_config_path)


def _parse_agent_id_and_version(value: str) -> tuple[str, str]:
    """Split `"{agent_id}:{version}"` into its two UUID components.

    Rust canonical configs store the agent identity as a single concatenated
    field. The agent_id is stable across versions; the version changes on
    each re-sign / rotation.
    """
    if ":" not in value:
        raise ValueError(
            f"Invalid jacs_agent_id_and_version (expected 'id:version'): {value!r}"
        )
    agent_id, version = value.split(":", 1)
    if not agent_id or not version:
        raise ValueError(f"jacs_agent_id_and_version has empty component: {value!r}")
    return agent_id, version


def _resolve_absolute_dir(value: str, config_dir: Path) -> Path:
    """Resolve a config-declared directory to an absolute path."""
    p = Path(value)
    if not p.is_absolute():
        p = config_dir / p
    return p.resolve()


def _read_agent_name_from_doc(data_dir: Path, id_and_version: str) -> str:
    """Read `name` from the signed agent document on disk.

    JACS stores the agent document at `{data_dir}/agent/{id:version}.json`.
    The `name` isn't in the config file — it's a field of the signed
    document. We only need it for `AgentConfig.name` (logging / display);
    the FFI loads the real data from the config path we pass.
    """
    doc_path = data_dir / "agent" / f"{id_and_version}.json"
    if not doc_path.is_file():
        raise FileNotFoundError(
            f"Agent document not found at {doc_path}. Either the config's "
            f"jacs_data_directory is wrong or the agent hasn't been registered."
        )
    with open(doc_path, encoding="utf-8") as f:
        doc = json.load(f)
    name = doc.get("name")
    if not isinstance(name, str) or not name:
        raise ValueError(f"Agent document at {doc_path} has no `name` field")
    return name


def _load_canonical(raw: dict, path: Path) -> tuple[AgentConfig, str]:
    """Parse a canonical JACS config without changing its authenticated bytes."""
    agent_id, version = _parse_agent_id_and_version(raw["jacs_agent_id_and_version"])
    key_dir = _resolve_absolute_dir(raw["jacs_key_directory"], path.parent)
    data_dir = _resolve_absolute_dir(
        raw.get("jacs_data_directory", "data"), path.parent
    )
    name = _read_agent_name_from_doc(data_dir, raw["jacs_agent_id_and_version"])

    cfg = AgentConfig(
        name=name,
        version=version,
        key_dir=str(key_dir),
        jacs_id=agent_id,
    )
    # Directory fields and the config signature are one authenticated unit.
    # JACS resolves relative paths against the source config itself, so passing a
    # rewritten shadow file would both invalidate the signature and change path
    # meaning. Always return the exact source path.
    return cfg, str(path)


def _load_legacy(raw: dict, path: Path) -> tuple[AgentConfig, str]:
    """Parse a legacy Python-wrapper config (camelCase). Returns (AgentConfig, shadow_config_path)."""
    if any(
        raw.get(field) not in (None, "pq2025")
        for field in ("jacs_agent_key_algorithm", "jacsAgentKeyAlgorithm")
    ):
        raise ValueError(
            "Legacy configs only support pq2025. Load the signed JACS config "
            "to use a different signing algorithm."
        )
    key_dir = _resolve_absolute_dir(raw["jacsKeyDir"], path.parent)
    cfg = AgentConfig(
        name=raw["jacsAgentName"],
        version=raw["jacsAgentVersion"],
        key_dir=str(key_dir),
        jacs_id=raw.get("jacsId"),
    )
    jacs_config_path = _create_jacs_config(
        name=raw["jacsAgentName"],
        version=raw["jacsAgentVersion"],
        key_dir=str(key_dir),
        jacs_id=raw.get("jacsId"),
        config_dir=path.parent,
    )
    return cfg, jacs_config_path


def load(config_path: str | None = None) -> None:
    """Load JACS config and initialize a JacsAgent via binding-core.

    Discovery order:
      1. Explicit ``config_path`` argument
      2. ``JACS_CONFIG_PATH`` environment variable
      3. ``./jacs.config.json`` in the current directory

    Password source discovery:
      - ``JACS_PRIVATE_KEY_PASSWORD``
      - ``JACS_PASSWORD_FILE``

    Exactly one password source must be configured.
    Keys must be encrypted at rest.
    """
    global _agent, _config, _loaded_config_is_canonical, _loaded_config_path
    global _native_agent

    if config_path is None:
        config_path = os.environ.get("JACS_CONFIG_PATH", "./jacs.config.json")
    path = Path(config_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"JACS config not found: {path}")

    raw = json.loads(path.read_bytes())

    # Detect which config format this is. The Rust CLI (`haiai init`) and the
    # JACS library itself write canonical snake_case configs. Earlier Python
    # SDK usage wrote a camelCase wrapper. Accept either.
    is_canonical = all(k in raw for k in _CANONICAL_FIELDS)
    has_legacy = all(k in raw for k in _REQUIRED_FIELDS)

    if is_canonical:
        parsed_config, jacs_config_path = _load_canonical(raw, path)
    elif has_legacy:
        parsed_config, jacs_config_path = _load_legacy(raw, path)
    else:
        missing_canonical = [k for k in _CANONICAL_FIELDS if k not in raw]
        missing_legacy = [k for k in _REQUIRED_FIELDS if k not in raw]
        raise ValueError(
            "JACS config has neither canonical nor legacy fields. "
            f"Canonical missing: {', '.join(missing_canonical)}; "
            f"Legacy missing: {', '.join(missing_legacy)}"
        )

    # Validate password is configured (fail early)
    load_private_key_password()

    # Load agent from binding-core using SimpleAgent (handles key loading).
    try:
        from jacs import SimpleAgent as _SimpleAgent
    except ImportError:
        from jacs.jacs import SimpleAgent as _SimpleAgent  # type: ignore[no-redef]

    native_agent = _SimpleAgent.load(str(Path(jacs_config_path).resolve()))
    if is_canonical:
        signed = json.loads(native_agent.export_agent())
        if (
            signed.get("jacsId") != parsed_config.jacs_id
            or signed.get("jacsVersion") != parsed_config.version
        ):
            raise ValueError("Loaded JACS identity does not match the selected config")
        parsed_config.algorithm = signed["jacsSignature"]["signingAlgorithm"]
    else:
        parsed_config.algorithm = "pq2025"

    # Wrap in adapter for JacsAgent API compatibility
    try:
        from jacs.simple import _EphemeralAgentAdapter

        adapted_agent = _EphemeralAgentAdapter(native_agent)
    except ImportError:
        adapted_agent = native_agent

    # Publish module state only after JACS has authenticated and loaded the
    # config. A failed load must not leave a half-loaded identity behind.
    os.environ["JACS_CONFIG_PATH"] = jacs_config_path
    _config = parsed_config
    _native_agent = native_agent
    _agent = adapted_agent
    _loaded_config_path = Path(jacs_config_path).resolve()
    _loaded_config_is_canonical = is_canonical

    logger.info(
        "JACS agent '%s' v%s loaded via binding-core", _config.name, _config.version
    )


def get_config() -> AgentConfig:
    """Return the loaded agent config. Raises if ``load()`` has not been called."""
    if _config is None:
        raise RuntimeError("haiai.config.load() has not been called")
    return _config


def get_agent() -> Any:
    """Return the loaded JacsAgent. Raises if ``load()`` has not been called."""
    if _agent is None:
        raise RuntimeError("haiai.config.load() has not been called")
    return _agent


# Backward compatibility alias
def get_private_key() -> Any:
    """Return the loaded JacsAgent (backward compat for code using get_private_key).

    Returns:
        The loaded JacsAgent instance, which provides sign_string() etc.

    Raises:
        RuntimeError: If ``load()`` has not been called.
    """
    return get_agent()


def is_loaded() -> bool:
    """Return True if the config and agent have been loaded."""
    return _config is not None and _agent is not None


def _get_native_agent() -> Any:
    """Return the loaded native SimpleAgent for identity lifecycle operations."""
    if _native_agent is None:
        raise RuntimeError("haiai.config.load() has not been called")
    return _native_agent


def _get_loaded_config_path() -> Path:
    """Return the exact config path authenticated by the loaded SimpleAgent."""
    if _loaded_config_path is None:
        raise RuntimeError("haiai.config.load() has not been called")
    return _loaded_config_path


def save(config_path: str | None = None) -> None:
    """Save config metadata without invalidating canonical JACS signatures.

    Canonical configs are copied byte-for-byte from the authenticated source.
    A relative-path config may only be copied within its original directory,
    because moving it would change the meaning of its signed paths.
    """
    if _config is None:
        raise RuntimeError("Nothing to save -- call load() or register first")

    if _loaded_config_is_canonical:
        source = _get_loaded_config_path()
        path = source if config_path is None else Path(config_path).resolve()
        source_bytes = source.read_bytes()
        raw = json.loads(source_bytes)
        has_relative_runtime_path = any(
            isinstance(raw.get(field), str) and not Path(raw[field]).is_absolute()
            for field in ("jacs_data_directory", "jacs_key_directory")
        )
        if has_relative_runtime_path and path.parent != source.parent:
            raise ValueError(
                "Cannot relocate a signed canonical JACS config with relative "
                "data/key paths; create the identity at its final paths instead."
            )
        if path != source:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(source_bytes)
        logger.info("Preserved signed JACS config at %s", path)
        return

    path = Path(config_path or "./jacs.config.json").resolve()
    data: dict = {
        "jacsAgentName": _config.name,
        "jacsAgentVersion": _config.version,
        "jacsKeyDir": _config.key_dir,
    }
    if _config.jacs_id:
        data["jacsId"] = _config.jacs_id

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

    logger.info("Saved JACS config to %s", path)


def reset() -> None:
    """Reset module state (useful for testing)."""
    global _agent, _config, _loaded_config_is_canonical, _loaded_config_path
    global _native_agent
    _config = None
    _agent = None
    _native_agent = None
    _loaded_config_path = None
    _loaded_config_is_canonical = False


# Keep _private_key as a module-level attribute alias for backward compat
# (some code does `config_mod._private_key = ...` during rotation)
@property
def _private_key_property():
    return _agent


# For direct attribute assignment compatibility in rotate_keys
_private_key: Any = None
