"""Shared internal helpers for sync and async HAI clients."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import quote

from haiai.errors import HaiAuthError, HaiError
from haiai.models import (
    AgentConfig,
    HaiEvent,
    PublicKeyInfo,
    RotationResult,
    TranscriptMessage,
)


def make_url(base_url: str, path: str, *, validate_scheme: bool = True) -> str:
    """Construct a full URL from base and path."""
    if validate_scheme and (
        not base_url or not base_url.startswith(("http://", "https://"))
    ):
        raise ValueError(
            f"Invalid base URL: {base_url!r} — URL must start with http:// or https://"
        )
    base = base_url.rstrip("/")
    normalized_path = "/" + path.lstrip("/")
    return base + normalized_path


def escape_path_segment(value: str) -> str:
    """Escape a user-controlled URL path segment."""
    return quote(value, safe="")


def get_jacs_id() -> str:
    """Return the loaded JACS ID, raising if not available."""
    from haiai.config import get_config

    cfg = get_config()
    if cfg.jacs_id is None:
        raise HaiAuthError("jacsId is required in config for JACS authentication")
    return cfg.jacs_id


def get_hai_agent_id(hai_agent_id: str | None) -> str:
    """Return the HAI-assigned agent UUID, falling back to the loaded JACS ID."""
    return hai_agent_id or get_jacs_id()


def build_jacs_auth_header() -> str:
    """Reject authentication without the final HTTP request context."""
    raise HaiError(
        "Request authentication requires the final method, URL and exact body bytes",
        code="INVALID_ARGUMENT",
        action="Use client.build_request_auth_header(method, url, body)",
    )


def request_auth_input(method: str, url: str, body: bytes) -> str:
    """Encode exact bytes for the shared Rust request-auth facade, without signing."""
    if not isinstance(body, bytes):
        raise TypeError(
            "body must be bytes containing the exact transmitted request body"
        )
    return json.dumps(
        {
            "method": method,
            "url": url,
            "body_base64": base64.b64encode(body).decode("ascii"),
        }
    )


def build_auth_headers() -> dict[str, str]:
    """Return auth headers using JACS signature authentication."""
    from haiai.config import get_config, is_loaded

    if not (is_loaded() and get_config().jacs_id):
        raise HaiAuthError(
            "No JACS authentication available. "
            "Call haiai.config.load() with a config containing jacsId."
        )
    return {"Authorization": build_jacs_auth_header()}


def build_jacs_auth_header_with_key(jacs_id: str, version: str, agent: Any) -> str:
    """Retired no-context helper; key rotation is owned by the Rust client."""
    return build_jacs_auth_header()


def registration_material(cfg: AgentConfig, public_key: str | None) -> tuple[str, str]:
    """Export the loaded JACS identity and public key as an inseparable pair."""
    from haiai import config

    if config._loaded_config_is_canonical:
        agent = config._get_native_agent()
        agent_json = agent.export_agent()
        pem = agent.get_public_key_pem()
        doc = json.loads(agent_json)
        if doc.get("jacsId") != cfg.jacs_id or doc.get("jacsVersion") != cfg.version:
            raise HaiAuthError(
                "Loaded JACS identity differs from the registration config"
            )
        if public_key is not None and public_key.strip() != pem.strip():
            raise HaiAuthError(
                "Registration key material differs from the loaded JACS key"
            )
        return agent_json, pem

    # Legacy Python configs predate the signed canonical JACS config.
    from haiai.client import _read_public_key_pem, create_agent_document

    agent = config.get_agent()
    pem = _read_public_key_pem(cfg)
    document = create_agent_document(agent=agent, name=cfg.name, version=cfg.version)
    return json.dumps(document, indent=2), pem if public_key is None else public_key


def validate_identity_reload(
    config_path: Path,
    algorithm: str | None,
    *,
    key_dir: Path | None = None,
    data_dir: Path | None = None,
    domain: str | None = None,
    rotating: bool = False,
) -> None:
    """Reject conflicting JACS overrides before registration or rotation commits.

    JACS signs the file using the chosen identity. Its Python loader also
    applies environment overrides, so check compatibility up front without
    changing the process environment or rewriting the signed file.
    """
    from haiai.client import HYBRID_ALGORITHM

    # JACS canonicalizes a requested alias but compares the loader override
    # verbatim to the algorithm in the signed config.
    target = algorithm
    if algorithm == "ed25519":
        target = "ring-Ed25519"
    elif algorithm in ("id-MLDSA87-ECDSA-P384-SHA512", "MLDSA87-ECDSA-P384-SHA512"):
        target = HYBRID_ALGORITHM

    def reject(name: str) -> None:
        if name.startswith("JACS_DNS_"):
            raise HaiAuthError(
                f"{name} can prevent loading a new key before DNS publication. "
                "Check your DNS policy before continuing."
            )
        raise HaiAuthError(
            f"{name} conflicts with the new JACS identity. "
            "Check the identity configuration before continuing."
        )

    # A new version cannot be known before the transaction.
    if os.environ.get("JACS_AGENT_ID_AND_VERSION"):
        reject("JACS_AGENT_ID_AND_VERSION")
    override = os.environ.get("JACS_AGENT_KEY_ALGORITHM")
    if override and override != target:
        reject("JACS_AGENT_KEY_ALGORITHM")

    def dns_enabled(name: str) -> bool:
        # Match JACS Config::env_opt_bool exactly, including how it handles "1".
        return os.environ.get(name, "").lower() in ("true", "1")

    # Either flag requires a published key at reload, even if validation was
    # disabled. A newly generated key cannot already be published.
    for name in ("JACS_DNS_STRICT", "JACS_DNS_REQUIRED"):
        if dns_enabled(name):
            reject(name)
    domain_override = os.environ.get("JACS_AGENT_DOMAIN")
    validate_dns = dns_enabled("JACS_DNS_VALIDATE")

    defaults = {
        "JACS_KEY_DIRECTORY": key_dir,
        "JACS_DATA_DIRECTORY": data_dir,
        "JACS_AGENT_PRIVATE_KEY_FILENAME": "jacs.private.pem.enc",
        "JACS_AGENT_PUBLIC_KEY_FILENAME": "jacs.public.pem",
        "JACS_DEFAULT_STORAGE": "fs",
    }
    if not (
        domain_override or validate_dns or any(os.environ.get(k) for k in defaults)
    ):
        return
    # JACS preserves paths from an existing config and resolves relative
    # directories against its parent. The native loader authenticates the file.
    try:
        raw = json.loads(config_path.read_bytes()) if config_path.is_file() else {}
    except (OSError, ValueError) as exc:
        raise HaiAuthError("Cannot check JACS config before key changes") from exc
    if not isinstance(raw, dict):
        raise HaiAuthError("Expected a JACS config object before key changes")

    if domain_override or validate_dns:
        # Creation keeps an existing config domain. When rotating, JACS checks
        # the signed agent's own domain first, then its config.
        expected_domain = raw.get("jacs_agent_domain")
        if not isinstance(expected_domain, str):
            expected_domain = domain or None
        if rotating:
            from haiai import config

            signed = json.loads(config._get_native_agent().export_agent())
            if isinstance(signed.get("jacsAgentDomain"), str):
                expected_domain = signed["jacsAgentDomain"]
        if domain_override and domain_override != expected_domain:
            reject("JACS_AGENT_DOMAIN")
        # Optional DNS falls back on absent records, but a published TXT
        # record for the old key causes verification of the new key to fail.
        if validate_dns and expected_domain is not None:
            reject("JACS_DNS_VALIDATE")

    for name, default in defaults.items():
        value = os.environ.get(name)
        if not value:
            continue
        expected = raw.get(name.lower(), default)
        if name.endswith("_DIRECTORY"):
            if (
                not isinstance(expected, (str, Path))
                or not expected
                or (config_path.parent / value).resolve()
                != (config_path.parent / expected).resolve()
            ):
                reject(name)
        elif name == "JACS_DEFAULT_STORAGE":
            # JACS maps these document routes to local filesystem identity storage.
            local = ("fs", "remote", "sqlite", "rusqlite")
            if value != expected and not (value in local and expected in local):
                reject(name)
        elif value != expected:
            reject(name)


def rotation_config(
    config_path: str | None, algorithm: str | None
) -> tuple[AgentConfig, Path, str | None]:
    """Pin rotation to the config authenticated by the loaded Python signer."""
    from haiai import config as config_mod

    cfg = config_mod.get_config()
    if cfg.jacs_id is None:
        raise HaiAuthError(
            "Cannot rotate keys: no jacsId in config. Register an agent first."
        )
    loaded_path = config_mod._get_loaded_config_path()
    if config_path is not None and Path(config_path).resolve() != loaded_path:
        raise HaiAuthError(
            "Cannot rotate a different config path than the authenticated "
            "identity currently loaded by haiai.config.load()."
        )
    target = rotation_algorithm(cfg, algorithm)
    validate_identity_reload(loaded_path, target or cfg.algorithm, rotating=True)
    return cfg, loaded_path, target


def rotation_algorithm(cfg: AgentConfig, requested: str | None) -> str | None:
    """Keep the legacy PQ target and let JACS retain a composite identity."""
    if requested is not None:
        return requested
    if cfg.algorithm in ("ed25519", "ring-Ed25519"):
        return "pq2025"
    # No override preserves the authenticated current suite in JACS.
    return None


def validate_rotation_client(
    cfg: AgentConfig, ffi_jacs_id: str, hai_url: str | None, base_url: str
) -> None:
    """Refuse a stale client identity or a different registration destination."""
    if ffi_jacs_id != cfg.jacs_id:
        raise HaiAuthError(
            "Cannot rotate keys: the client identity differs from the loaded config. "
            "Create a new client after loading a different agent."
        )
    if hai_url is not None and hai_url.rstrip("/") != base_url.rstrip("/"):
        raise HaiAuthError(
            "Cannot rotate keys: hai_url must match the client's configured HAI URL. "
            "Set HAI_URL before creating the client."
        )


def complete_key_rotation(
    rotation: Any, previous: AgentConfig, config_path: Path
) -> RotationResult:
    """Map Rust's result and reload Python's signer from the same canonical file."""
    from haiai import config as config_mod

    if not isinstance(rotation, dict):
        raise HaiAuthError("Key rotation failed: JACS returned an invalid result")
    if rotation.get("jacs_id") != previous.jacs_id:
        raise HaiAuthError("Key rotation failed: JACS changed the agent identity")
    if rotation.get("old_version") != previous.version:
        raise HaiAuthError("Key rotation failed: JACS returned the wrong old version")
    if not all(
        isinstance(rotation.get(field), str) and rotation[field]
        for field in ("new_version", "new_public_key_hash", "signed_agent_json")
    ) or not isinstance(rotation.get("registered_with_hai"), bool):
        raise HaiAuthError("Key rotation failed: JACS returned incomplete metadata")

    # Rust already updated its in-memory signer. Refresh the separate Python
    # JACS handle too, including when HAI registration was not confirmed.
    try:
        config_mod.load(str(config_path))
    except Exception as exc:
        config_mod.reset()
        raise HaiAuthError(
            "Keys rotated, but Python could not reload the canonical config. "
            "Reload haiai.config before signing again."
        ) from exc
    current = config_mod.get_config()
    if (
        current.jacs_id != previous.jacs_id
        or current.version != rotation["new_version"]
    ):
        config_mod.reset()
        raise HaiAuthError(
            "Key rotation failed: reloaded config does not match the new identity"
        )

    return RotationResult(
        jacs_id=rotation["jacs_id"],
        old_version=rotation["old_version"],
        new_version=rotation["new_version"],
        new_public_key_hash=rotation["new_public_key_hash"],
        registered_with_hai=rotation["registered_with_hai"],
        signed_agent_json=rotation["signed_agent_json"],
    )


def parse_transcript(raw_messages: list[dict[str, Any]]) -> list[TranscriptMessage]:
    """Parse raw transcript messages from an API response."""
    return [
        TranscriptMessage(
            role=msg.get("role", "system"),
            content=msg.get("content", ""),
            timestamp=msg.get("timestamp", ""),
            annotations=msg.get("annotations", []),
        )
        for msg in raw_messages
    ]


def parse_public_key_info(data: dict[str, Any], **defaults: Any) -> PublicKeyInfo:
    """Parse a PublicKeyInfo from an FFI response dict."""
    return PublicKeyInfo(
        jacs_id=data.get("jacs_id", defaults.get("jacs_id", "")),
        version=data.get("version", defaults.get("version", "")),
        public_key=data.get("public_key", ""),
        public_key_raw_b64=data.get("public_key_raw_b64", ""),
        algorithm=data.get("algorithm", ""),
        public_key_hash=data.get("public_key_hash", ""),
        status=data.get("status", ""),
        dns_verified=data.get("dns_verified", False),
        created_at=data.get("created_at", ""),
    )


def make_ffi_event(event_data: dict[str, Any]) -> HaiEvent:
    """Normalize an FFI transport payload into a HaiEvent."""
    return HaiEvent(
        event_type=event_data.get("event_type", ""),
        data=event_data.get("data", {}),
        id=event_data.get("id"),
        raw=event_data.get("raw", ""),
    )
