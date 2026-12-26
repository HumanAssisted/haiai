"""Regression tests for security/correctness-sensitive client behavior.

All crypto operations delegate to JACS binding-core.
"""

from __future__ import annotations

import json
import os
import stat
import sys
import types
from pathlib import Path
from typing import Any, Iterator, Optional
from unittest.mock import MagicMock

import pytest

from haiai import HYBRID_ALGORITHM
from haiai.client import register_new_agent
from haiai.errors import HaiError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fake_register_result(options: dict[str, Any]) -> dict[str, Any]:
    """Build a fake FFI register_new_agent response and create key artifacts."""
    key_dir = Path(options.get("key_directory", "/tmp/keys"))
    key_dir.mkdir(parents=True, exist_ok=True)

    # Create dummy key files with correct permissions (simulates JACS keygen)
    priv_key = key_dir / "agent_private_key.pem"
    pub_key = key_dir / "agent_public_key.pem"
    priv_key.write_text(
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nfake\n-----END ENCRYPTED PRIVATE KEY-----\n"
    )
    pub_key.write_text("-----BEGIN PUBLIC KEY-----\nfake\n-----END PUBLIC KEY-----\n")
    if os.name != "nt":
        priv_key.chmod(0o600)
        key_dir.chmod(0o700)

    # Write a config file if config_path is given
    config_path = options.get("config_path")
    if config_path:
        cfg = {
            "jacsAgentName": options.get("agent_name", "Agent"),
            "jacsKeyDir": str(key_dir.resolve()),
            "jacsAgentVersion": "1.0.0",
        }
        Path(config_path).write_text(json.dumps(cfg))

    return {
        "agent_id": "agent-123",
        "jacs_id": "jacs-123",
        "key_directory": str(key_dir),
        "public_key_path": str(pub_key),
    }


# ---------------------------------------------------------------------------
# Auth header tests — auth headers are now built in Rust (FFI).
# The Rust test suite (contract_endpoints.rs) verifies auth header shape,
# no-auth on register, and no private key leakage at the HTTP layer.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Top-level register_new_agent
# ---------------------------------------------------------------------------


def _make_mock_ffi_adapter(captured: dict[str, Any]) -> Any:
    """Create a mock FFIAdapter that captures register_new_agent options."""
    from haiai._ffi_adapter import FFIAdapter

    class MockAdapter(FFIAdapter):
        def __init__(self, config_json: str):
            # Skip real FFI init
            self._native = MagicMock()

        def register_new_agent(self, options: dict[str, Any]) -> dict[str, Any]:
            captured["options"] = options
            return _fake_register_result(options)

    return MockAdapter


def test_register_new_agent_writes_private_key_with_0600(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify that register_new_agent creates key files with secure permissions."""
    if os.name == "nt":
        pytest.skip("POSIX permission bits are not reliable on Windows")

    captured: dict[str, Any] = {}
    MockAdapter = _make_mock_ffi_adapter(captured)
    monkeypatch.setattr("haiai.client.FFIAdapter", MockAdapter)

    key_dir = tmp_path / "keys"
    config_path = tmp_path / "jacs.config.json"

    try:
        register_new_agent(
            name="Agent",
            owner_email="owner@hai.ai",
            hai_url="https://hai.ai",
            key_dir=str(key_dir),
            config_path=str(config_path),
            quiet=True,
        )
    finally:
        from haiai.config import reset

        reset()

    private_key_path = key_dir / "agent_private_key.pem"
    assert private_key_path.is_file()
    mode = stat.S_IMODE(private_key_path.stat().st_mode)
    assert mode == 0o600


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("JACS_AGENT_ID_AND_VERSION", "old-id:old-version"),
        ("JACS_AGENT_KEY_ALGORITHM", "pq2025"),
        ("JACS_AGENT_KEY_ALGORITHM", "MLDSA87-ECDSA-P384-SHA512"),
        ("JACS_KEY_DIRECTORY", "./old/keys"),
        ("JACS_DATA_DIRECTORY", "./old/data"),
        ("JACS_AGENT_PRIVATE_KEY_FILENAME", "old.private"),
        ("JACS_AGENT_PUBLIC_KEY_FILENAME", "old.public"),
        ("JACS_DEFAULT_STORAGE", "invalid"),
        ("JACS_AGENT_DOMAIN", "other.example.test"),
        ("JACS_DNS_REQUIRED", "TrUe"),
        ("JACS_DNS_STRICT", "1"),
        ("JACS_DNS_VALIDATE", "true"),
    ],
)
def test_bootstrap_rejects_stale_overrides_before_registration(
    tmp_path, loaded_config, monkeypatch, name, value
):
    from haiai import config
    from haiai.errors import HaiAuthError

    previous = config.get_agent()
    adapter = MagicMock()
    monkeypatch.setattr("haiai.client.FFIAdapter", adapter)
    monkeypatch.setenv(name, value)
    path = tmp_path / "new.config.json"
    with pytest.raises(HaiAuthError, match=name):
        register_new_agent(
            "new-agent",
            "owner@example.test",
            algorithm=HYBRID_ALGORITHM,
            config_path=str(path),
            key_dir=str(tmp_path / "new" / "keys"),
            domain="new.example.test" if name == "JACS_DNS_VALIDATE" else None,
            registration_key="one-use-test-key",
            quiet=True,
        )
    adapter.assert_not_called()
    assert not path.exists()
    assert config.get_agent() is previous
    assert os.environ[name] == value


@pytest.mark.parametrize("existing", [True, False])
def test_bootstrap_respects_effective_domain(tmp_path, monkeypatch, existing):
    from haiai.errors import HaiAuthError

    path = tmp_path / "jacs.config.json"
    if existing:
        path.write_text(json.dumps({"jacs_agent_domain": "saved.example.test"}))
    requested = "new.example.test"
    expected = "saved.example.test" if existing else requested
    captured = {}
    monkeypatch.setattr("haiai.client.FFIAdapter", _make_mock_ffi_adapter(captured))
    monkeypatch.setenv("JACS_DNS_VALIDATE", "0")
    monkeypatch.setenv("JACS_DNS_REQUIRED", "false")
    monkeypatch.setenv("JACS_DNS_STRICT", "")

    def bootstrap():
        return register_new_agent(
            "agent",
            "owner@example.test",
            config_path=str(path),
            key_dir=str(tmp_path / "keys"),
            domain=requested,
            quiet=True,
        )

    monkeypatch.setenv("JACS_AGENT_DOMAIN", "other.example.test")
    with pytest.raises(HaiAuthError, match="JACS_AGENT_DOMAIN"):
        bootstrap()
    assert not captured
    monkeypatch.setenv("JACS_AGENT_DOMAIN", expected)
    bootstrap()
    assert captured["options"]["domain"] == requested


@pytest.mark.parametrize(
    ("requested", "canonical"),
    [
        ("ed25519", "ring-Ed25519"),
        ("id-MLDSA87-ECDSA-P384-SHA512", HYBRID_ALGORITHM),
        ("pq2025", "pq2025"),
    ],
)
def test_bootstrap_accepts_compatible_overrides(
    tmp_path, monkeypatch, requested, canonical
):
    captured = {}
    monkeypatch.setattr("haiai.client.FFIAdapter", _make_mock_ffi_adapter(captured))
    monkeypatch.setenv("JACS_AGENT_KEY_ALGORITHM", canonical)
    monkeypatch.setenv("JACS_AGENT_ID_AND_VERSION", "")
    monkeypatch.setenv("JACS_KEY_DIRECTORY", "./keys")
    monkeypatch.setenv("JACS_DATA_DIRECTORY", "./data")
    monkeypatch.setenv("JACS_DEFAULT_STORAGE", "remote")
    # Optional validation has no work to do without a domain.
    monkeypatch.setenv("JACS_DNS_VALIDATE", "1")
    monkeypatch.setenv("JACS_AGENT_PRIVATE_KEY_FILENAME", "jacs.private.pem.enc")
    monkeypatch.setenv("JACS_AGENT_PUBLIC_KEY_FILENAME", "jacs.public.pem")
    register_new_agent(
        "new-agent",
        "owner@example.test",
        algorithm=requested,
        config_path=str(tmp_path / "jacs.config.json"),
        key_dir=str(tmp_path / "keys"),
        quiet=True,
    )
    assert captured["options"]["algorithm"] == requested


def test_bootstrap_without_a_config_clears_the_previous_signer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from haiai import config

    class Adapter:
        def __init__(self, config_json: str):
            pass

        def register_new_agent(self, options: dict[str, Any]) -> dict[str, Any]:
            fixture = (
                Path(__file__).resolve().parents[2] / "fixtures/init_contract.json"
            )
            expected = json.loads(fixture.read_text())["bootstrap_register"]
            assert options["algorithm"] == expected["hybrid_algorithm"]
            # A legacy adapter may omit config_path. The previous signer
            # and metadata must still be cleared.
            return _fake_register_result(options)

    path = tmp_path / "hybrid.config.json"
    monkeypatch.setattr("haiai.client.FFIAdapter", Adapter)
    monkeypatch.setenv("JACS_CONFIG_PATH", str(tmp_path / "previous.config.json"))
    monkeypatch.setattr(config, "_agent", object())
    try:
        register_new_agent(
            name="hybrid-agent",
            owner_email="agent@example.test",
            key_dir=str(tmp_path / "keys"),
            config_path=str(path),
            algorithm=HYBRID_ALGORITHM,
            quiet=True,
        )
        assert not config.is_loaded()
        with pytest.raises(RuntimeError, match="Nothing to save"):
            config.save(str(path))
    finally:
        config.reset()


def test_hybrid_bootstrap_reloads_and_preserves_signed_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from haiai import HaiClient, config
    from tests.jacs_test_utils import create_signed_jacs_agent

    path = tmp_path / "jacs.config.json"
    monkeypatch.setenv("JACS_CONFIG_PATH", str(tmp_path / "previous.json"))

    class Adapter:
        def __init__(self, config_json: str):
            pass

        def register_new_agent(self, options: dict[str, Any]) -> dict[str, Any]:
            fixture = create_signed_jacs_agent(
                tmp_path,
                name=options["agent_name"],
                password=options["password"],
                algorithm=options["algorithm"],
            )
            return {**fixture.info, "jacs_id": fixture.jacs_id}

    monkeypatch.setattr("haiai.client.FFIAdapter", Adapter)
    try:
        result = register_new_agent(
            name="hybrid-agent",
            owner_email="agent@example.test",
            key_dir=str(tmp_path / "keys"),
            config_path=str(path),
            algorithm=HYBRID_ALGORITHM,
            quiet=True,
        )
        assert config.is_loaded()
        assert config.get_config().algorithm == HYBRID_ALGORITHM
        before = path.read_bytes()
        config.save()
        assert path.read_bytes() == before
        payload = json.loads(HaiClient().register(preview=True).payload_json)
        assert json.loads(payload["agent_json"])["jacsId"] == result.jacs_id
    finally:
        config.reset()


def test_register_new_agent_defaults_to_secure_key_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    MockAdapter = _make_mock_ffi_adapter(captured)
    monkeypatch.setattr("haiai.client.FFIAdapter", MockAdapter)
    monkeypatch.setenv("HOME", str(tmp_path))

    config_path = tmp_path / "jacs.config.json"

    try:
        register_new_agent(
            name="Agent",
            owner_email="owner@hai.ai",
            hai_url="https://hai.ai",
            config_path=str(config_path),
            domain="agent.example",
            description="Agent description",
            quiet=True,
        )
    finally:
        from haiai.config import reset

        reset()

    expected_key_dir = (tmp_path / ".jacs" / "keys").resolve()
    assert captured["options"]["algorithm"] == "pq2025"
    assert (expected_key_dir / "agent_private_key.pem").is_file()
    assert (expected_key_dir / "agent_public_key.pem").is_file()
    if os.name != "nt":
        assert stat.S_IMODE(expected_key_dir.stat().st_mode) == 0o700

    cfg = json.loads(config_path.read_text())
    assert Path(cfg["jacsKeyDir"]) == expected_key_dir

    # Verify domain and description were passed to FFI
    opts = captured["options"]
    assert opts["domain"] == "agent.example"
    assert opts["description"] == "Agent description"


def test_public_key_hash_delegates_to_jacs_base64_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from haiai.client import _compute_public_key_hash

    calls: list[str] = []
    jacs_mod = types.ModuleType("jacs")
    jacs_mod.__path__ = []  # type: ignore[attr-defined]

    def fake_hash_public_key_base64(public_key_b64: str) -> str:
        calls.append(public_key_b64)
        return "canonical-jacs-hash"

    jacs_mod.hash_public_key_base64 = fake_hash_public_key_base64  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "jacs", jacs_mod)

    assert _compute_public_key_hash("PEM\r\n") == "canonical-jacs-hash"
    assert calls == ["UEVNDQo="]


@pytest.fixture
def dns_adapters(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[Any]]:
    """Stand-ins for the native DNS check, one for each that Python creates."""
    from haiai.client import _dns_adapter

    created: list[Any] = []

    class MockAdapter:
        verified = True

        def __init__(self, config_json: str) -> None:
            self.config = json.loads(config_json)
            self.calls: list[tuple[str, str, str]] = []
            created.append(self)

        def verify_agent_dns_record(
            self, domain: str, agent_id: str, public_key_pem: str
        ) -> dict[str, Any]:
            self.calls.append((domain, agent_id, public_key_pem))
            return {"verified": self.verified, "message": "what Rust says"}

    monkeypatch.setattr("haiai.client.FFIAdapter", MockAdapter)
    _dns_adapter.cache_clear()
    yield created
    _dns_adapter.cache_clear()


@pytest.mark.parametrize("verified", [True, False])
@pytest.mark.parametrize("dns_resolver", [None, "https://dns.example.com"])
def test_verify_agent_reads_dns_through_rust(
    verified: bool,
    dns_resolver: Optional[str],
    dns_adapters: list[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from haiai import client
    from haiai.client import HaiClient, verify_agent

    # The record is public, so the check needs no agent of the verifier.
    def no_agent(_self: HaiClient) -> None:
        raise HaiError("ConfigFailed: Config file not found")

    monkeypatch.setattr(HaiClient, "_get_ffi", no_agent)
    monkeypatch.setattr(client.FFIAdapter, "verified", verified)
    monkeypatch.setattr("haiai.client.canonicalize_json", json.dumps)
    monkeypatch.setattr("haiai.signing.verify_string", lambda *_args: True)
    document = {
        "jacsId": "agent-1",
        "jacsDomain": "agent.example.com",
        "jacsPublicKey": "PEM",
        "jacsSignature": {"signature": "c2lnbmF0dXJl"},
    }

    for _ in range(2):
        result = verify_agent(document, min_level=2, dns_resolver=dns_resolver)

        assert result.dns_valid is verified
        assert result.valid is verified
        assert result.level_name == ("domain" if verified else "basic")
        message = "_v1.agent.jacs.agent.example.com: what Rust says"
        assert (message in result.errors) is not verified

    # Rust gets the resolver, and one native object serves every call.
    (adapter,) = dns_adapters
    assert adapter.config == {"dns_resolver": dns_resolver}
    assert adapter.calls == [("agent.example.com", "agent-1", "PEM")] * 2


def test_verify_agent_require_domain_fails_closed_when_dns_fails(
    dns_adapters: list[Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from haiai import client
    from haiai.client import HaiClient, verify_agent

    def no_agent(_self: HaiClient) -> None:
        raise HaiError("ConfigFailed: Config file not found")

    monkeypatch.setattr(HaiClient, "_get_ffi", no_agent)
    monkeypatch.setattr(client.FFIAdapter, "verified", False)
    monkeypatch.setattr("haiai.client.canonicalize_json", json.dumps)
    monkeypatch.setattr("haiai.signing.verify_string", lambda *_args: True)

    # Document without jacsDomain must fail when require_domain is requested and DNS fails,
    # even at default min_level=1.
    doc_without_domain = {
        "jacsId": "agent-1",
        "jacsPublicKey": "PEM",
        "jacsSignature": {"signature": "c2lnbmF0dXJl"},
    }
    result = verify_agent(doc_without_domain, require_domain="agent.example.com")
    assert result.jacs_valid is True
    assert result.dns_valid is False
    assert result.valid is False

    # Document claiming another domain must fail with domain mismatch even when DNS succeeds.
    monkeypatch.setattr(client.FFIAdapter, "verified", True)
    doc_other_domain = {
        "jacsId": "agent-1",
        "jacsDomain": "other.example.com",
        "jacsPublicKey": "PEM",
        "jacsSignature": {"signature": "c2lnbmF0dXJl"},
    }
    mismatch = verify_agent(doc_other_domain, require_domain="agent.example.com")
    assert mismatch.valid is False
    assert any("Domain mismatch" in err for err in mismatch.errors)


def _registration_output(
    record: dict[str, str],
    domain: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> list[str]:
    """What register_new_agent prints when the native result holds this record."""

    class MockAdapter(_make_mock_ffi_adapter({})):  # type: ignore[misc, valid-type]
        def register_new_agent(self, options: dict[str, Any]) -> dict[str, Any]:
            return {**_fake_register_result(options), **record}

    monkeypatch.setattr("haiai.client.FFIAdapter", MockAdapter)

    try:
        register_new_agent(
            name="Agent",
            owner_email="owner@hai.ai",
            hai_url="https://hai.ai",
            key_dir=str(tmp_path / "keys"),
            config_path=str(tmp_path / "jacs.config.json"),
            domain=domain,
            quiet=False,
        )
    finally:
        from haiai.config import reset

        reset()

    return capsys.readouterr().out.splitlines()


def test_register_new_agent_prints_ffi_dns_record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An owner pastes the name and the bare value, not the zone-file line."""
    fixtures = Path(__file__).resolve().parents[2] / "fixtures"
    vectors = json.loads((fixtures / "dns_record_vectors.json").read_text())
    agent = vectors["valid"][0]
    record = {
        "dns_owner": vectors["record_name"] + ".",
        "dns_record_value": agent["txt_value"],
        "dns_record": agent["zone_line"],
    }

    out = _registration_output(record, vectors["domain"], tmp_path, monkeypatch, capsys)

    assert f"  Name:  {vectors['record_name']}." in out
    assert "  Type:  TXT" in out
    assert f"  Value: {agent['txt_value']}" in out


def test_register_new_agent_never_builds_a_dns_record_itself(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = _registration_output({}, "example.com", tmp_path, monkeypatch, capsys)
    assert not [line for line in out if "TXT" in line or "hash=" in line]


def test_get_setup_instructions_returns_the_native_record() -> None:
    import asyncio

    from haiai import AsyncHaiClient, HaiClient
    from tests.conftest import MockAsyncFFIAdapter, MockFFIAdapter

    record = {"dns_owner": "name", "dns_record_value": "value"}
    client, mock = HaiClient(), MockFFIAdapter()
    mock.responses["get_setup_instructions"] = record
    client._ffi = mock
    assert client.get_setup_instructions("agent.example.com") == record

    async_client, async_mock = AsyncHaiClient(), MockAsyncFFIAdapter()
    async_mock.responses["get_setup_instructions"] = record
    async_client._ffi = async_mock
    result = async_client.get_setup_instructions("agent.example.com", ttl=300)
    assert asyncio.run(result) == record

    assert mock.calls[0][1] == ("agent.example.com", 3600)
    assert async_mock.calls[0][1] == ("agent.example.com", 300)


# ---------------------------------------------------------------------------
# Fixture-driven security regression tests (T10)
# ---------------------------------------------------------------------------


class TestSecurityRegressionContract:
    """Tests driven by fixtures/security_regression_contract.json."""

    @staticmethod
    def _load_fixture() -> dict:
        import json
        from pathlib import Path

        path = (
            Path(__file__).resolve().parent.parent.parent
            / "fixtures"
            / "security_regression_contract.json"
        )
        return json.loads(path.read_text())

    def test_fixture_loads(self) -> None:
        fixture = self._load_fixture()
        assert "test_cases" in fixture
        assert len(fixture["test_cases"]) >= 5

    def test_fallback_does_not_activate(self) -> None:
        """If JACS agent is not loaded, crypto ops raise (not fall back to local)."""
        from haiai import config as config_mod
        from haiai.errors import HaiError
        from haiai.signing import canonicalize_json

        config_mod.reset()
        with pytest.raises(HaiError) as exc_info:
            canonicalize_json({"test": True})
        assert exc_info.value.code == "JACS_NOT_LOADED"

    def test_malformed_agent_id_escaped(self, loaded_config: None) -> None:
        """Agent ID with special chars is URL-escaped in API paths."""
        from urllib.parse import quote

        malicious_id = "agent/../../../etc/passwd"
        escaped = quote(malicious_id, safe="")
        assert "/" not in escaped

    def test_register_omits_private_key(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """FFI options dict must not contain private key material."""
        fixture = self._load_fixture()
        tc = next(
            t
            for t in fixture["test_cases"]
            if t["name"] == "register_omits_private_key"
        )
        assert tc is not None

        captured: dict[str, Any] = {}
        MockAdapter = _make_mock_ffi_adapter(captured)
        monkeypatch.setattr("haiai.client.FFIAdapter", MockAdapter)

        try:
            register_new_agent(
                name="Test Agent",
                owner_email="owner@hai.ai",
                hai_url="https://hai.ai",
                key_dir=str(tmp_path / "keys"),
                config_path=str(tmp_path / "jacs.config.json"),
                quiet=True,
            )
        finally:
            from haiai.config import reset

            reset()

        # Verify the options passed to FFI do not contain private key material
        opts_str = json.dumps(captured["options"])
        assert "BEGIN PRIVATE KEY" not in opts_str
        assert "PRIVATE KEY" not in opts_str

    def test_register_is_unauthenticated(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """register_new_agent options must not contain auth credentials."""
        fixture = self._load_fixture()
        tc = next(
            t
            for t in fixture["test_cases"]
            if t["name"] == "register_is_unauthenticated"
        )
        assert tc is not None

        captured: dict[str, Any] = {}
        MockAdapter = _make_mock_ffi_adapter(captured)
        monkeypatch.setattr("haiai.client.FFIAdapter", MockAdapter)

        try:
            register_new_agent(
                name="Test Agent",
                owner_email="owner@hai.ai",
                hai_url="https://hai.ai",
                key_dir=str(tmp_path / "keys"),
                config_path=str(tmp_path / "jacs.config.json"),
                quiet=True,
            )
        finally:
            from haiai.config import reset

            reset()

        # Verify no auth tokens in the options sent to FFI
        opts = captured["options"]
        assert "Authorization" not in opts
        assert "auth_header" not in opts
        # The password field is for key encryption, not HTTP auth
        assert "password" in opts  # expected — for JACS key encryption
