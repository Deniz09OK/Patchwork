"""Défi de propriété local : origine, jeton, état sur disque.

Aucun test n'affiche le jeton : les assertions portent sur des booléens, et tout se passe dans des
dossiers temporaires (jamais dans le vrai ~/.patchwork).
"""

import hashlib
import json
import os
import re
import secrets
import socket
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from patchwork.safety import ownership
from patchwork.safety.ownership import (
    CHALLENGE_TTL,
    MAX_CHALLENGES,
    MAX_STATE_BYTES,
    Challenge,
    ChallengeStore,
    InvalidOriginError,
    IssuedChallenge,
    Origin,
    OwnershipMethod,
    OwnershipProof,
)

T0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)
EXAMPLE = Origin.parse("https://example.com")
OTHER = Origin.parse("https://example.org")
POSIX = os.name == "posix"


class Clock:
    def __init__(self, moment: datetime = T0) -> None:
        self.moment = moment

    def __call__(self) -> datetime:
        return self.moment


def tokens(*values: str):
    iterator = iter(values)
    return lambda: next(iterator)


def store(tmp_path: Path, clock: Clock | None = None, **options) -> ChallengeStore:
    return ChallengeStore(tmp_path / "state" / "challenges.json", clock=clock or Clock(), **options)


def contains(haystack: bytes | str, needle: str) -> bool:
    """Comparaison booléenne : un échec n'affiche jamais le jeton."""
    text = haystack.decode("utf-8") if isinstance(haystack, bytes) else haystack
    return needle in text


@pytest.fixture(autouse=True)
def no_dns(monkeypatch) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("aucune résolution DNS n'est permise dans ce module")

    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, forbidden)


# --- Normalisation de l'origine ------------------------------------------


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        ("https://example.com", "https://example.com"),
        ("https://Example.COM", "https://example.com"),
        ("HTTPS://EXAMPLE.com/", "https://example.com"),
        ("  https://example.com  ", "https://example.com"),
        ("https://example.com:443", "https://example.com"),
        ("http://example.com:80/", "http://example.com"),
        ("http://example.com:8080", "http://example.com:8080"),
        ("https://example.com:80", "https://example.com:80"),
        ("https://example.com.", "https://example.com"),
        ("https://bücher.example", "https://xn--bcher-kva.example"),
        ("https://BÜCHER.example", "https://xn--bcher-kva.example"),
        ("https://xn--bcher-kva.example", "https://xn--bcher-kva.example"),
        ("https://exemple。fr", "https://exemple.fr"),
        ("https://sub-1.ex_ample.example", "https://sub-1.ex_ample.example"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("https://[::1]", "https://[::1]"),
        ("https://[::1]:8443/", "https://[::1]:8443"),
        ("https://[2001:DB8:0:0:0:0:0:1]", "https://[2001:db8::1]"),
        ("https://localhost", "https://localhost"),
    ],
)
def test_origin_is_normalized_deterministically(raw: str, canonical: str) -> None:
    origin = Origin.parse(raw)

    assert str(origin) == canonical
    assert Origin.parse(str(origin)) == origin  # idempotent
    assert Origin.parse(raw) == origin  # déterministe


def test_origin_exposes_explicit_components() -> None:
    assert Origin.parse("https://Example.com") == Origin("https", "example.com", 443)
    assert Origin.parse("http://example.com:8080").port == 8080
    assert Origin.parse("https://[::1]").host == "::1"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "example.com",
        "//example.com",
        "ftp://example.com",
        "javascript:alert(1)",
        "https://",
        "https:///chemin",
        "https://:443",
        "https://example.com/chemin",
        "https://example.com/a/b",
        "https://example.com//",
        "https://example.com?x=1",
        "https://example.com/?",
        "https://example.com#fragment",
        "https://example.com/#",
        "https://user@example.com",
        "https://user:secret@example.com",
        "https://example.com@evil.example",
        "https://:secret@example.com",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:abc",
        "https://example.com:80:90",
        "https://exam ple.com",
        "https://exam\tple.com",
        "https://exa\x00mple.com",
        "https://example.com\\@evil.example",
        "https://fe80::1%25eth0",
        "https://[fe80::1%25eth0]",
        "https://[::1",
        "https://a..example",
        "https://-example.com",
        "https://example-.com",
        "https://" + "a" * 64 + ".example",
        "https://" + ".".join(["a" * 60] * 5),
        "https://exa*mple.com",
        "https://exa/mple.com:x",
        "https://127.1",
        "https://0x7f000001",
        "https://2130706433",
        "https://192.168.001.001",
        "https://1.2.3",
        "https://" + "ü" * 70 + ".example",
        "https://.example",
    ],
)
def test_invalid_origins_are_refused(raw: str) -> None:
    with pytest.raises(InvalidOriginError):
        Origin.parse(raw)


def test_different_schemes_hosts_and_ports_are_different_origins() -> None:
    assert Origin.parse("http://example.com") != Origin.parse("https://example.com")
    assert Origin.parse("https://example.com") != Origin.parse("https://example.com:8443")
    assert Origin.parse("https://example.com") != Origin.parse("https://www.example.com")


# --- Création du défi ------------------------------------------


def test_token_comes_from_secrets_token_urlsafe_32(tmp_path, monkeypatch) -> None:
    calls = []
    real = secrets.token_urlsafe

    def spy(nbytes=None):
        calls.append(nbytes)
        return real(nbytes)

    monkeypatch.setattr(secrets, "token_urlsafe", spy)

    issued = ChallengeStore(tmp_path / "challenges.json").issue(EXAMPLE)

    assert calls == [32]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", issued.token) is not None
    assert issued.challenge.created_at.tzinfo is not None


def test_two_challenges_never_share_a_token(tmp_path) -> None:
    first = store(tmp_path).issue(EXAMPLE)
    second = store(tmp_path).issue(OTHER)

    assert (first.token == second.token) is False


def test_the_challenge_lasts_exactly_24_hours_and_uses_the_injected_clock(tmp_path) -> None:
    clock = Clock(T0.replace(microsecond=987_654))
    state = store(tmp_path, clock)

    issued = state.issue(EXAMPLE)

    assert CHALLENGE_TTL == timedelta(hours=24)
    assert issued.challenge.created_at == T0
    assert issued.challenge.expires_at == T0 + timedelta(hours=24)
    clock.moment = T0 + timedelta(hours=23, minutes=59, seconds=59)
    assert state.get(EXAMPLE) is not None
    clock.moment = T0 + timedelta(hours=24)
    assert state.get(EXAMPLE) is None


def test_default_clock_is_the_real_utc_clock(tmp_path) -> None:
    issued = ChallengeStore(tmp_path / "challenges.json").issue(EXAMPLE)

    assert abs(datetime.now(UTC) - issued.challenge.created_at) < timedelta(seconds=10)


def test_timezone_aware_clocks_are_converted_to_utc(tmp_path) -> None:
    from datetime import timezone

    paris = timezone(timedelta(hours=1))
    state = store(tmp_path, Clock(datetime(2026, 12, 5, 11, 0, 0, tzinfo=paris)))

    assert state.issue(EXAMPLE).challenge.created_at == T0


def test_only_the_sha256_of_the_token_is_stored(tmp_path) -> None:
    state = store(tmp_path)

    issued = state.issue(EXAMPLE)
    raw = state.path.read_bytes()
    document = json.loads(raw)

    assert contains(raw, issued.token) is False
    assert contains(raw, issued.token[:12]) is False
    assert document == {
        "challenges": [
            {
                "created_at": "2026-12-05T10:00:00Z",
                "expires_at": "2026-12-06T10:00:00Z",
                "origin": "https://example.com",
                "token_sha256": hashlib.sha256(issued.token.encode()).hexdigest(),
            }
        ],
        "version": 1,
    }
    assert raw.endswith(b"\n") and not raw.endswith(b"\n\n") and b"\r" not in raw
    assert issued.challenge.fingerprint == document["challenges"][0]["token_sha256"][:12]


def test_the_token_never_appears_in_representations(tmp_path) -> None:
    issued = store(tmp_path).issue(EXAMPLE)

    for value in (repr(issued), str(issued), repr(issued.challenge), str(issued.challenge)):
        assert contains(value, issued.token) is False
    assert isinstance(issued, IssuedChallenge) and issued.replaced is False


def test_state_directory_is_created_when_missing(tmp_path) -> None:
    state = ChallengeStore(tmp_path / "a" / "b" / "challenges.json", clock=Clock())

    state.issue(EXAMPLE)

    assert state.path.is_file()


# --- Un seul défi valide par origine ------------------------------------------


def test_issuing_again_replaces_the_previous_challenge(tmp_path) -> None:
    state = store(tmp_path, token_factory=tokens("premier-jeton", "second-jeton"))

    first = state.issue(EXAMPLE)
    second = state.issue(EXAMPLE)
    entries = json.loads(state.path.read_bytes())["challenges"]

    assert first.replaced is False and second.replaced is True
    assert len(entries) == 1
    assert entries[0]["token_sha256"] == hashlib.sha256(b"second-jeton").hexdigest()
    assert contains(state.path.read_bytes(), hashlib.sha256(b"premier-jeton").hexdigest()) is False
    assert state.get(EXAMPLE) == second.challenge


def test_challenges_of_other_origins_are_kept(tmp_path) -> None:
    state = store(tmp_path)
    keep = state.issue(OTHER)
    state.issue(EXAMPLE)
    state.issue(Origin.parse("https://example.com:8443"))

    assert state.get(OTHER) == keep.challenge
    assert len(json.loads(state.path.read_bytes())["challenges"]) == 3


def test_regeneration_after_expiry_creates_a_fresh_challenge(tmp_path) -> None:
    clock = Clock()
    state = store(tmp_path, clock, token_factory=tokens("ancien", "nouveau"))
    state.issue(EXAMPLE)
    clock.moment = T0 + timedelta(days=2)

    reissued = state.issue(EXAMPLE)

    assert reissued.replaced is False  # l'ancien défi avait expiré
    assert len(json.loads(state.path.read_bytes())["challenges"]) == 1


def test_expired_challenges_are_pruned_on_the_next_write(tmp_path) -> None:
    clock = Clock()
    state = store(tmp_path, clock)
    state.issue(EXAMPLE)
    clock.moment = T0 + timedelta(hours=25)

    state.issue(OTHER)
    origins = [entry["origin"] for entry in json.loads(state.path.read_bytes())["challenges"]]

    assert origins == ["https://example.org"]
    assert state.get(EXAMPLE) is None


def test_the_number_of_challenges_is_bounded(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(ownership, "MAX_CHALLENGES", 3)
    clock = Clock()
    state = store(tmp_path, clock)
    for index in range(5):
        clock.moment = T0 + timedelta(minutes=index)
        state.issue(Origin.parse(f"https://site{index}.example"))

    origins = {entry["origin"] for entry in json.loads(state.path.read_bytes())["challenges"]}

    assert origins == {f"https://site{index}.example" for index in (2, 3, 4)}
    assert MAX_CHALLENGES == 200


def test_reading_never_writes_to_disk(tmp_path) -> None:
    state = store(tmp_path)

    assert state.get(EXAMPLE) is None
    assert not state.path.exists() and not state.path.parent.exists()


# --- Fichier absent, corrompu, falsifié ------------------------------------------


def seed(state: ChallengeStore, *entries: dict, version: int = 1) -> None:
    state.path.parent.mkdir(parents=True, exist_ok=True)
    state.path.write_text(json.dumps({"version": version, "challenges": list(entries)}), "utf-8")


def valid_entry(**overrides) -> dict:
    entry = {
        "origin": "https://example.com",
        "token_sha256": "a" * 64,
        "created_at": "2026-12-05T09:00:00Z",
        "expires_at": "2026-12-06T09:00:00Z",
    }
    entry.update(overrides)
    return entry


def test_a_well_formed_entry_is_accepted(tmp_path) -> None:
    state = store(tmp_path)
    seed(state, valid_entry())

    challenge = state.get(EXAMPLE)

    assert challenge is not None and challenge.fingerprint == "a" * 12
    assert state.warnings == []


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"pas du json",
        b"\xff\xfe\x00binaire",
        b"[]",
        b'"texte"',
        b'{"version": 1}',
        b'{"version": 2, "challenges": []}',
        b'{"version": 1, "challenges": {}}',
        b"{" * 1000,
        pytest.param(b"[" * 50_000, id="lists nested without end"),
        pytest.param(b'{"a":' * 10_000, id="objects nested without end"),
    ],
)
def test_corrupted_state_is_ignored_set_aside_and_replaced(tmp_path, content: bytes) -> None:
    state = store(tmp_path)
    state.path.parent.mkdir(parents=True)
    state.path.write_bytes(content)

    assert state.get(EXAMPLE) is None
    assert state.path.read_bytes() == content  # la lecture ne touche à rien
    assert state.warnings == ["corrupted state file: ignored"]

    issued = state.issue(EXAMPLE)

    assert state.path.with_name("challenges.json.corrupt").read_bytes() == content
    assert state.warnings == [
        "corrupted state file: ignored and set aside (challenges.json.corrupt)"
    ]
    assert state.get(EXAMPLE) == issued.challenge


def test_an_oversized_state_file_is_treated_as_corrupted(tmp_path) -> None:
    state = store(tmp_path)
    state.path.parent.mkdir(parents=True)
    state.path.write_bytes(b" " * (MAX_STATE_BYTES + 1))

    assert state.get(EXAMPLE) is None
    assert state.warnings == ["corrupted state file: ignored"]


def test_a_failure_to_set_the_corrupted_file_aside_is_reported(tmp_path, monkeypatch) -> None:
    state = store(tmp_path)
    state.path.parent.mkdir(parents=True)
    state.path.write_bytes(b"corrompu")
    real = os.replace
    calls = []

    def fail_first(source, destination):
        calls.append(destination)
        if len(calls) == 1:
            raise PermissionError("refusé")
        real(source, destination)

    monkeypatch.setattr(os, "replace", fail_first)

    state.issue(EXAMPLE)

    assert state.warnings == ["corrupted state file: ignored and replaced"]
    assert state.get(EXAMPLE) is not None


@pytest.mark.parametrize(
    ("label", "entry"),
    [
        ("expiration prolongée", valid_entry(expires_at="2026-12-07T09:00:00Z")),
        ("expiration raccourcie", valid_entry(expires_at="2026-12-05T11:00:00Z")),
        (
            "création dans le futur",
            valid_entry(created_at="2026-12-05T11:00:00Z", expires_at="2026-12-06T11:00:00Z"),
        ),
        ("hachage trop court", valid_entry(token_sha256="abc")),
        ("hachage non hexadécimal", valid_entry(token_sha256="z" * 64)),
        ("hachage en majuscules", valid_entry(token_sha256="A" * 64)),
        ("origine non canonique", valid_entry(origin="https://EXAMPLE.com")),
        ("origine avec chemin", valid_entry(origin="https://example.com/x")),
        ("origine invalide", valid_entry(origin="pas une origine")),
        ("date illisible", valid_entry(created_at="hier")),
        ("date sans Z", valid_entry(created_at="2026-12-05T09:00:00")),
        (
            "date at the end of the calendar",
            valid_entry(created_at="9999-12-31T12:00:00Z", expires_at="9999-12-31T13:00:00Z"),
        ),
        ("champ en trop", valid_entry(jeton="en clair")),
        ("type incorrect", valid_entry(token_sha256=12)),
        ("entrée non objet", "texte"),
        ("entrée vide", {}),
    ],
)
def test_falsified_or_malformed_entries_are_discarded(tmp_path, label, entry) -> None:
    state = store(tmp_path)
    good = valid_entry(origin="https://example.org")
    seed(state, entry, good)

    assert state.get(EXAMPLE) is None, label
    assert state.get(OTHER) is not None  # les entrées saines survivent
    assert state.warnings == ["1 invalid or forged entry(ies) ignored"]


def test_a_small_clock_skew_is_tolerated(tmp_path) -> None:
    state = store(tmp_path)
    seed(state, valid_entry(created_at="2026-12-05T10:04:00Z", expires_at="2026-12-06T10:04:00Z"))

    assert state.get(EXAMPLE) is not None


def test_duplicate_origins_keep_only_the_newest_challenge(tmp_path) -> None:
    state = store(tmp_path)
    older = valid_entry(token_sha256="1" * 64)
    newer = valid_entry(
        token_sha256="2" * 64, created_at="2026-12-05T09:30:00Z", expires_at="2026-12-06T09:30:00Z"
    )
    seed(state, newer, older, newer)

    challenge = state.get(EXAMPLE)

    assert challenge is not None and challenge.token_sha256 == "2" * 64


def test_an_unreadable_state_path_is_reported_and_writing_then_fails(tmp_path) -> None:
    state = store(tmp_path)
    state.path.mkdir(parents=True)  # un dossier à la place du fichier

    assert state.get(EXAMPLE) is None
    assert len(state.warnings) == 1 and state.warnings[0].startswith("unreadable state file")
    with pytest.raises(OSError):
        state.issue(EXAMPLE)
    assert [path.name for path in state.path.parent.iterdir()] == ["challenges.json"]  # aucun .tmp


# --- Écriture atomique et permissions ------------------------------------------


def test_a_failed_replacement_leaves_the_previous_state_and_no_temporary_file(
    tmp_path, monkeypatch
) -> None:
    state = store(tmp_path)
    kept = state.issue(OTHER)
    before = state.path.read_bytes()

    def refuse(source, destination):
        raise PermissionError(13, "Permission denied", str(destination))

    monkeypatch.setattr(os, "replace", refuse)

    with pytest.raises(PermissionError):
        state.issue(EXAMPLE)

    assert state.path.read_bytes() == before
    assert sorted(path.name for path in state.path.parent.iterdir()) == ["challenges.json"]
    monkeypatch.undo()
    assert state.get(OTHER) == kept.challenge


def test_a_directory_blocked_by_a_file_is_an_error(tmp_path) -> None:
    blocker = tmp_path / "state"
    blocker.write_text("fichier", encoding="utf-8")

    with pytest.raises(OSError):
        ChallengeStore(blocker / "challenges.json", clock=Clock()).issue(EXAMPLE)


def test_a_failing_chmod_does_not_prevent_writing(tmp_path, monkeypatch) -> None:
    def refuse(self, mode):
        raise PermissionError("chmod refusé")

    monkeypatch.setattr(Path, "chmod", refuse)
    state = store(tmp_path)

    state.issue(EXAMPLE)

    assert state.get(EXAMPLE) is not None


@pytest.mark.skipif(not POSIX, reason="les droits POSIX n'existent pas sous Windows")
def test_posix_file_and_directory_are_restricted_to_the_owner(tmp_path) -> None:
    state = store(tmp_path)

    state.issue(EXAMPLE)

    assert state.path.stat().st_mode & 0o777 == 0o600
    assert state.path.parent.stat().st_mode & 0o777 == 0o700
    assert state.restricted_permissions is True


@pytest.mark.skipif(POSIX, reason="comportement propre à Windows")
def test_windows_never_claims_restricted_permissions(tmp_path) -> None:
    state = store(tmp_path)

    state.issue(EXAMPLE)

    assert state.restricted_permissions is False
    assert state.get(EXAMPLE) is not None  # le fichier reste utilisable


def test_the_restricted_flag_starts_false(tmp_path) -> None:
    assert store(tmp_path).restricted_permissions is False


# --- Types préparés pour la suite : aucune preuve n'est fabricable ----------------


def proof_arguments(**overrides):
    arguments = {
        "origin": EXAMPLE,
        "method": OwnershipMethod.WELL_KNOWN,
        "verified_at": T0,
        "expires_at": T0 + CHALLENGE_TTL,
        "fingerprint": "0123456789ab",
        "pinned_addresses": ("93.184.216.34",),
    }
    arguments.update(overrides)
    return arguments


def test_an_ownership_proof_cannot_be_built_without_the_verification_authority() -> None:
    with pytest.raises(PermissionError, match="can only be created by the verification"):
        OwnershipProof(**proof_arguments())
    with pytest.raises(PermissionError):
        OwnershipProof(**proof_arguments(), authority=object())


def test_no_public_api_of_this_module_produces_a_proof(tmp_path) -> None:
    state = store(tmp_path)
    issued = state.issue(EXAMPLE)

    produced = [issued, issued.challenge, state.get(EXAMPLE), Origin.parse("https://example.com")]

    assert not any(isinstance(item, OwnershipProof) for item in produced)
    public = [name for name in dir(ChallengeStore) if not name.startswith("_")]
    assert sorted(public) == ["get", "issue"]


def test_the_proof_type_validates_its_content_once_authorized() -> None:
    authority = ownership._AUTHORITY

    proof = OwnershipProof(**proof_arguments(), authority=authority)

    assert proof.method is OwnershipMethod.WELL_KNOWN and proof.origin == EXAMPLE
    assert "authority" not in repr(proof)
    for bad in (
        proof_arguments(fingerprint="court"),
        proof_arguments(fingerprint="0123456789AB"),
        proof_arguments(expires_at=T0 - timedelta(seconds=1)),
    ):
        with pytest.raises(ValueError, match="Inconsistent ownership proof"):
            OwnershipProof(**bad, authority=authority)


def test_ownership_methods_match_the_documented_names() -> None:
    assert [method.value for method in OwnershipMethod] == ["well-known", "meta", "loopback"]


def test_challenge_is_an_immutable_value() -> None:
    challenge = Challenge(EXAMPLE, "a" * 64, T0, T0 + CHALLENGE_TTL)

    with pytest.raises(AttributeError):
        challenge.token_sha256 = "b" * 64  # type: ignore[misc]
    assert challenge.is_expired(T0 + CHALLENGE_TTL) and not challenge.is_expired(T0)


def test_module_does_not_import_the_network_stack() -> None:
    source = Path(ownership.__file__).read_text(encoding="utf-8")

    for forbidden in ("httpx", "import socket", "urllib.request", "asyncio"):
        assert forbidden not in source
    assert sys.modules["patchwork.safety.ownership"] is ownership
