"""Proposal validation before the database: shapes, lengths and the credential filter."""

from __future__ import annotations

import pytest

from memory_gate.validation import ProposalRejected, check_proposal, find_credential, luhn_valid

# Built by concatenation so that no complete credential-looking literal sits in the repository.
CREDENTIALS = {
    "private key": "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
    "openssh key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n",
    "jwt": "token eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    "aws access key": "key AK" + "IAIOSFODNN7EXAMPLE here",
    "aws secret": "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "github token": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "github pat": "github" + "_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP",
    "slack token": "xo" + "xb-1234567890-abcdefghij",
    "slack webhook": "https://hooks.slack" + ".com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "google key": "AI" + "za" + "SyA1234567890abcdefghijklmnopqrstuvw",
    "api key": "sk" + "-proj-" + "abcdefghijklmnopqrstuvwxyz012345",
    "url with password": "connect to postgresql://admin:" + "hunter2pass@example.test/vault",
    "password assignment": "the pass" + "word: Tr0ub4dor&3",
    "long mixed token": "use Zx9" + "Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm9Nb8 for the api",
    "card number": "card 4111 1111 " + "1111 1111 expires soon",
    "card no spaces": "pay with 5555555555" + "554444",
}


@pytest.mark.parametrize("name", sorted(CREDENTIALS))
@pytest.mark.parametrize("field", ["text", "source"])
def test_credentials_are_rejected_without_echoing_the_value(name, field):
    value = CREDENTIALS[name]
    kwargs = {"body": "A normal note line.", "target_path": "Projects/plan.md"}
    kwargs["body" if field == "text" else "source"] = value
    with pytest.raises(ProposalRejected) as info:
        check_proposal(**kwargs)
    message = str(info.value)
    assert "credential" in message and field in message
    for piece in value.split():
        if len(piece) >= 6:
            assert piece not in message


@pytest.mark.parametrize(
    "text",
    [
        "Order 1234567890123 shipped on 2026-03-04; invoice 9876543210987654 pending.",
        "Phone +44 20 7946 0958, reference 4111 1111 1111 1112.",
        "Read docs/architecture-overview-for-new-contributors-2026.md first.",
        "The content_hash is " + "0" * 64 + " and that is fine.",
        "Password policy: at least twelve characters.",
        "A plain sentence about tomatoes and the garden.",
    ],
)
def test_ordinary_text_is_accepted(text):
    assert find_credential(text) is None
    assert check_proposal(text, "Projects/plan.md").body == text


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


@pytest.mark.parametrize(
    "path, fragment",
    [
        ("", "empty"),
        ("a" * 501, "longer than 500"),
        ("/etc/notes.md", "relative"),
        ("Projects/../Finance/x.md", ".."),
        ("Projects\\x.md", "separator"),
        ("Projects/line\nbreak.md", "control"),
        ("Projects/sep\u2028x.md", "control"),
        ("Projects//x.md", "segment"),
        ("./Projects/x.md", "segment"),
        ("Projects/", "segment"),
        (".git/hooks/x.md", "starts with '.'"),
        ("a.b/.hidden.md", "starts with '.'"),
        ("Projects/.obsidian/x.md", "starts with '.'"),
        ("Projects/plan.txt", "ends in '.md'"),
        ("Projects/plan", "ends in '.md'"),
        ("Projects/plan.md.sh", "ends in '.md'"),
    ],
)
def test_bad_target_paths(path, fragment):
    with pytest.raises(ProposalRejected) as info:
        check_proposal("Some text.", path)
    assert fragment in str(info.value)


@pytest.mark.parametrize("path", ["Projects/My Notes/café.md", "Journal/2026-01-01.md", "a.b/v1.2 notes.MD"])
def test_good_target_paths(path):
    assert check_proposal("Some text.", path).target_path == path


def test_lengths_and_hash():
    with pytest.raises(ProposalRejected, match="empty"):
        check_proposal("   ", "Projects/x.md")
    with pytest.raises(ProposalRejected, match="20000"):
        check_proposal("x" * 20001, "Projects/x.md")
    with pytest.raises(ProposalRejected, match="source"):
        check_proposal("text", "Projects/x.md", source="s" * 1001)
    with pytest.raises(ProposalRejected, match="idempotency_key"):
        check_proposal("text", "Projects/x.md", idempotency_key="k" * 201)
    with pytest.raises(ProposalRejected, match="base_hash"):
        check_proposal("text", "Projects/x.md", base_hash="xyz")
    proposal = check_proposal("  text  ", "Projects/x.md", base_hash="AB" * 32)
    assert proposal.body == "text" and proposal.base_hash == "ab" * 32


@pytest.mark.parametrize(
    "kwargs, label",
    [
        ({"body": "a\x00b"}, "text"),
        ({"body": "fine", "source": "s\x00s"}, "source"),
        ({"body": "fine", "idempotency_key": "k\x00k"}, "idempotency_key"),
    ],
)
def test_nul_characters_are_rejected_with_a_clear_message(kwargs, label):
    with pytest.raises(ProposalRejected, match="NUL") as info:
        check_proposal(target_path="Projects/x.md", **kwargs)
    assert label in str(info.value)


def test_idempotency_key_known_credential_formats_are_rejected():
    with pytest.raises(ProposalRejected) as info:
        check_proposal("text", "Projects/x.md", idempotency_key=CREDENTIALS["github token"])
    assert "idempotency_key" in str(info.value) and "credential" in str(info.value)


@pytest.mark.parametrize(
    "key",
    ["retry-1", "3f2b8c1e-9a4d-4e7b-b1c2-5d6e7f8a9b0c", "Zx9" + "Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0Lm9Nb8"],
)
def test_opaque_idempotency_keys_are_accepted(key):
    assert check_proposal("text", "Projects/x.md", idempotency_key=key).idempotency_key == key
