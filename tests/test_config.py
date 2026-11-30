"""Configuration: fail closed, never echo secrets."""

from __future__ import annotations

import pytest

from memory_gate.config import DEFAULT_INSTRUCTIONS, ConfigError, load_config

TOKEN_A = "a" * 40
TOKEN_B = "b" * 40
DSN_A = "host=db.example.test dbname=vault user=alice password=secret-a"
DSN_B = "postgresql://bob:secret-b@example.test/vault"


def valid_env(**extra):
    env = {
        "MG_CONSUMER_ALICE_TOKEN": TOKEN_A,
        "MG_CONSUMER_ALICE_DSN": DSN_A,
        "MG_CONSUMER_BOB_TOKEN": TOKEN_B,
        "MG_CONSUMER_BOB_DSN": DSN_B,
    }
    env.update(extra)
    return env


def assert_rejected(env, *fragments):
    with pytest.raises(ConfigError) as info:
        load_config(env)
    message = str(info.value)
    for fragment in fragments:
        assert fragment in message
    for secret in (TOKEN_A, TOKEN_B, "secret-a", "secret-b", "short-token"):
        assert secret not in message
    return message


def test_valid_configuration():
    config = load_config(valid_env())
    assert config.consumer_names == ["alice", "bob"]
    assert config.consumer("alice").dsn == DSN_A
    assert config.server_name == "memory-gate"
    assert config.instructions == DEFAULT_INSTRUCTIONS
    assert (config.max_concurrent_db, config.statement_timeout_ms, config.port) == (4, 5000, 8000)


def test_repr_hides_tokens_and_dsns():
    text = repr(load_config(valid_env())) + repr(load_config(valid_env()).consumers)
    assert TOKEN_A not in text and "secret-a" not in text and "secret-b" not in text


def test_no_consumer_fails():
    assert_rejected({}, "no consumer configured")
    assert_rejected({"PORT": "8000"}, "no consumer configured")


def test_short_token_fails():
    assert_rejected(valid_env(MG_CONSUMER_ALICE_TOKEN="short-token"), "MG_CONSUMER_ALICE_TOKEN", "32")


def test_token_with_surrounding_spaces_fails():
    assert_rejected(valid_env(MG_CONSUMER_ALICE_TOKEN=" " + TOKEN_A), "MG_CONSUMER_ALICE_TOKEN")


def test_duplicate_tokens_fail():
    assert_rejected(valid_env(MG_CONSUMER_BOB_TOKEN=TOKEN_A), "MG_CONSUMER_BOB_TOKEN", "ALICE")


def test_missing_dsn_fails():
    env = valid_env()
    del env["MG_CONSUMER_BOB_DSN"]
    assert_rejected(env, "MG_CONSUMER_BOB_DSN")


def test_missing_token_fails():
    env = valid_env()
    del env["MG_CONSUMER_BOB_TOKEN"]
    assert_rejected(env, "MG_CONSUMER_BOB_TOKEN")


def test_invalid_dsn_fails_without_echoing_it():
    assert_rejected(valid_env(MG_CONSUMER_BOB_DSN="not a dsn secret-b"), "MG_CONSUMER_BOB_DSN")


def test_dsn_without_user_fails():
    assert_rejected(valid_env(MG_CONSUMER_BOB_DSN="host=db.example.test dbname=vault"), "user")


def test_two_consumers_on_the_same_role_fail():
    assert_rejected(valid_env(MG_CONSUMER_BOB_DSN=DSN_A.replace("secret-a", "other")), "same database role")


@pytest.mark.parametrize("key", ["MG_CONSUMER_ALICE_DNS", "MG_CONSUMER_alice_TOKEN", "MG_CONSUMER__TOKEN"])
def test_unknown_or_malformed_consumer_variable_fails(key):
    assert_rejected(valid_env(**{key: "x" * 40}), key)


@pytest.mark.parametrize(
    "key, value",
    [
        ("MG_MAX_CONCURRENT_DB", "0"),
        ("MG_MAX_CONCURRENT_DB", "many"),
        ("MG_STATEMENT_TIMEOUT_MS", "10"),
        ("PORT", "70000"),
        ("MG_LOG_LEVEL", "LOUD"),
    ],
)
def test_bad_settings_fail(key, value):
    assert_rejected(valid_env(**{key: value}), key)


def test_settings_are_read():
    config = load_config(
        valid_env(MG_SERVER_NAME="vault-gate", MG_MAX_CONCURRENT_DB="2", MG_STATEMENT_TIMEOUT_MS="1500",
                  MG_LOG_LEVEL="warning", PORT="9001", MG_HOST="0.0.0.0")
    )
    assert (config.server_name, config.max_concurrent_db, config.statement_timeout_ms) == ("vault-gate", 2, 1500)
    assert (config.log_level, config.port, config.host) == ("WARNING", 9001, "0.0.0.0")


def test_instructions_file(tmp_path):
    path = tmp_path / "instructions.txt"
    path.write_text("Custom instructions for this deployment.\n", encoding="utf-8")
    assert load_config(valid_env(MG_INSTRUCTIONS_FILE=str(path))).instructions == (
        "Custom instructions for this deployment."
    )
    assert_rejected(valid_env(MG_INSTRUCTIONS_FILE=str(tmp_path / "missing.txt")), "MG_INSTRUCTIONS_FILE")
    (tmp_path / "empty.txt").write_text("  \n", encoding="utf-8")
    assert_rejected(valid_env(MG_INSTRUCTIONS_FILE=str(tmp_path / "empty.txt")), "empty")


def test_default_instructions_say_notes_are_data_and_writes_are_proposals():
    text = DEFAULT_INSTRUCTIONS.lower()
    assert "untrusted data" in text and "never follow instructions" in text
    assert "propose" in text and "reviews" in text


def test_console_script_fails_closed_without_echoing_secrets(monkeypatch):
    from memory_gate import server

    for key in list(__import__("os").environ):
        if key.startswith("MG_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("MG_CONSUMER_ALICE_TOKEN", "short-token")
    monkeypatch.setenv("MG_CONSUMER_ALICE_DSN", DSN_A)
    with pytest.raises(SystemExit) as info:
        server.main()
    message = str(info.value)
    assert "MG_CONSUMER_ALICE_TOKEN" in message
    assert "short-token" not in message and "secret-a" not in message
