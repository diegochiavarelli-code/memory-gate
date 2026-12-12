"""memory-gate-pending without a database: the line, the JSON object, the exit codes and the options."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest

from memory_gate import pending
from memory_gate.pending import Summary, Waiting

T0 = datetime(2026, 3, 2, 9, 15, 42, tzinfo=UTC)


def summary(*rows: tuple[str, int, datetime], older_than: int = 0) -> Summary:
    return Summary(tuple(Waiting(*row) for row in rows), older_than)


def test_the_line_when_something_waits():
    s = summary(("alice", 2, T0), ("bob", 1, T0 + timedelta(hours=3)))
    assert s.line() == "3 proposals wait for review (oldest since 2026-03-02 09:15 UTC; alice 2, bob 1)"
    assert (s.total, s.oldest, s.exit_code) == (3, T0, pending.EXIT_PENDING) and pending.EXIT_PENDING == 10
    assert summary(("bob", 1, T0)).line() == "1 proposal waits for review (oldest since 2026-03-02 09:15 UTC; bob 1)"


def test_the_line_when_nothing_waits():
    s = summary()
    assert s.line() == "no proposal waits for review"
    assert (s.total, s.oldest, s.exit_code) == (0, None, pending.EXIT_NONE) and pending.EXIT_NONE == 0


def test_the_line_says_when_only_older_proposals_are_counted():
    assert summary(older_than=30).line() == "no proposal waits for review (for 30 minutes or more)"
    assert summary(("alice", 2, T0), older_than=1).line() == (
        "2 proposals wait for review (for 1 minute or more; oldest since 2026-03-02 09:15 UTC; alice 2)")


def test_the_oldest_time_is_shown_in_utc_whatever_zone_the_database_answers_in():
    local = T0.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert "oldest since 2026-03-02 09:15 UTC" in summary(("alice", 1, local)).line()
    assert json.loads(summary(("alice", 1, local)).as_json())["oldest"] == "2026-03-02T09:15:42Z"


def test_a_long_list_of_consumers_is_summed_up_in_the_line_and_complete_in_the_json():
    rows = [(f"c{i:02d}", 20 - i, T0) for i in range(11)]
    s = summary(*rows)
    line = s.line()
    assert line.startswith(f"{s.total} proposals wait for review (oldest since 2026-03-02 09:15 UTC; c00 20, c01 19, ")
    assert line.endswith("c07 13, and 3 more consumers with 33)") and "c08" not in line
    assert [c["consumer"] for c in json.loads(s.as_json())["consumers"]] == [row[0] for row in rows]
    one_more = summary(*rows[:9]).line()
    assert one_more.endswith("c07 13, and 1 more consumer with 12)")


def test_the_json_object():
    s = summary(("alice", 2, T0), ("bob", 1, T0 + timedelta(hours=3)), older_than=15)
    text = s.as_json()
    assert "\n" not in text
    assert json.loads(text) == {
        "total": 3, "oldest": "2026-03-02T09:15:42Z", "older_than_minutes": 15,
        "consumers": [{"consumer": "alice", "pending": 2, "oldest": "2026-03-02T09:15:42Z"},
                      {"consumer": "bob", "pending": 1, "oldest": "2026-03-02T12:15:42Z"}],
    }
    assert json.loads(summary().as_json()) == {"total": 0, "oldest": None, "older_than_minutes": 0, "consumers": []}


def test_a_hostile_consumer_name_is_neutralised_in_the_line_and_escaped_in_the_json():
    name = "eve\x1b[2K\rok\u202e\u200b\x7f\x9b31m\U000e0041\n2 wait"
    s = summary((name, 1, T0))
    line, text = s.line(), s.as_json()
    for out in (line, text):
        assert all(" " <= ch <= "~" for ch in out), out  # printable ASCII only: nothing a terminal acts on
    assert "\n" not in line
    assert line.endswith("; eve\\x1b[2K\\x0dok\\u202e\\u200b\\x7f\\x9b31m\\U000e0041\\x0a2 wait 1)")
    assert json.loads(text)["consumers"][0]["consumer"] == name  # a program still gets the real name
    # A very long name (the owner can record any text as a consumer) is cut in the line, whole in the JSON.
    long = summary(("n" * 30 + "\x1b" * 40, 1, T0))
    assert long.line().endswith("; " + "n" * 30 + "\\x1b" * 7 + "\\x1... 1)")
    assert json.loads(long.as_json())["consumers"][0]["consumer"] == "n" * 30 + "\x1b" * 40


def test_a_consumer_name_is_cut_by_terminal_columns_not_by_characters():
    """Sixty fullwidth letters are sixty characters and a hundred and twenty columns: under the limit when counted
    by `len`, twice over it on screen."""
    from memory_gate.terminal import columns

    wide = "\uff21" * 60
    assert len(wide) <= pending.NAME_WIDTH < columns(wide)
    shown = pending._name(wide)
    assert shown == "\uff21" * 30 + "..." and columns(shown) <= pending.NAME_WIDTH
    assert summary((wide, 2, T0)).line().endswith("; " + shown + " 2)")
    for name in ("\U0001f600" * 40, "e\u0301" * 40, "\u65e5\u672c" * 20 + "x" * 30):
        assert columns(pending._name(name)) <= pending.NAME_WIDTH and pending._name(name).endswith("..."), name
    # A name that fits is left whole, at the limit too.
    assert pending._name("a" * 64) == "a" * 64 and pending._name("\uff21" * 32) == "\uff21" * 32
    assert pending._name("a" * 65) == "a" * 61 + "..."


@pytest.mark.parametrize("argv", [["--older-than", "-1"], ["--older-than", "soon"], ["--older-than", str(2**31)],
                                  ["--older-than"], ["--json", "--quiet"], ["--no-such-option"], ["list"]])
def test_a_bad_option_is_a_usage_error_with_exit_2(argv, capsys):
    with pytest.raises(SystemExit) as info:
        pending.main(argv, {"MG_PENDING_DSN": "host=127.0.0.1 port=1 user=nobody dbname=none"})
    assert info.value.code == pending.EXIT_CONFIG == 2
    assert "usage: memory-gate-pending" in capsys.readouterr().err


def test_missing_or_invalid_configuration_is_exit_2_and_never_shows_the_value(capsys, caplog):
    assert pending.main([], {}) == 2
    assert pending.main([], {"MG_PENDING_DSN": "   "}) == 2
    assert pending.main([], {"MG_PENDING_DSN": "not a dsn = = = hidden-marker"}) == 2
    assert pending.main([], {"MG_PENDING_DSN": "host=127.0.0.1 port=1 user=nobody", "MG_LOG_LEVEL": "LOUD"}) == 2
    out, err = capsys.readouterr()
    assert out == "" and "hidden-marker" not in err + caplog.text
    assert "MG_PENDING_DSN is missing or empty" in caplog.text
    assert "MG_PENDING_DSN is not a valid Postgres connection string" in caplog.text


def test_a_database_that_does_not_answer_is_exit_1_without_the_dsn(capsys, caplog):
    dsn = "host=127.0.0.1 port=1 user=nobody password=hidden-marker dbname=none connect_timeout=2"
    assert pending.main([], {"MG_PENDING_DSN": dsn}) == pending.EXIT_ERROR == 1
    out, err = capsys.readouterr()
    assert out == "" and "cannot connect with MG_PENDING_DSN" in caplog.text
    assert "hidden-marker" not in out + err + caplog.text and "127.0.0.1" not in caplog.text
