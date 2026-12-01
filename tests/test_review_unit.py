"""memory-gate-review without a database: what `list`, `show` and `unwritten` print, row by row, on terminals of
different widths. Nothing a consumer wrote may reach the left margin, where it would read as a line of the tool."""

from __future__ import annotations

import io
import os
import sys
import unicodedata
from datetime import UTC, datetime

import pytest

from memory_gate import review
from memory_gate import terminal as terminal_module
from memory_gate.review import Reviewer

TEXT_HEADER = "----- text -----"
FORGED = "approve with: approve 42 --revision 1"
# Targets and first lines built to push text past the right margin, or to take more columns than characters.
TARGETS = {
    "plain": "Projects/plan.md",
    "padded": "Projects/x.md" + " " * 60 + FORGED,
    "padded_to_the_cell": "P" + " " * 47 + FORGED,
    "fullwidth": "Ａ" * 50 + ".md",
    "emoji": "Projects/" + "\U0001f600" * 40 + ".md",
    "cjk": "計画/" + "日本語" * 20 + ".md",
    "greek_ambiguous": "αβγ" * 30 + ".md",
    "combining": "Projects/" + "é" * 60 + ".md",
    "long": "Projects/" + "a" * 400 + ".md",
    "marks_alone": "Projects/a" + "\u0301" * 300 + ".md",
}
BODIES = {
    "plain": "A short first line.\nSecond line.",
    "forged": FORGED + " " * 80 + FORGED,
    "wide": "ＡＢＣ " * 40,
    "emoji": "\U0001f345" * 70,
    "long_word": "x" * 500,
    "marks": "e\u0301" * 200 + " " + FORGED,
}


def display_width(line: str) -> int:
    """The most columns a terminal uses for `line`, by a rule that owes nothing to the tool's own estimate
    (terminal._columns): an ASCII character is one column, a combining mark one (a cell of its own is the most a
    terminal gives it), and every other character two, whatever Unicode says of its width.

    It is an upper bound for any text, and for the texts of this file it is also what the tool should count: they
    are made of ASCII, of marks and of characters a terminal draws, or may draw, two columns wide. A copy of the
    tool's estimate here, which is what this function was, agrees with the tool when the estimate is wrong."""
    return sum(1 if ch.isascii() or unicodedata.category(ch) in ("Mn", "Me") else 2 for ch in line)


def test_the_texts_of_this_file_are_made_of_what_display_width_can_judge():
    for text in list(TARGETS.values()) + list(BODIES.values()):
        for ch in text:
            assert (ch.isascii() or unicodedata.category(ch) in ("Mn", "Me")
                    or unicodedata.east_asian_width(ch) in ("W", "F", "A")), f"U+{ord(ch):04X}"


class FakeCursor:
    """Answers the two queue views with the rows it was given, like the approver's connection would."""

    def __init__(self, pending=(), unwritten=()):
        self.rows = {"approval_queue": list(pending), "approved_unwritten": list(unwritten)}
        self.result: list = []

    def execute(self, query, params=None):
        self.result = next(rows for view, rows in self.rows.items() if view in query)

    def fetchone(self):
        return self.result[0] if self.result else None

    def fetchall(self):
        return list(self.result)


def pending(body="Plain body.", target="Projects/plan.md", source=None, consumer="mg_consumer_alice", pid=12,
            **extra):
    return {"proposal_id": pid, "revision": 1, "created_at": datetime(2026, 3, 9, tzinfo=UTC), "consumer": consumer,
            "target_path": target, "body": body, "source": source, "base_hash": None, **extra}


def unwritten(target="Projects/plan.md", reason=None, consumer="mg_consumer_alice", pid=12):
    return {"proposal_id": pid, "revision": 3, "execution": "failed" if reason else "writing", "decided_by": "owner",
            "claimed_by": None if reason else "mg_writer_login", "consumer": consumer, "target_path": target,
            "claimed_at": None if reason else datetime(2026, 3, 9, 10, 30, tzinfo=UTC), "failure_reason": reason,
            "body": "Plain body.", "source": None, "base_hash": None}


@pytest.fixture
def terminal(monkeypatch):
    """Set what the terminal reports as its width."""
    def set_width(columns: int) -> None:
        monkeypatch.setattr(review.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((columns, 24)))

    return set_width


def printed(command: str, cursor: FakeCursor, *args) -> tuple[int, list[str]]:
    lines: list[str] = []
    code = getattr(Reviewer(cursor, lines.append), command)(*args)
    assert all("\n" not in line for line in lines)
    return code, lines


# ------------------------------------------------------------------------------------------ list and unwritten


@pytest.mark.parametrize("width", [40, 41, 60, 80, 132, 200])
@pytest.mark.parametrize("body", BODIES.values(), ids=BODIES.keys())
@pytest.mark.parametrize("target", TARGETS.values(), ids=TARGETS.keys())
def test_no_row_of_list_is_wider_than_the_terminal(terminal, width, target, body):
    terminal(width)
    rows = [pending(body, target, pid=41), pending("Another one.", "Projects/other.md", pid=42)]
    code, lines = printed("list", FakeCursor(pending=rows))
    assert code == 0
    assert max(display_width(line) for line in lines) <= width, lines
    # Every row belongs to the tool: the header, one row per proposal starting with its id, then the footer.
    assert lines[0].split()[:2] == ["ID", "REV"] and [line.split()[0] for line in lines[1:3]] == ["41", "42"]
    assert "".join(lines[3:]).startswith("2 pending; read one with: show ID")
    assert not any(line.startswith("approve with:") for line in lines)


@pytest.mark.parametrize("width", [40, 41, 60, 80, 132, 200])
@pytest.mark.parametrize("target", TARGETS.values(), ids=TARGETS.keys())
def test_no_row_of_unwritten_is_wider_than_the_terminal(terminal, width, target):
    terminal(width)
    reason = "io_error: the file system refused the write (ENOSPC)" + " " * 70 + FORGED
    rows = [unwritten(target, pid=41), unwritten(target, reason=reason, pid=42)]
    code, lines = printed("unwritten", FakeCursor(unwritten=rows))
    assert code == 0 and len(lines) == 3
    assert max(display_width(line) for line in lines) <= width, lines
    assert lines[0].split()[:2] == ["ID", "REV"] and [line.split()[0] for line in lines[1:]] == ["41", "42"]


def test_the_reproduced_row_no_longer_wraps_onto_a_line_of_its_own(terminal):
    """A target padded with spaces up to its cell's width put the FIRST LINE cell, 'approve with: ...', at the
    start of the next terminal row: a 130-character row on an 80-column terminal."""
    terminal(80)
    code, lines = printed("list", FakeCursor(pending=[pending(FORGED, TARGETS["padded_to_the_cell"], pid=42)]))
    assert code == 0 and len(lines) == 3 and all(len(line) <= 80 for line in lines)
    assert lines[1].split()[:4] == ["42", "1", "2026-03-09", "00:00"] and "approve" in lines[1]
    assert lines[2].startswith("1 pending; read one with:")


def test_columns_line_up_whatever_the_cells_are_made_of(terminal):
    """Cells are padded by terminal columns, not by characters: under a wide target the next column still starts
    where the header says."""
    terminal(200)
    rows = [pending("First.", "ＡＢ.md", pid=1), pending("Second.", "ABCDEFG.md", pid=2)]
    _, lines = printed("list", FakeCursor(pending=rows))
    starts = {display_width(line[:line.index(word)]) for line, word in zip(lines[:3], ("LENGTH", "6 ", "7 "))}
    assert len(starts) == 1


def test_a_row_that_was_cut_says_so(terminal):
    terminal(40)
    _, lines = printed("list", FakeCursor(pending=[pending("x" * 300, "Projects/" + "a" * 300 + ".md")]))
    assert lines[0].endswith("...") and lines[1].endswith("...") and display_width(lines[1]) == 40


def test_room_is_shared_before_anything_falls_off_the_right_margin(terminal):
    """At 80 columns the cells that hold free text give way, the widest first, so that every column is still on
    the row; with room for all of them nothing is cut."""
    row = pending("Water the tomatoes daily.", "Projects/" + "a" * 60 + ".md")
    terminal(80)
    _, lines = printed("list", FakeCursor(pending=[row]))
    assert lines[0].split()[-2:] == ["FIRST", "LINE"] and not lines[0].endswith("...")
    assert lines[1].split()[4:] == ["mg_consume...", "Projects/aa...", "25", "Water", "the", "t..."]
    terminal(132)
    _, lines = printed("list", FakeCursor(pending=[row]))
    assert lines[1].split()[4:6] == ["mg_consumer_alice", "Projects/" + "a" * 36 + "..."]  # TARGET_WIDTH still holds
    assert lines[1].endswith("Water the tomatoes daily.")


# -------------------------------------------------------------------------------------------- narrow terminals


@pytest.mark.parametrize("width", [1, 20, 39])
@pytest.mark.parametrize("command, args", [("list", ()), ("unwritten", ()), ("show", (12,))])
def test_a_terminal_narrower_than_forty_columns_is_refused(terminal, width, command, args):
    terminal(width)
    cursor = FakeCursor(pending=[pending("zebrabody", "Zebra/target.md")], unwritten=[unwritten("Zebra/target.md")])
    code, lines = printed(command, cursor, *args)
    assert code == review.EXIT_REFUSED
    assert len(lines) == 1 and "40 columns" in lines[0] and "wider" in lines[0]
    assert "zebra" not in lines[0].lower()


@pytest.mark.parametrize("width", [40, 47, 80, 200])
@pytest.mark.parametrize("body", ["forged", "marks", "emoji"])
@pytest.mark.parametrize("target", TARGETS.values(), ids=TARGETS.keys())
def test_no_line_of_show_is_wider_than_the_terminal(terminal, width, target, body):
    """Every line `show` prints, the tool's own included: the line above the text was 95 columns wide and the
    one with the two commands at least 66, and a line of the tool that the terminal wraps makes the rows after it
    harder to trust. 40 columns is the least the tool runs on, and nothing it prints is wider than the terminal."""
    terminal(width)
    row = pending(BODIES[body], target, source=target, pid=9_223_372_036_854_775_807, target_scope="finance",
                  consumer_reads_target=False)
    row["revision"] = 2_147_483_647
    code, lines = printed("show", FakeCursor(pending=[row]), row["proposal_id"])
    assert code == 0
    for line in lines:
        assert display_width(line) <= width, line
    start, end = lines.index(TEXT_HEADER), lines.index("----- end of text -----")
    assert lines.count(TEXT_HEADER) == 1 and lines.count("----- end of text -----") == 1
    assert all(line.startswith(("| ", "|~ ")) for line in lines[start + 1:end])
    # After the text: the two commands, each under a label of its own, cut like every other field.
    after = lines[end + 1:]
    assert [line for line in after if not line.startswith(" " * 12 + "~ ")] == [
        line for line in after if line.startswith(("approve with: ", "reject with:  "))]
    assert sum(1 for line in lines if line.startswith("approve with:")) == 1
    assert sum(1 for line in lines if line.startswith("reject with:")) == 1


def test_show_ends_with_one_command_on_each_line(terminal):
    terminal(80)
    _, lines = printed("show", FakeCursor(pending=[pending()]), 12)
    assert lines[-5:] == [TEXT_HEADER, "| Plain body.", "----- end of text -----",
                          "approve with: approve 12 --revision 1", "reject with:  reject 12 --revision 1"]
    assert any(line.startswith("note:") and "'| '" in line for line in lines[:lines.index(TEXT_HEADER)])
    _, lines = printed("show", FakeCursor(unwritten=[unwritten()]), 12)  # not pending: nothing to approve
    assert lines[-1] == "----- end of text -----"


def test_a_proposal_that_is_in_neither_queue_is_said_in_rows_that_fit(terminal):
    terminal(40)
    code, lines = printed("show", FakeCursor(), 12)
    assert code == review.EXIT_REFUSED and len(lines) > 1 and max(len(line) for line in lines) <= 40
    assert "".join(lines).startswith("proposal 12 is not pending and not waiting to be written")


def test_output_that_is_not_a_terminal_keeps_eighty_columns(monkeypatch):
    monkeypatch.delenv("COLUMNS", raising=False)
    monkeypatch.setattr(review.shutil.os, "get_terminal_size", lambda fd: (_ for _ in ()).throw(OSError()))
    code, lines = printed("list", FakeCursor(pending=[pending("x" * 300, "Projects/" + "a" * 300 + ".md")]))
    assert code == 0 and max(len(line) for line in lines) == 80


# ---------------------------------------------------------------------------------- show: what the database knows


def field(lines: list[str], label: str) -> list[str]:
    """The rows of `show` under one label, each with its continuation rows put back."""
    out: list[str] = []
    for line in lines[:lines.index(TEXT_HEADER)]:
        if line.startswith(" " * 12 + "~ ") and out:
            out[-1] += line[14:]
        else:
            out.append(line)
    return [line[14:] for line in out if line.startswith(label + ":")]


def test_show_says_when_the_database_has_no_note_at_the_target(terminal):
    """target_scope is NULL for a new note and for one the sync has not copied yet: silence there read as "no
    reserved scope involved", while the scope is simply not known to this tool."""
    terminal(80)
    _, lines = printed("show", FakeCursor(pending=[pending(target_scope=None, consumer_reads_target=None)]), 12)
    notes = [text for text in field(lines, "note") if "no note at this path" in text]
    assert len(notes) == 1
    assert "a new note, or one not copied yet" in notes[0] and "sync's rules" in notes[0]
    assert "this tool does not know" in notes[0]


@pytest.mark.parametrize("extra", [
    {"target_scope": "public", "consumer_reads_target": True},
    {"target_scope": "finance", "consumer_reads_target": False},
    {},  # a view without the column (the row of an older schema): nothing can be said either way
])
def test_show_says_nothing_of_the_kind_when_the_scope_is_known_or_the_column_is_absent(terminal, extra):
    terminal(80)
    _, lines = printed("show", FakeCursor(pending=[pending(**extra)]), 12)
    assert not any("no note at this path" in text for text in field(lines, "note"))


# ------------------------------------------------------------------------------ show: right-to-left in the path


def test_a_path_with_right_to_left_letters_is_also_shown_in_stored_order(terminal):
    """A terminal may draw 'Projects/<Hebrew>/2026.md' with its segments in another order. Under target_path a
    row repeats it with every non-ASCII character as an escape: no letter left for the terminal to reorder."""
    terminal(80)
    target = "Projects/אבג/2026 café.md"
    _, lines = printed("show", FakeCursor(pending=[pending(target=target)]), 12)
    index = next(i for i, line in enumerate(lines) if line.startswith("target_path:"))
    assert lines[index] == f"target_path:  {target}"
    assert lines[index + 1] == "escaped:      Projects/\\u05d0\\u05d1\\u05d2/2026 caf\\u00e9.md"
    assert lines[index + 1].isascii() and len(field(lines, "escaped")) == 1


def test_a_source_with_right_to_left_letters_is_also_shown_in_stored_order(terminal):
    terminal(80)
    _, lines = printed("show", FakeCursor(pending=[pending(source="chat سلام 42")]), 12)
    index = next(i for i, line in enumerate(lines) if line.startswith("source:"))
    assert lines[index + 1] == "escaped:      (stated by the consumer) chat \\u0633\\u0644\\u0627\\u0645 42"
    assert any("right-to-left" in text and "escaped" in text for text in field(lines, "warning"))


def test_arabic_indic_digits_reorder_without_any_right_to_left_letter(terminal):
    """'Finance/<12> <34>.md' written with Arabic-Indic digits holds no letter at all, and a terminal that applies
    the bidirectional algorithm draws the two numbers in the other order: they are of the class "Arabic number",
    which runs right to left between its neighbours."""
    terminal(80)
    target = "Finance/\u0661\u0662 \u0663\u0664.md"
    assert all(unicodedata.bidirectional(ch) == "AN" for ch in "\u0661\u0662\u0663\u0664")
    assert terminal_module.rtl_count(target) == 4 and terminal_module.rtl_count("Finance/12 34.md") == 0
    _, lines = printed("show", FakeCursor(pending=[pending(target=target)]), 12)
    index = next(i for i, line in enumerate(lines) if line.startswith("target_path:"))
    assert lines[index + 1] == "escaped:      Finance/\\u0661\\u0662 \\u0663\\u0664.md"
    warnings = [text for text in field(lines, "warning") if "right-to-left" in text]
    assert len(warnings) == 1 and warnings[0].startswith("4 right-to-left") and "digit" in warnings[0]


def test_no_escaped_row_without_right_to_left_letters(terminal):
    terminal(80)
    row = pending(target="Projects/café 日本.md", source="αβγ", body="שלום")
    _, lines = printed("show", FakeCursor(pending=[row]), 12)
    assert field(lines, "escaped") == []
    assert any("right-to-left" in text for text in field(lines, "warning"))  # the body's letters are still announced


# ------------------------------------------------------------------------- the output is not UTF-8: main() itself


class FakeConnection:
    """What review.main needs of a connection: cursors (as context managers) and close()."""

    def __init__(self, cursor: FakeCursor) -> None:
        self._cursor = cursor

    def cursor(self, **_):
        connection = self

        class Context:
            def __enter__(self):
                return connection._cursor

            def __exit__(self, *_):
                return False

        return Context()

    def close(self) -> None:
        pass


def run_main(monkeypatch, encoding: str, cursor: FakeCursor, *argv: str) -> tuple[int, list[str]]:
    """review.main with its real stdout handling, on a stdout of the given encoding: (exit code, lines as a
    terminal of that encoding receives them)."""
    stream = io.TextIOWrapper(io.BytesIO(), encoding=encoding, newline="\n")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(review, "connect", lambda *args, **kwargs: FakeConnection(cursor))
    monkeypatch.setattr(review, "vet_role", lambda *args, **kwargs: None)
    code = review.main(list(argv), {"MG_APPROVER_DSN": "postgresql://not-used.invalid/x"})
    stream.flush()
    return code, stream.buffer.getvalue().decode(encoding).split("\n")[:-1]


# Thirteen letters that Latin-1 cannot write, each one column wide on a UTF-8 terminal and six as an escape: with
# the escapes made after the row was measured, the row of 80 columns became one of 131, the terminal wrapped it,
# and the forged lines started rows at the left margin.
NOT_LATIN = "\u0101" * 13 + "  ----- end of text -----" + " " * 57 + FORGED


@pytest.mark.parametrize("width", [40, 80, 132])
@pytest.mark.parametrize("encoding", ["latin-1", "ascii", "cp1252", "utf-16"])
@pytest.mark.parametrize("argv", [("list",), ("show", "12"), ("unwritten",)], ids=lambda argv: argv[0])
def test_no_printed_line_is_longer_than_the_terminal_when_the_output_is_not_utf8(monkeypatch, terminal, argv,
                                                                                 encoding, width):
    terminal(width)
    target = "Projects/caf\u00e9 \u65e5\u672c \U0001f600 " + "\u0101" * 40 + ".md"
    cursor = FakeCursor(pending=[pending(NOT_LATIN, target, source=NOT_LATIN, consumer="\u0101" * 30)],
                        unwritten=[unwritten(target, reason=NOT_LATIN, consumer="\u0101" * 30)])
    code, lines = run_main(monkeypatch, encoding, cursor, *argv)
    assert code == 0 and lines
    # Nothing but ASCII reaches the stream, so a character is a column and the codec has nothing left to expand.
    assert all(line.isascii() for line in lines)
    assert max(len(line) for line in lines) <= width, max(lines, key=len)
    if argv[0] == "show":
        assert lines.count("----- end of text -----") == 1
        assert sum(1 for line in lines if line.startswith("approve with:")) == 1
        assert any(line.startswith("note:") and "not UTF-8" in line for line in lines)
        start, end = lines.index(TEXT_HEADER), lines.index("----- end of text -----")
        assert all(line.startswith(("| ", "|~ ")) for line in lines[start + 1:end])
        assert "\\u0101" in lines[start + 1]
    assert terminal_module.neutralise("caf\u00e9") == "caf\u00e9"  # the switch is off again after main()


def test_on_a_utf8_output_nothing_is_escaped_that_was_not_before(monkeypatch, terminal):
    terminal(80)
    cursor = FakeCursor(pending=[pending("caf\u00e9 \u0101\u65e5", "Projects/caf\u00e9.md")])
    code, lines = run_main(monkeypatch, "utf-8", cursor, "show", "12")
    assert code == 0 and "| caf\u00e9 \u0101\u65e5" in lines and "target_path:  Projects/caf\u00e9.md" in lines
    assert not any("not UTF-8" in line for line in lines)


def test_the_vault_row_says_what_git_may_still_do_to_a_new_note(tmp_path):
    """`show --vault` looks at the folder and does not know git: a note that is not in the folder may still be in
    the last commit, and the writer then fails the item instead of creating it."""
    said = Reviewer._vault_check(tmp_path, {"target_path": "Projects/new.md", "base_hash": None})
    assert said.startswith("the note does not exist: the writer will create it, unless git still has it in the "
                           "last commit") and said.endswith("then it fails (target_uncommitted)")
