"""Neutralisation of proposal text for the terminal: nothing can hide or rewrite part of a proposal."""

from __future__ import annotations

import pytest

from memory_gate import terminal
from memory_gate.terminal import (
    ascii_escaped,
    columns,
    cut,
    first_line,
    hidden_count,
    is_hidden,
    neutralise,
    pad,
    rtl_count,
    wrap,
)

DANGEROUS = [
    ("\x1b[2K\x1b[1A", "\\x1b[2K\\x1b[1A"),  # erase line, cursor up
    ("\x1b]0;title\x07", "\\x1b]0;title\\x07"),  # OSC: window title, BEL
    ("\x1b]8;;http://example.com\x1b\\link\x1b]8;;\x1b\\", "\\x1b]8;;http://example.com\\x1b\\link\\x1b]8;;\\x1b\\"),
    ("ok\rEVIL", "ok\\x0dEVIL"),  # carriage return overprints
    ("a\x08b", "a\\x08b"),  # backspace
    ("\x9b31m", "\\x9b31m"),  # C1 CSI
    ("\x85", "\\x85"),  # C1 next line
    ("\x7f", "\\x7f"),
    ("\x00", "\\x00"),
    ("\x0b\x0c", "\\x0b\\x0c"),
    ("abc\u202edcba", "abc\\u202edcba"),  # right-to-left override
    ("\u202a\u202b\u202c\u202d", "\\u202a\\u202b\\u202c\\u202d"),
    ("\u2066\u2067\u2068\u2069", "\\u2066\\u2067\\u2068\\u2069"),
    ("\u200e\u200f\u061c", "\\u200e\\u200f\\u061c"),
    ("one\u2028two\u2029three", "one\\u2028two\\u2029three"),
]


@pytest.mark.parametrize("raw, shown", DANGEROUS)
def test_dangerous_characters_become_visible_escapes(raw, shown):
    assert neutralise(raw) == shown


def test_every_c0_c1_character_is_escaped_except_newline_and_tab():
    for code in list(range(0x00, 0x20)) + list(range(0x7F, 0xA0)):
        ch = chr(code)
        out = neutralise(ch)
        if ch in "\n\t":
            assert out == ch
        else:
            assert out == f"\\x{code:02x}"
            assert all(0x20 <= ord(c) < 0x7F for c in out)


def test_single_line_escapes_newline_and_tab():
    assert neutralise("a\nb\tc", single_line=True) == "a\\x0ab\\x09c"
    assert neutralise("a\nb\tc") == "a\nb\tc"


def test_ordinary_text_is_unchanged():
    text = "Città, naïve café — 東京 🍅 `code` \\ back\\slash <b>"
    assert neutralise(text) == text


def test_none_is_empty():
    assert neutralise(None) == ""


def test_output_never_contains_a_raw_escape_or_bidi_character():
    hostile = "".join(raw for raw, _ in DANGEROUS) * 3
    out = neutralise(hostile)
    assert "\x1b" not in out and "\r" not in out and "\u202e" not in out and "\u2028" not in out
    assert not any(0x80 <= ord(c) <= 0x9F for c in out)


def test_first_line_is_neutralised_and_cut():
    assert first_line("\n\n  Hello\x1b[31m red  \nsecond") == "Hello\\x1b[31m red"
    long = "x" * 100
    assert first_line(long, 20) == "x" * 17 + "..."
    assert first_line("") == ""
    # Splits on "\n" only: a U+2028 stays visible inside the first line instead of ending it.
    assert first_line("a\u2028b") == "a\\u2028b"


@pytest.mark.parametrize(
    "raw, shown",
    [
        ("pay \U000e0049\U000e0047\U000e004e here", "pay \\U000e0049\\U000e0047\\U000e004e here"),  # tag characters
        ("a\u200bb\u200cc\u200dd\u2060e", "a\\u200bb\\u200cc\\u200dd\\u2060e"),  # zero-width characters
        ("\ufeffstart", "\\ufeffstart"),  # byte order mark
        ("x\ufe0f\U000e0100y", "x\\ufe0f\\U000e0100y"),  # variation selectors
        ("soft\u00adhyphen", "soft\\xadhyphen"),
        ("private \ue000 use", "private \\ue000 use"),
    ],
)
def test_invisible_characters_become_visible_escapes(raw, shown):
    assert neutralise(raw) == shown


def test_hidden_count_ignores_newline_and_tab_and_ordinary_text():
    assert hidden_count("Caf\u00e9 \u00e0 Roma\n\tline two, \u4e2d\u6587") == 0
    assert hidden_count("ok\U000e0041\U000e0042\u200b") == 3


# ----------------------------------------------------------------------------- measuring and cutting by columns


def test_columns_counts_what_a_terminal_draws():
    assert columns("") == 0 and columns("plain") == 5
    assert columns("\uff21\uff22") == 4  # fullwidth letters
    assert columns("\U0001f345") == 2 and columns("\u65e5\u672c") == 4
    # A combining mark is counted as a column of its own: most terminals give it none, some give it a cell, and
    # the estimate errs on the wide side. Counted as nothing, three hundred of them made a row of "one column".
    assert columns("e\u0301") == 2 and columns("a" + "\u0301" * 300) == 301
    assert columns("\u20dd") == 1  # an enclosing mark (category Me)
    assert all(len(row) <= 40 for row in wrap("e\u0301" * 200, 40))


def test_symbols_count_two_columns_because_a_newer_unicode_may_have_made_them_wide():
    """The hexagrams and the counting rods are narrow in the Unicode version of Python 3.12 and two columns wide
    from Unicode 16: a row of them measured as narrow was wrapped by a terminal that knows the newer widths, and
    what followed started a terminal row without the tool's prefix."""
    for ch in ("\u4dc0", "\u4dff", "\U0001d300", "\U0001d356", "\U0001d360", "\U0001d376", "\u00a9", "\u00bd"):
        assert columns(ch) == 2, hex(ord(ch))
    assert columns("a1+$") == 4  # ASCII symbols and digits stay one column
    line = "\u4dc0" * 39 + "----- end of text -----"
    assert all(columns(row) <= 77 for row in wrap(line, 77)) and len(wrap(line, 77)) > 1


@pytest.mark.parametrize("text, width, expected", [
    ("short", 10, "short"),
    ("exactly10!", 10, "exactly10!"),
    ("x" * 100, 20, "x" * 17 + "..."),
    ("\uff21" * 10, 10, "\uff21\uff21\uff21..."),  # 20 columns of text: three letters (6) and the mark fit in 10
    ("\uff21" * 10, 9, "\uff21\uff21\uff21..."),
    ("\uff21" * 10, 8, "\uff21\uff21..."),  # the third letter would end at column 9
    ("ab" + "\U0001f600" * 5, 7, "ab\U0001f600..."),
    ("abcdef", 2, ".."),  # narrower than the mark: what fits of the mark
])
def test_cut_keeps_a_line_within_its_columns(text, width, expected):
    assert cut(text, width) == expected
    assert columns(cut(text, width)) <= width


def test_pad_fills_up_to_a_number_of_columns():
    assert pad("ab", 5) == "ab   " and pad("abcdef", 3) == "abcdef"
    assert pad("\uff21", 5) == "\uff21   " and columns(pad("\uff21\U0001f600", 9)) == 9


def test_first_line_is_cut_by_columns_not_by_characters():
    """Sixty fullwidth letters are sixty characters and a hundred and twenty columns."""
    shown = first_line("\uff21" * 60, 60)
    assert shown == "\uff21" * 28 + "..." and columns(shown) <= 60
    assert first_line("\U0001f345" * 40, 20) == "\U0001f345" * 8 + "..."


def test_ascii_escaped_leaves_no_letter_for_a_terminal_to_reorder():
    assert ascii_escaped("Projects/plan.md") == "Projects/plan.md"
    assert ascii_escaped("a\u05d0b\u00e9c\U0001f600") == "a\\u05d0b\\u00e9c\\U0001f600"
    assert ascii_escaped("x\x1b[2K\u202e\ny") == "x\\x1b[2K\\u202e\\x0ay"  # controls as neutralise() shows them
    assert ascii_escaped(None) == "" and ascii_escaped("\u0633\u0644\u0627\u0645").isascii()


def test_arabic_indic_digits_count_as_right_to_left():
    """They are no letters, and a terminal still draws a run of them from right to left among its neighbours."""
    assert rtl_count("Finance/\u0661\u0662 \u0663\u0664.md") == 4
    assert rtl_count("\u05d0\u05d1 12 \u0633") == 3 and rtl_count("Finance/12 34.md") == 0
    assert rtl_count("caf\u00e9 \u65e5\u672c") == 0 and rtl_count(None) == 0


# --------------------------------------------------------------------------------- an output that is not UTF-8


def test_under_the_ascii_switch_everything_outside_ascii_is_an_escape():
    """For a tool whose output stream cannot write every character: the codec would turn each one it cannot write
    into an escape of six or ten columns AFTER the rows were measured. With the switch on, the escapes are made
    here, before anything is measured, and what reaches the stream is ASCII."""
    assert terminal.set_ascii_only(True) is False
    try:
        assert neutralise("caf\u00e9 \u0101\U0001f600\x1b[2K\n\tx") == "caf\\u00e9 \\u0101\\U0001f600\\x1b[2K\n\tx"
        assert neutralise("a\tb\u200b\u00e9", single_line=True) == "a\\x09b\\u200b\\u00e9"
        # Cut by columns after the escapes were made: a cut may fall inside an escape, as it may for \\x1b.
        assert first_line("\u0101" * 30, 20) == "\\u0101\\u0101\\u010..." and len(first_line("\u0101" * 30, 20)) == 20
        assert ascii_escaped("a\u05d0\u00e9") == "a\\u05d0\\u00e9"  # the same text with the switch on or off
        assert all(row.isascii() and len(row) <= 30 for row in wrap(neutralise("\u0101" * 40), 30))
        # What counts as hidden does not change: the checks on proposals use it, and they do not print.
        assert hidden_count("caf\u00e9") == 0 and not is_hidden("\u00e9")
    finally:
        assert terminal.set_ascii_only(False) is True
    assert neutralise("caf\u00e9 \u0101") == "caf\u00e9 \u0101" and ascii_escaped("a\u05d0\u00e9") == "a\\u05d0\\u00e9"
