"""Neutralisation of proposal text for the terminal: nothing can hide or rewrite part of a proposal."""

from __future__ import annotations

import pytest

from memory_gate.terminal import first_line, hidden_count, neutralise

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
