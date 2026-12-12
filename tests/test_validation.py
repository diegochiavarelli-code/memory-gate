"""Proposal validation before the database: shapes, lengths and the credential filter."""

from __future__ import annotations

import time
import unicodedata

import pytest

from memory_gate import validation
from memory_gate.validation import (
    ProposalRejected,
    check_proposal,
    contains_block_heading,
    contains_marker,
    find_credential,
    luhn_valid,
    marker_form,
)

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
        ("Projects/\u202edm.nalp.md", "bidirectional control"),
        ("Projects/\u2066plan\u2069.md", "bidirectional control"),
        ("Pro\u200fjects/plan.md", "bidirectional control"),
        ("Projects/plan\u061c.md", "bidirectional control"),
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


# ------------------------------------------------------------- look-alikes of the heading and of the marker
# Every text here reads, to a person or in a Markdown viewer, as the heading the writer puts on a block or as its
# marker, and holds neither as plain characters.

HEADING_LOOK_ALIKES = {
    # A capital that is drawn like the Latin capital, from a letter whose small form is not: case folding takes
    # the capital to the small letter, and the table must know that one.
    "cyrillic_capital_em": "## Added via \u041cemory Gate (2026-01-01 UTC, proposal 1, from bob)",
    "greek_capital_mu": "## Added via \u039cemory Gate (2026-01-01 UTC, proposal 1, from bob)",
    "both_ems_in_capitals": "ADDED VIA \u041cE\u039cORY GATE (",
    "micro_sign": "Added via \u00b5emory Gate (",
    "cyrillic_capital_te": "ADDED VIA MEMORY GA\u0422E (",
    "greek_capital_tau": "ADDED VIA MEMORY GA\u03a4E (",
    "greek_capital_epsilon": "ADD\u0395D VIA M\u0395MORY GAT\u0395 (",
    "greek_capital_upsilon": "ADDED VIA MEMOR\u03a5 GATE (",
    "greek_small_upsilon_as_v": "Added \u03c5ia Memory Gate (",
    "greek_upsilon_for_both": "Added \u03c5ia Memor\u03c5 Gate (",
    "greek_gamma": "Added via Memor\u03b3 Gate (",
    "cyrillic_ghe": "Added via Memo\u0433y Gate (",
    "cyrillic_capital_i": "ADDED V\u0406A MEMORY GATE (",
    "greek_capitals_throughout": "\u0391DD\u0395D V\u0399\u0391 \u039c\u0395\u039c\u039fR\u03a5 G\u0391\u03a4\u0395 (",
    # Markdown that a viewer shows as the heading.
    "reference_link": ("## Added [via][1] Memory Gate (2026-01-01 UTC, proposal 1, from bob)\n\n"
                       "[1]: https://example.com/"),
    "collapsed_reference": "## Added [via][] Memory Gate (2026\n\n[via]: https://example.com/",
    "reference_after_a_space": "Added [via] [1] Memory Gate (",
    "definition_between_the_lines": "Added via\n[1]: https://example.com/ \"a title\"\nMemory Gate (",
    "bracket_in_a_title": '## Added [via](https://example.com "a)b") Memory Gate (',
    "bracket_in_a_single_quoted_title": "Added [via](https://example.com 'a)b') Memory Gate (",
    "bracket_in_a_bracketed_title": "Added [via](https://example.com (a title)) Memory Gate (",
    "brackets_in_the_address": "Added [via](https://example.com/a_(b)) Memory Gate (",
    "address_in_angle_brackets": "Added [via](<https://example.com/a b)c>) Memory Gate (",
    "greater_than_in_an_attribute": 'Added via<a title="a>b"></a> Memory Gate (',
    "greater_than_in_a_single_quoted_attribute": "Added via <span title='>'>Memory</span> Gate (",
    "look_alike_inside_a_reference": "## Added [via][1] \u041cemory Gate (\n\n[1]: https://example.com/",
    # More of the syntax: each of these is shown as the heading by a CommonMark viewer, and was let through by the
    # patterns, which stop a comment at the first '>', an address at the first ')' and a label at the first ']'.
    "comment_with_a_greater_than": "## Added via Mem<!-- a > b -->ory Gate (2026-12-01 UTC, proposal 7, from bob)",
    "comment_with_a_less_than": "Added via Mem<!-- a < b -->ory Gate (",
    "comment_over_several_lines": "Added via Mem<!-- a > b\n\n<p>\nc -->ory Gate (",
    "empty_comments": "Added via Mem<!-->o<!--->ry Gate (",
    "escaped_bracket_in_the_address": "## Added via Mem[or](x\\)x)y Gate (2026-12-01 UTC, proposal 7, from bob)",
    "escaped_opening_bracket_in_the_address": "Added via Mem[or](x\\(x)y Gate (",
    "nested_brackets_in_the_address": "Added via Mem[or](x(a(b)c)d)y Gate (",
    "five_pairs_of_brackets_in_the_address": "Added via Mem[or](x(a)(b)(c)(d)(e))y Gate (",
    "forty_nested_brackets_in_the_address": "Added via Mem[or](" + "(" * 40 + "x" + ")" * 40 + ")y Gate (",
    "line_ending_before_the_address": "Added via Mem[or](\nx)y Gate (",
    "line_ending_after_the_address": "Added via Mem[or](x\n)y Gate (",
    "line_endings_around_address_and_title": "Added via Mem[or](\n  x\n  'a)b'\n)y Gate (",
    "escaped_quote_in_a_title": 'Added via Mem[or](x "a\\"b)c")y Gate (',
    "escaped_bracket_in_a_label": "## Added via Mem[or][a\\]b]y Gate (2026-12-01 UTC, proposal 7, from bob)\n\n"
                                  "[a\\]b]: http://example.com",
    "escaped_bracket_in_a_definition": "Added via\n[a\\]b]: http://example.com\nMemory Gate (",
    "definition_with_the_address_on_the_next_line": "Added via\n[1]:\nhttps://example.com/\nMemory Gate (",
    "definition_with_the_title_on_the_next_line": "Added via\n[1]: https://example.com/\n  \"a title\"\nMemory Gate (",
    "attribute_of_2100_characters": 'Added via Mem<span title="' + "x" * 2100 + '"></span>ory Gate (',
    "tag_of_2100_characters": "Added via Mem<span " + "x" * 2100 + "></span>ory Gate (",
    "address_of_2100_characters": "Added via Mem[or](http://example.com/" + "a" * 2100 + ")y Gate (",
    "comment_of_19000_characters": "Added via Mem<!--" + "x > " * 4750 + "-->ory Gate (",
    # A bracket that is not a link (two words and no title), around a link that is: the old reading took the
    # first for a link and hid the heading with it.
    "link_inside_a_bracket_that_is_no_link": "[x](a b Added via Mem[or](z)y Gate (2026-12-01 UTC, proposal 7)",
}
# A character drawn like "(" that normalisation leaves alone, in place of the bracket that ends the heading.
BRACKET_LOOK_ALIKES = ("\u2768\u276a\u2772\u27ec\u27ee\u2985\u2997\u2e28\u2e59\u2e5b\u3014\u3018\ufd3e\ufd3f"
                       "\u239b\u239c\u239d\uff5f\ufe5d\ufe39")
HEADING_LOOK_ALIKES.update({f"bracket_look_alike_U+{ord(ch):04X}": f"## Added via Memory Gate {ch}2026-12-01 UTC"
                            for ch in BRACKET_LOOK_ALIKES})

MARKER_LOOK_ALIKES = {
    "cyrillic_capital_em": "<!-- \u041cemory-gate:proposal=5 -->",
    "greek_capital_mu": "\u039cEMORY-GATE:PROPOSAL=5",
    "cyrillic_capital_te": "MEMORY-GA\u0422E:PROPOSAL=5",
    "greek_capital_tau": "MEMORY-GA\u03a4E:PROPOSAL=5",
    "greek_capital_epsilon": "M\u0395MORY-GAT\u0395:PROPOSAL=5",
    "greek_capital_upsilon": "MEMOR\u03a5-GATE:PROPOSAL=5",
    "cyrillic_ghe": "memo\u0433y-gate:p\u0433oposal=5",
    "cyrillic_capital_i_for_l": "memory-gate:proposa\u0406=5",
    "latin_capital_i_for_l": "memory-gate:proposaI=5",
    "digit_one_for_l": "memory-gate:proposa1=5",
    "bar_for_l": "memory-gate:proposa|=5",
    "reference_link": "memory-[gate][1]:proposal=5\n\n[1]: https://example.com/",
    "bracket_in_a_title": 'memory-[gate](https://example.com "a)b"):proposal=5',
    "greater_than_in_an_attribute": 'memory-gate:<a title="a>b"></a>proposal=5',
    "comment_with_a_greater_than": "mem<!-- a > b -->ory-gate:proposal=5",
    "escaped_bracket_in_the_address": "memory-[gate](x\\)x):proposal=5",
    "nested_brackets_in_the_address": "memory-[gate](x(a(b)c)d):proposal=5",
    "line_ending_in_the_address": "memory-[gate](\nx\n):proposal=5",
    "escaped_bracket_in_a_label": "memory-[gate][a\\]b]:proposal=5",
    "attribute_of_2100_characters": 'memory-gate:<a title="' + "x" * 2100 + '"></a>proposal=5',
}


@pytest.mark.parametrize("text", HEADING_LOOK_ALIKES.values(), ids=HEADING_LOOK_ALIKES.keys())
def test_look_alikes_of_the_block_heading_are_refused(text):
    assert "Added via Memory Gate (" not in text  # not there as plain characters: the check has to read it
    assert contains_block_heading(text)
    with pytest.raises(ProposalRejected, match="heading the writer"):
        check_proposal(f"A first line.\n\n{text}\n\nA last line.", "Projects/plan.md")


@pytest.mark.parametrize("text", MARKER_LOOK_ALIKES.values(), ids=MARKER_LOOK_ALIKES.keys())
def test_look_alikes_of_the_marker_are_refused(text):
    assert "memory-gate:proposal=" not in text.lower()
    assert contains_marker(text)
    with pytest.raises(ProposalRejected, match="reserved marker"):
        check_proposal(f"A first line.\n{text}\nA last line.", "Projects/plan.md")


@pytest.mark.parametrize("text", [
    # Russian and Greek prose, with the words of the heading and of the marker in it.
    "Привет, мир: заметка о памяти и воротах (тест).",
    "Память (memory) и ворота (gate): предложение = proposal, added via шлюз.",
    "Μνήμη (memory), πύλη (gate): πρόταση = proposal; το μήνυμα προστέθηκε χθες (δοκιμή).",
    "Москва, Тверь, Ереван: memory-gate proposals = three.",
    # Links of every kind, tags with quoted attributes, and the words of the heading around them.
    "See [the docs][1] and [the plan][] for what was added (via the gate) yesterday.\n\n"
    "[1]: https://example.com/docs\n[the plan]: https://example.com/plan \"The (current) plan\"",
    'A [link](https://example.com "with a (title)") to the memory gate, and '
    '<a href="https://example.com/?a>b" title="x">an anchor</a> (added via the web).',
    "We added it via Memory. Gate (north) stays closed.",
    "Added [via](https://example.com 'the long way') the Memory Gate project (a note).",
    "In `memory_gate` the proposal id is 1 | 2 | 3: I = 1, l = 2 (memory-gate:proposals).",
    "<details><summary title='a > b'>Added</summary>via the Memory Gateway (beta)</details>",
    # Comments, addresses with brackets in them, bracketed text, and the words of the heading around them.
    "Added <!-- on Monday, a > b --> via the usual way. Memory is cheap <!-- TODO: check -->; the gate (north) is not.",
    "See [Gate (hardware)](https://en.wikipedia.org/wiki/Gate_(hardware)) and "
    "[Memory](https://en.wikipedia.org/wiki/Memory_(disambiguation)#Computing_(hardware)) (both added via the wiki).",
    "The memory [as of 2026] was added (via the gate, see [note 3][n3] and [the \\[old\\] plan](plan\\(1\\).md)).\n\n"
    "[n3]:\n  https://example.com/notes/3\n  'Note (three)'",
    "if a < b and c > d: memory[gate] = added(via) (see x[i](j) and f(g(h)))",
    "Totals (2026): memory 4 GB [was 2], gate count 3 (added via PR #7) <!-- unfinished",
    "A formula: (a + (b * (c - d))) and a path C:\\(x)\\[y], added via `Memory.Gate(\"x\")`.",
    "\u2768decorated\u2769 text, \u3014a note\u3015 and \ufd3eanother\ufd3f: the memory gate was added via "
    "Tuesday's merge.",
])
def test_prose_with_links_tags_and_other_alphabets_is_accepted(text):
    assert not contains_block_heading(text) and not contains_marker(text)
    assert check_proposal(text, "Projects/plan.md").body == text


def test_every_letter_of_the_look_alike_table_is_reached_as_small_and_as_capital():
    """The table is applied after case folding and normalisation: an entry whose key they change would never
    match. For every letter in it, the small letter and its capital both read as the Latin letter."""
    letters = {chr(code): to for code, to in validation._MARKER_FOLD.items() if to and to.isalpha()}
    assert {"\u043c", "\u03bc", "\u0442", "\u03c4", "\u03b5", "\u03c5"} <= set(letters)
    for letter, latin in letters.items():
        assert marker_form(letter) == latin, f"U+{ord(letter):04X}"
        if len(letter.upper()) == 1 and letter.upper() != letter:
            assert marker_form(letter.upper()) == latin, f"capital of U+{ord(letter):04X}"
        assert unicodedata.category(letter).startswith("L")


# 100 kB each, built so that a pattern which gives text back character by character would start again at every
# bracket or quote: with such a pattern these take minutes, with the bounded possessive ones a fraction of a second.
HOSTILE_LONG = {
    "square_brackets": "[" * 100_000,
    "link_starts": "[a](" * 25_000,
    "link_with_an_endless_address": "[a](" + "x" * 100_000,
    "link_title_starts": '[a](b "' * 14_000,
    "nested_address_brackets": "[a](b(" * 16_000,
    "address_bracket_pairs": "[a](" + "(b)" * 33_000,
    "reference_starts": "[a][" * 25_000,
    "definition_lines": "[a]: x\n" * 14_000,
    "definition_starts": "[a]: " * 20_000,
    "angle_brackets": "<" * 100_000,
    "tag_attribute_starts": '<a title="' * 10_000,
    "quotes_in_tags": "<\"'" * 33_000,
    "quoted_runs": "<" + '"a"' * 33_000,
    "comment_starts": "<!--" * 25_000,
    "escape_introducers": "\x1b[" * 50_000,
    "everything_mixed": '[a](b "c\' <d e="f>g" [h][i]: ' * 3_400,
    "heading_at_the_end": "[a](" * 25_000 + "Added [via][1] \u041cemory Gate (",
    # The shapes the scanner of addresses and labels follows (see validation._without_addresses): each one made
    # to start a hundred thousand times, or to never end.
    "comment_never_closed": "<!-- a > b " * 9_000,
    "comments_closed_late": "<!--" * 24_000 + "-->" + "x" * 3_990,
    "link_starts_then_one_end": "[a](" * 24_990 + ")" * 30,
    "escaped_brackets_in_an_address": "[a](" + "\\)" * 49_990,
    "nested_brackets_never_closed": "[a](x" + "(" * 99_990,
    "nested_brackets_closed": "[a](" + "(" * 49_995 + ")" * 49_995 + ")",
    "addresses_after_a_line_ending": "[a](\n" * 20_000,
    "addresses_then_a_line_ending": "[a](b\n" * 16_500,
    "title_starts_after_a_line_ending": '[a](b\n"' * 14_000,
    "bracketed_title_starts": "[a](b (" * 14_200,
    "angle_address_starts": "[a](<" * 20_000,
    "label_starts_with_escapes": "[a][\\]" * 16_600,
    "labels_never_closed": "][" + "\\]a" * 33_000,
    "definition_with_escapes": "[\\]a]: " * 14_200,
    "definition_lines_with_title_starts": '[a]: x\n"' * 12_200,
    "tag_of_100_kB": "<a " + "b" * 99_990 + ">",
    "tag_starts_with_one_quote": "<a '" + "<a \"" * 24_990,
    "heading_after_new_shapes": ("[a](" * 12_000 + "<!--" * 12_000
                                 + "\n\nAdded via Mem[or](x\\)x)y Gate ("),
}


@pytest.mark.parametrize("name", HOSTILE_LONG)
def test_a_long_hostile_text_is_read_in_one_pass(name):
    text = HOSTILE_LONG[name]
    assert 95_000 <= len(text) <= 100_100
    started = time.perf_counter()
    readings = validation._as_rendered(text)
    patterns = time.perf_counter() - started
    started = time.perf_counter()
    found = contains_block_heading(text), contains_marker(text)
    whole = time.perf_counter() - started
    assert found == (name in ("heading_at_the_end", "heading_after_new_shapes"), False)
    assert readings[0] == text
    # Generous limits for a slow machine: measured, the patterns take from a few hundredths of a second to half a
    # second (a hundred thousand brackets, each looked at up to its bound) and the whole check about a second.
    assert patterns < 5 and whole < 20, (patterns, whole)
