#!/usr/bin/env python3
"""
Phase 1 Workstream 1.4 Leg 2 -> Leg 3 Declaration Stripper (`ADR-007`).

Produces clean, human-readable declaration-only `.hpp` files from C++26 public
headers while preserving relative directory structure, preprocessor guards,
Doxygen doc comments, namespaces, concepts, `requires` clauses, `enum`s,
public/protected signatures, `= default`, `= delete("reason")`, and public
aggregate members, while stripping:
  - Function / method / constructor / operator bodies (`{ ... }` -> `; /* body stripped */`)
  - Constructor member initializer lists (`: member_(x), ... { ... }` -> `; /* body stripped */`)
  - `private:` class/struct sections (`private:\n    /* private members stripped */\n`)
  - Entire `namespace detail { ... }` blocks (`namespace detail { /* stripped */ }`)
  - Complex/multi-line macro bodies (`#define NAME(...) /* implementation stripped */`)
  - Lambda bodies inside constant initializers (`{ /* body stripped */ }`)

Never modifies `--input-dir`. Reusable across Phases 1-6.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_BANNER = (
    "// STRIPPED PUBLIC INTERFACE ONLY (ADR-007 Leg 2 -> Leg 3) "
    "\u2014 implementation bodies & private details omitted."
)

HEADER_EXTENSIONS = frozenset({".hpp", ".hh", ".hxx"})

LEADING_DECL_SPECIFIERS = frozenset({
    "IDF_CPP_EXPORT",
    "export",
    "inline",
    "constexpr",
    "consteval",
    "constinit",
    "static",
    "virtual",
    "explicit",
    "friend",
    "typedef",
    "mutable",
    "extern",
    "thread_local",
    "register",
    "__inline",
    "__inline__",
    "__extension__",
    "IDF_CPP_IRAM_ATTR",
    "IDF_CPP_FORCE_IRAM_ATTR",
    "IDF_CPP_DRAM_ATTR",
    "IDF_CPP_DMA_ATTR",
    "IDF_CPP_DRAM_DMA_ALIGNED_ATTR",
    "IDF_CPP_RTC_DATA_ATTR",
    "IDF_CPP_RTC_RODATA_ATTR",
    "IDF_CPP_RTC_NOINIT_ATTR",
    "IDF_CPP_RTC_FAST_ATTR",
    "IDF_CPP_RTC_SLOW_ATTR",
    "IDF_CPP_NOINIT_ATTR",
    "IDF_CPP_EXT_RAM_BSS_ATTR",
    "IDF_CPP_EXT_RAM_NOINIT_ATTR",
    "IDF_CPP_FORCE_INLINE",
    "IDF_CPP_NOINLINE",
    "IDF_CPP_PACKED_ATTR",
})

PAREN_SPECIFIERS = frozenset({
    "explicit",
    "noexcept",
    "decltype",
    "alignas",
    "sizeof",
    "alignof",
    "typeof",
    "__typeof__",
    "__attribute__",
    "__declspec",
    "static_assert",
})

OPERATOR_WORDS = frozenset({
    "new",
    "delete",
    "co_await",
})

OVERLOADABLE_PUNCT_OPERATORS = frozenset({
    "<=>", "->*", "->", "<<=", ">>=", "<<", ">>", "<=", ">=", "==", "!=",
    "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
    "+", "-", "*", "/", "%", "^", "&", "|", "~", "!", "=", "<", ">", ",",
})

MULTI_PUNCT = (
    "<=>", "->*", "<<=", ">>=", "...",
    "::", "->", "<<", "<=", ">=", "==", "!=", "&&", "||",
    "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", ".*",
)


class ParseError(RuntimeError):
    """Raised when unbalanced brackets/braces or malformed input prevents stripping."""


@dataclass(frozen=True)
class Token:
    kind: str  # WS, COMMENT, PP, IDENT, NUMBER, STRING, RAW_STRING, CHAR, PUNCT
    text: str
    start: int
    end: int


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch == "_"


def _is_ident_cont(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _is_hex_digit(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"


def _scan_quoted(src: str, i: int, quote: str) -> int:
    """Scan from opening quote `"` or `'` to index after closing quote."""
    n = len(src)
    i += 1
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            i += 1
            break
        if ch == "\n" and quote == "'":
            break
        i += 1
    # Optional user-defined literal suffix
    while i < n and _is_ident_cont(src[i]):
        i += 1
    return i


def _match_raw_string_prefix(src: str, i: int) -> int | None:
    """If src[i:] starts a raw string literal (u8/u/U/L)?R"...", return end index."""
    n = len(src)
    prefix_len = 0
    if src.startswith("u8R\"", i):
        prefix_len = 4
    elif src.startswith(("uR\"", "UR\"", "LR\""), i):
        prefix_len = 3
    elif src.startswith("R\"", i):
        prefix_len = 2
    else:
        return None

    delim_start = i + prefix_len
    paren_pos = src.find("(", delim_start)
    if paren_pos == -1 or paren_pos - delim_start > 16:
        return None
    delim = src[delim_start:paren_pos]
    if any(c in " ()\\\t\v\f\n\r" for c in delim):
        return None
    close_seq = ")" + delim + "\""
    close_pos = src.find(close_seq, paren_pos + 1)
    if close_pos == -1:
        raise ParseError(f"Unterminated raw string literal at offset {i}")
    end_idx = close_pos + len(close_seq)
    while end_idx < n and _is_ident_cont(src[end_idx]):
        end_idx += 1
    return end_idx


def _scan_pp_directive(src: str, i: int) -> int:
    """Scan a logical preprocessor line starting at `#` up to its terminating newline (exclusive)."""
    n = len(src)
    i += 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            return i
        if ch == "\\":
            if i + 1 < n and src[i + 1] == "\n":
                i += 2
                continue
            if i + 2 < n and src[i + 1 : i + 3] == "\r\n":
                i += 3
                continue
            i += 1
            continue
        if src.startswith("/*", i):
            close = src.find("*/", i + 2)
            if close == -1:
                return n
            i = close + 2
            continue
        if src.startswith("//", i):
            while i < n and src[i] != "\n":
                if src[i] == "\\" and i + 1 < n and src[i + 1] == "\n":
                    i += 2
                    continue
                if src[i] == "\\" and i + 2 < n and src[i + 1 : i + 3] == "\r\n":
                    i += 3
                    continue
                i += 1
            continue
        if ch == "\"":
            i = _scan_quoted(src, i, "\"")
            continue
        if ch == "'" and (i == 0 or not _is_ident_cont(src[i - 1])):
            i = _scan_quoted(src, i, "'")
            continue
        i += 1
    return n


def tokenize(src: str) -> list[Token]:
    """Lex C++26 source into lossless span-backed tokens."""
    tokens: list[Token] = []
    n = len(src)
    i = 0
    at_line_start = True

    while i < n:
        ch = src[i]

        # Whitespace
        if ch in " \t\r\n\v\f":
            start = i
            has_newline = False
            while i < n and src[i] in " \t\r\n\v\f":
                if src[i] == "\n":
                    has_newline = True
                i += 1
            ws_text = src[start:i]
            tokens.append(Token("WS", ws_text, start, i))
            if has_newline:
                at_line_start = True
            continue

        # Preprocessor directive at start of logical line
        if ch == "#" and at_line_start:
            end = _scan_pp_directive(src, i)
            tokens.append(Token("PP", src[i:end], i, end))
            i = end
            at_line_start = False
            continue

        at_line_start = False

        # Line comment
        if src.startswith("//", i):
            start = i
            i += 2
            while i < n and src[i] != "\n":
                if src[i] == "\\" and i + 1 < n and src[i + 1] == "\n":
                    i += 2
                    continue
                if src[i] == "\\" and i + 2 < n and src[i + 1 : i + 3] == "\r\n":
                    i += 3
                    continue
                i += 1
            tokens.append(Token("COMMENT", src[start:i], start, i))
            continue

        # Block comment
        if src.startswith("/*", i):
            start = i
            close = src.find("*/", i + 2)
            if close == -1:
                raise ParseError(f"Unterminated block comment at offset {start}")
            i = close + 2
            tokens.append(Token("COMMENT", src[start:i], start, i))
            continue

        # Raw string literal
        raw_end = _match_raw_string_prefix(src, i)
        if raw_end is not None:
            tokens.append(Token("RAW_STRING", src[i:raw_end], i, raw_end))
            i = raw_end
            continue

        # Prefixed string/char literals: u8"...", u"...", U"...", L"...", u8'...', etc.
        if src.startswith(("u8\"", "u\"", "U\"", "L\""), i):
            qpos = i + (2 if src.startswith("u8\"", i) else 1)
            end = _scan_quoted(src, qpos, "\"")
            tokens.append(Token("STRING", src[i:end], i, end))
            i = end
            continue
        if src.startswith(("u8'", "u'", "U'", "L'"), i):
            qpos = i + (2 if src.startswith("u8'", i) else 1)
            end = _scan_quoted(src, qpos, "'")
            tokens.append(Token("CHAR", src[i:end], i, end))
            i = end
            continue

        # Normal string literal
        if ch == "\"":
            end = _scan_quoted(src, i, "\"")
            tokens.append(Token("STRING", src[i:end], i, end))
            i = end
            continue

        # Character literal
        if ch == "'":
            end = _scan_quoted(src, i, "'")
            tokens.append(Token("CHAR", src[i:end], i, end))
            i = end
            continue

        # Numeric literal (handles C++14+ `'` digit separators accurately)
        if ch.isdigit() or (ch == "." and i + 1 < n and src[i + 1].isdigit()):
            start = i
            is_hex = src.startswith(("0x", "0X"), i)
            i += 1
            while i < n:
                c = src[i]
                if c == "'" and i + 1 < n and (
                    _is_hex_digit(src[i + 1]) if is_hex else src[i + 1].isdigit()
                ):
                    i += 2
                    continue
                if c in "eE" and not is_hex and i + 1 < n and src[i + 1] in "+-":
                    i += 2
                    continue
                if c in "pP" and is_hex and i + 1 < n and src[i + 1] in "+-":
                    i += 2
                    continue
                if _is_ident_cont(c) or (c == "." and not src.startswith("..", i)):
                    i += 1
                    continue
                break
            tokens.append(Token("NUMBER", src[start:i], start, i))
            continue

        # Identifier / keyword
        if _is_ident_start(ch):
            start = i
            i += 1
            while i < n and _is_ident_cont(src[i]):
                i += 1
            tokens.append(Token("IDENT", src[start:i], start, i))
            continue

        # Multi-character punctuators (keep `>` and `[` and `]` single-char!)
        matched_multi = None
        for op in MULTI_PUNCT:
            if src.startswith(op, i):
                matched_multi = op
                break
        if matched_multi is not None:
            end = i + len(matched_multi)
            tokens.append(Token("PUNCT", matched_multi, i, end))
            i = end
            continue

        # Single-character punctuator
        tokens.append(Token("PUNCT", ch, i, i + 1))
        i += 1

    return tokens


def _pp_kind(tok: Token) -> str:
    """Return directive keyword (e.g., 'define', 'if', 'ifdef', 'else', 'endif')."""
    s = tok.text.lstrip()
    if s.startswith("#"):
        s = s[1:].lstrip()
    # Strip trailing line continuations for inspection
    idx = 0
    while idx < len(s) and _is_ident_cont(s[idx]):
        idx += 1
    return s[:idx]


def _format_pp_directive(tok: Token) -> str:
    """Preserve guards/includes/simple defines; strip complex/multi-line macro bodies."""
    if _pp_kind(tok) != "define":
        return tok.text

    raw = tok.text
    is_multiline = ("\\\n" in raw) or ("\\\r\n" in raw) or ("\n" in raw)
    # Parse prefix `# define `, macro name, optional immediate `(params)`
    pos = raw.find("define") + len("define")
    while pos < len(raw) and raw[pos] in " \t":
        pos += 1
    name_start = pos
    while pos < len(raw) and _is_ident_cont(raw[pos]):
        pos += 1
    if pos == name_start:
        return raw

    header_end = pos
    is_func_like = False
    if pos < len(raw) and raw[pos] == "(":
        is_func_like = True
        depth = 0
        while pos < len(raw):
            c = raw[pos]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    pos += 1
                    header_end = pos
                    break
            pos += 1

    body = raw[header_end:].strip()
    if not body:
        return raw

    if is_multiline:
        return raw[:header_end] + " /* implementation stripped */"

    # Single-line macro: strip if it contains blocks/statements/detail calls
    if (
        "{" in body
        or "}" in body
        or ";" in body
        or "detail::" in body
        or (is_func_like and re.search(r"\b(?:do|return|if|while|for|switch)\b", body) is not None)
    ):
        return raw[:header_end] + " /* implementation stripped */"

    return raw


def _skip_trivia(tokens: list[Token], i: int, end: int) -> int:
    while i < end and tokens[i].kind in ("WS", "COMMENT"):
        i += 1
    return i


def _skip_trivia_and_pp(tokens: list[Token], i: int, end: int) -> int:
    while i < end and tokens[i].kind in ("WS", "COMMENT", "PP"):
        i += 1
    return i


def _prev_non_trivia(tokens: list[Token], i: int, limit: int = 0) -> int | None:
    j = i - 1
    while j >= limit:
        if tokens[j].kind not in ("WS", "COMMENT"):
            return j
        j -= 1
    return None


def _line_indent_before(src: str, offset: int) -> str:
    """Return horizontal whitespace on the line preceding `offset`."""
    line_start = src.rfind("\n", 0, offset) + 1
    j = line_start
    while j < offset and src[j] in " \t":
        j += 1
    return src[line_start:j]


def _has_comments(tokens: list[Token], start: int, end: int) -> bool:
    return any(tokens[k].kind == "COMMENT" for k in range(start, end))


def _skip_balanced_parens(tokens: list[Token], open_idx: int, end: int) -> int:
    """Given `(` at `open_idx`, return index of matching `)`."""
    depth = 0
    i = open_idx
    while i < end:
        t = tokens[i]
        if t.kind == "PUNCT":
            if t.text == "(":
                depth += 1
            elif t.text == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    raise ParseError(f"Unmatched '(' at offset {tokens[open_idx].start}")


def _skip_balanced_brackets(tokens: list[Token], open_idx: int, end: int) -> int:
    """Given `[` at `open_idx`, return index of matching `]`."""
    depth = 0
    i = open_idx
    while i < end:
        t = tokens[i]
        if t.kind == "PUNCT":
            if t.text == "[":
                depth += 1
            elif t.text == "]":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    raise ParseError(f"Unmatched '[' at offset {tokens[open_idx].start}")


def _find_matching_brace(tokens: list[Token], open_idx: int, end: int) -> int:
    """Given `{` at `open_idx`, return index of matching `}`, handling #if/#else/#endif stacks."""
    depth = 0
    # Each pp_stack frame: [entry_depth, [end_depth_of_previous_branches...]]
    pp_stack: list[tuple[int, list[int]]] = []
    i = open_idx
    while i < end:
        t = tokens[i]
        if t.kind == "PP":
            kind = _pp_kind(t)
            if kind in ("if", "ifdef", "ifndef"):
                pp_stack.append((depth, []))
            elif kind in ("elif", "elifdef", "elifndef", "else") and pp_stack:
                entry_depth, branches = pp_stack[-1]
                branches.append(depth)
                depth = entry_depth
            elif kind == "endif" and pp_stack:
                _, branches = pp_stack.pop()
                branches.append(depth)
                depth = branches[-1]
        elif t.kind == "PUNCT":
            if t.text == "{":
                depth += 1
            elif t.text == "}":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    raise ParseError(f"Unmatched '{{' at offset {tokens[open_idx].start}")


def _try_skip_template_angles(tokens: list[Token], open_idx: int, end: int) -> int | None:
    """
    If `<` at `open_idx` starts a balanced template parameter/argument list, return index of `>`.
    Returns None if `<` cannot cleanly match a `>` before `;` / unmatched `)` / `}`.
    """
    angle = 0
    paren = 0
    bracket = 0
    brace = 0
    i = open_idx
    while i < end:
        t = tokens[i]
        if t.kind == "PUNCT":
            txt = t.text
            if txt == "(":
                paren += 1
            elif txt == ")":
                if paren == 0:
                    return None
                paren -= 1
            elif txt == "[":
                bracket += 1
            elif txt == "]":
                if bracket == 0:
                    return None
                bracket -= 1
            elif txt == "{":
                brace += 1
            elif txt == "}":
                if brace == 0:
                    return None
                brace -= 1
            elif paren == 0 and bracket == 0 and brace == 0:
                if txt == "<":
                    angle += 1
                elif txt == ">":
                    angle -= 1
                    if angle == 0:
                        return i
                elif txt == ";":
                    return None
        i += 1
    return None


def _is_fn_ptr_declarator_paren(tokens: list[Token], open_idx: int, close_idx: int) -> bool:
    """
    Return True if `(...)` looks like a pointer/reference-to-function variable declarator
    such as `(*fp)` or `(Class::*mfp)` (no inner `(` after the declarator name) rather than
    a function parameter list or `(*make_fn(int a))(int)`.
    """
    j = _skip_trivia(tokens, open_idx + 1, close_idx)
    if j >= close_idx:
        return False

    # Look for leading `*` / `&` or `Scope::*`
    saw_ptr = False
    while j < close_idx:
        tok = tokens[j]
        if tok.kind == "PUNCT" and tok.text in ("*", "&", "&&"):
            saw_ptr = True
            break
        if tok.kind == "IDENT":
            nxt = _skip_trivia(tokens, j + 1, close_idx)
            if nxt < close_idx and tokens[nxt].text == "::":
                j = _skip_trivia(tokens, nxt + 1, close_idx)
                continue
            return False
        return False

    if not saw_ptr:
        return False

    # Verify there is NO inner `(` on the declarator name inside these outer parens
    k = j + 1
    while k < close_idx:
        if tokens[k].kind == "PUNCT" and tokens[k].text == "(":
            return False
        k += 1
    return True


def _consume_operator_name(tokens: list[Token], op_idx: int, end: int) -> int:
    """Given `operator` at `op_idx`, return index of the last token forming the operator name."""
    j = _skip_trivia(tokens, op_idx + 1, end)
    if j >= end:
        return op_idx

    tok = tokens[j]
    # `operator()`
    if tok.kind == "PUNCT" and tok.text == "(":
        k = _skip_trivia(tokens, j + 1, end)
        if k < end and tokens[k].kind == "PUNCT" and tokens[k].text == ")":
            return k
        return op_idx

    # `operator[]`
    if tok.kind == "PUNCT" and tok.text == "[":
        k = _skip_trivia(tokens, j + 1, end)
        if k < end and tokens[k].kind == "PUNCT" and tokens[k].text == "]":
            return k
        return op_idx

    # `operator>>` / `operator>>=` (since `>` is kept single-char)
    if tok.kind == "PUNCT" and tok.text == ">":
        if j + 1 < end and tokens[j + 1].kind == "PUNCT" and tokens[j + 1].text == ">":
            if j + 2 < end and tokens[j + 2].kind == "PUNCT" and tokens[j + 2].text == "=":
                return j + 2
            return j + 1
        if j + 1 < end and tokens[j + 1].kind == "PUNCT" and tokens[j + 1].text == "=":
            return j + 1
        return j

    # Other punctuator operators (`<=>`, `==`, `<<`, `+=`, etc.)
    if tok.kind == "PUNCT" and tok.text in OVERLOADABLE_PUNCT_OPERATORS:
        return j

    # User-defined literal `operator "" _lit` or `operator ""_lit`
    if tok.kind == "STRING":
        if tok.text == "\"\"":
            k = _skip_trivia(tokens, j + 1, end)
            if k < end and tokens[k].kind == "IDENT":
                return k
        return j

    # `operator new[]` / `operator delete[]` / `operator co_await`
    if tok.kind == "IDENT" and tok.text in OPERATOR_WORDS:
        if tok.text in ("new", "delete"):
            k = _skip_trivia(tokens, j + 1, end)
            if k < end and tokens[k].text == "[":
                k2 = _skip_trivia(tokens, k + 1, end)
                if k2 < end and tokens[k2].text == "]":
                    return k2
        return j

    # Conversion operator (e.g. `operator bool()`, `operator std::string_view()`):
    # leave scanning to stop at `(` of `()`
    return op_idx


def _skip_requires_expression_if_present(
    tokens: list[Token], req_idx: int, end: int
) -> int:
    """Given `requires` starting a requires-expression, return index of closing `}` of its body."""
    j = _skip_trivia_and_pp(tokens, req_idx + 1, end)
    if j < end and tokens[j].text == "(":
        j = _skip_balanced_parens(tokens, j, end)
        j = _skip_trivia_and_pp(tokens, j + 1, end)
    if j < end and tokens[j].text == "{":
        return _find_matching_brace(tokens, j, end)
    return req_idx


def _skip_leading_requires_clause(tokens: list[Token], req_idx: int, end: int) -> int:
    """
    Skip a `template <...> requires <constraint>` clause and return the index of the
    last token belonging to the constraint expression (so the next token starts the decl).
    """
    j = _skip_trivia_and_pp(tokens, req_idx + 1, end)
    last = req_idx
    expect_atom = True

    while j < end:
        tok = tokens[j]
        if tok.kind in ("WS", "COMMENT", "PP"):
            j += 1
            continue

        if expect_atom:
            if tok.kind == "IDENT" and tok.text == "requires":
                last = _skip_requires_expression_if_present(tokens, j, end)
                j = last + 1
                expect_atom = False
                continue
            if tok.kind == "PUNCT" and tok.text == "!":
                last = j
                j += 1
                continue
            if tok.kind == "PUNCT" and tok.text == "(":
                last = _skip_balanced_parens(tokens, j, end)
                j = last + 1
                expect_atom = False
                continue
            if tok.kind == "PUNCT" and tok.text == "::":
                j += 1
                continue
            if tok.kind in ("IDENT", "NUMBER"):
                # Consume qualified concept / variable template id `ns::Concept<Args...>`
                last = j
                j += 1
                while j < end:
                    nxt = _skip_trivia_and_pp(tokens, j, end)
                    if nxt >= end:
                        break
                    if tokens[nxt].text == "::":
                        j = nxt + 1
                        nxt2 = _skip_trivia_and_pp(tokens, j, end)
                        if nxt2 < end and tokens[nxt2].kind == "IDENT":
                            last = nxt2
                            j = nxt2 + 1
                            continue
                        break
                    if tokens[nxt].text == "<":
                        close_ang = _try_skip_template_angles(tokens, nxt, end)
                        if close_ang is not None:
                            last = close_ang
                            j = close_ang + 1
                            continue
                    break
                expect_atom = False
                continue
            break
        else:
            if tok.kind == "PUNCT" and tok.text in ("&&", "||"):
                last = j
                j += 1
                expect_atom = True
                continue
            break

    return last


def _skip_member_initializer_list(tokens: list[Token], colon_idx: int, end: int) -> int | None:
    """
    Given `:` at `colon_idx` after a constructor parameter list, scan member initializers
    `mem1(args), mem2{args}, ...` and return the index of the constructor body `{`.
    Returns None if malformed or `;` encountered first.
    """
    j = _skip_trivia_and_pp(tokens, colon_idx + 1, end)
    while j < end:
        # Advance through member/base identifier (including `::`, `<...>`, `decltype(...)`, `...`, `[...]`)
        saw_init_arg = False
        while j < end:
            tok = tokens[j]
            if tok.kind in ("WS", "COMMENT", "PP"):
                j += 1
                continue
            if tok.kind == "PUNCT" and tok.text == ";":
                return None
            if tok.kind == "PUNCT" and tok.text == "(":
                j = _skip_balanced_parens(tokens, j, end) + 1
                # Could be `decltype(...)` in base class before `<...>` or `{`
                nxt = _skip_trivia_and_pp(tokens, j, end)
                if nxt < end and tokens[nxt].text in ("::", "<"):
                    j = nxt
                    continue
                saw_init_arg = True
                break
            if tok.kind == "PUNCT" and tok.text == "{":
                j = _find_matching_brace(tokens, j, end) + 1
                saw_init_arg = True
                break
            if tok.kind == "PUNCT" and tok.text == "<":
                close_ang = _try_skip_template_angles(tokens, j, end)
                if close_ang is not None:
                    j = close_ang + 1
                    continue
            if tok.kind == "PUNCT" and tok.text == "[":
                j = _skip_balanced_brackets(tokens, j, end) + 1
                continue
            j += 1

        if not saw_init_arg:
            return None

        j = _skip_trivia_and_pp(tokens, j, end)
        if j < end and tokens[j].text == "...":
            j = _skip_trivia_and_pp(tokens, j + 1, end)
        if j < end and tokens[j].text == ",":
            j = _skip_trivia_and_pp(tokens, j + 1, end)
            continue
        if j < end and tokens[j].text == "{":
            return j
        return None
    return None


def _strip_lambdas_in_slice(src: str, tokens: list[Token], start: int, end: int) -> str:
    """
    Inside a variable initializer `[start, end)`, replace any lambda body `{ ... }`
    with `{ /* body stripped */ }` while preserving captures, parameters, and other braces.
    """
    out: list[str] = []
    cursor = start
    i = start
    while i < end:
        t = tokens[i]
        if t.kind == "PUNCT" and t.text == "[":
            # Check if `[[` attribute rather than lambda capture
            if i + 1 < end and tokens[i + 1].text == "[" and tokens[i + 1].start == t.end:
                close_b = _skip_balanced_brackets(tokens, i, end)
                close_b2 = _skip_trivia(tokens, close_b + 1, end)
                if close_b2 < end and tokens[close_b2].text == "]":
                    i = close_b2 + 1
                    continue
            # Subscript `arr[idx]` cannot be a lambda capture if preceded by expr end token
            prev = _prev_non_trivia(tokens, i, start)
            if prev is not None and (
                tokens[prev].kind in ("IDENT", "NUMBER", "STRING", "RAW_STRING", "CHAR")
                or tokens[prev].text in (")", "]")
            ):
                i += 1
                continue
            close_cap = _skip_balanced_brackets(tokens, i, end)
            k = _skip_trivia_and_pp(tokens, close_cap + 1, end)
            # Optional explicit template parameter list `<...>` on generic lambda
            if k < end and tokens[k].text == "<":
                close_ang = _try_skip_template_angles(tokens, k, end)
                if close_ang is not None:
                    k = _skip_trivia_and_pp(tokens, close_ang + 1, end)
            # Optional parameter list `(...)`
            if k < end and tokens[k].text == "(":
                k = _skip_balanced_parens(tokens, k, end) + 1
                k = _skip_trivia_and_pp(tokens, k, end)
            # Optional specifiers / trailing return / requires before lambda `{`
            valid_lambda_tail = True
            while k < end and tokens[k].text != "{":
                tk = tokens[k]
                if tk.kind in ("WS", "COMMENT", "PP"):
                    k += 1
                    continue
                if tk.kind == "IDENT" and tk.text in (
                    "mutable", "constexpr", "consteval", "static", "noexcept", "requires"
                ):
                    if tk.text == "noexcept":
                        nxt = _skip_trivia(tokens, k + 1, end)
                        if nxt < end and tokens[nxt].text == "(":
                            k = _skip_balanced_parens(tokens, nxt, end) + 1
                            continue
                    if tk.text == "requires":
                        k = _skip_leading_requires_clause(tokens, k, end) + 1
                        continue
                    k += 1
                    continue
                if tk.kind == "PUNCT" and tk.text == "[":
                    k = _skip_balanced_brackets(tokens, k, end) + 1
                    continue
                if tk.kind == "PUNCT" and tk.text == "->":
                    k += 1
                    # Scan return type up to `{` or `requires`
                    while k < end and tokens[k].text not in ("{", ";", ",", ")", "}"):
                        if tokens[k].kind == "IDENT" and tokens[k].text == "requires":
                            break
                        if tokens[k].text == "(":
                            k = _skip_balanced_parens(tokens, k, end) + 1
                        elif tokens[k].text == "<":
                            ca = _try_skip_template_angles(tokens, k, end)
                            k = (ca + 1) if ca is not None else (k + 1)
                        elif tokens[k].text == "[":
                            k = _skip_balanced_brackets(tokens, k, end) + 1
                        else:
                            k += 1
                    continue
                valid_lambda_tail = False
                break

            if valid_lambda_tail and k < end and tokens[k].text == "{":
                close_body = _find_matching_brace(tokens, k, end)
                out.append(src[tokens[cursor].start : tokens[k].end])
                out.append(" /* body stripped */ ")
                out.append("}")
                i = close_body + 1
                cursor = i
                continue
        i += 1

    if cursor < end:
        out.append(src[tokens[cursor].start : tokens[end - 1].end])
    return "".join(out)


def _slice(src: str, tokens: list[Token], start: int, end: int) -> str:
    if start >= end:
        return ""
    return src[tokens[start].start : tokens[end - 1].end]


def _emit_stripped_signature(
    src: str,
    tokens: list[Token],
    decl_start: int,
    last_sig_tok: int,
    strip_start: int,
) -> str:
    """
    Emit declaration `[decl_start .. last_sig_tok]` followed by `; /* body stripped */`,
    preserving any comments between `last_sig_tok` and `strip_start` safely.
    """
    sig = _slice(src, tokens, decl_start, last_sig_tok + 1)
    gap_start = last_sig_tok + 1
    if gap_start < strip_start and _has_comments(tokens, gap_start, strip_start):
        between = _slice(src, tokens, gap_start, strip_start)
        # Ensure `;` is not inside a trailing `//` comment
        if "//" in between:
            return sig + between.rstrip(" \t") + "\n" + _line_indent_before(src, tokens[decl_start].start) + "; /* body stripped */"
        return sig + between + "; /* body stripped */"
    return sig + "; /* body stripped */"


def _strip_scope(
    src: str,
    tokens: list[Token],
    start: int,
    end: int,
    scope_kind: str,  # 'namespace', 'struct', 'class', 'union'
) -> str:
    out: list[str] = []
    access = "public" if scope_kind in ("namespace", "struct", "union") else "private"
    is_type_scope = scope_kind in ("struct", "class", "union")
    # Stack entries for `#if` blocks inside class/struct/union: saved `access` at `#if`
    pp_access_stack: list[str] = []
    private_pp_depth = 0
    private_explicit = False
    private_indent = ""
    saw_private_decl = False
    private_marker_emitted = False

    cursor = start

    def flush_private_marker_if_needed(indent_fallback: str) -> None:
        nonlocal private_marker_emitted
        if private_marker_emitted:
            return
        needs_nl = (not out) or (not out[-1].endswith("\n"))
        prefix_nl = "\n" if needs_nl else ""
        if private_explicit:
            out.append(f"{prefix_nl}{private_indent}private:\n{private_indent}    /* private members stripped */\n")
            private_marker_emitted = True
        elif saw_private_decl:
            ind = indent_fallback + "    "
            out.append(f"{prefix_nl}{ind}/* private members stripped */\n")
            private_marker_emitted = True

    while cursor < end:
        # 1. Private mode inside class/struct/union
        if access == "private":
            t = _skip_trivia(tokens, cursor, end)
            if t >= end:
                end_indent = _line_indent_before(src, tokens[end].start) if end < len(tokens) else ""
                if saw_private_decl or private_explicit:
                    flush_private_marker_if_needed(end_indent)
                    out.append(end_indent)
                else:
                    out.append(_slice(src, tokens, cursor, end))
                break

            tok = tokens[t]
            # Handle preprocessor directives inside private section
            if tok.kind == "PP":
                kind = _pp_kind(tok)
                if not private_explicit and not saw_private_decl:
                    # Still at top of `class {` before any private member or `private:` label
                    out.append(_slice(src, tokens, cursor, t))
                    if kind in ("if", "ifdef", "ifndef"):
                        pp_access_stack.append("private")
                    elif kind in ("elif", "elifdef", "elifndef", "else") and pp_access_stack:
                        access = pp_access_stack[-1]
                    elif kind == "endif" and pp_access_stack:
                        access = pp_access_stack.pop()
                    out.append(_format_pp_directive(tok))
                    cursor = t + 1
                    continue

                if kind in ("if", "ifdef", "ifndef"):
                    pp_access_stack.append("private")
                    cursor = t + 1
                    continue
                if kind in ("elif", "elifdef", "elifndef", "else"):
                    if len(pp_access_stack) <= private_pp_depth and pp_access_stack:
                        # Exiting `#if` branch opened outside private: restore outer access before emitting PP
                        outer_access = pp_access_stack[-1]
                        if outer_access != "private":
                            flush_private_marker_if_needed(_line_indent_before(src, tok.start))
                            access = outer_access
                            private_explicit = False
                            saw_private_decl = False
                            private_marker_emitted = False
                            out.append(_line_indent_before(src, tok.start))
                            out.append(_format_pp_directive(tok))
                            cursor = t + 1
                            continue
                    cursor = t + 1
                    continue
                if kind == "endif":
                    if pp_access_stack:
                        if len(pp_access_stack) <= private_pp_depth:
                            outer_access = pp_access_stack.pop()
                            flush_private_marker_if_needed(_line_indent_before(src, tok.start))
                            access = outer_access
                            private_explicit = False
                            saw_private_decl = False
                            private_marker_emitted = False
                            out.append(_line_indent_before(src, tok.start))
                            out.append(_format_pp_directive(tok))
                            cursor = t + 1
                            continue
                        pp_access_stack.pop()
                    cursor = t + 1
                    continue
                # Nested PP directive inside private (`#define`, `#include`, etc.)
                saw_private_decl = True
                cursor = t + 1
                continue

            # Check for `public:` / `protected:` / `private:` at class depth
            if tok.kind == "IDENT" and tok.text in ("public", "protected", "private"):
                nxt = _skip_trivia(tokens, t + 1, end)
                if nxt < end and tokens[nxt].text == ":":
                    lbl_indent = _line_indent_before(src, tok.start)
                    if tok.text in ("public", "protected"):
                        if saw_private_decl or private_explicit:
                            flush_private_marker_if_needed(lbl_indent)
                            out.append(lbl_indent)
                        else:
                            out.append(_slice(src, tokens, cursor, t))
                        out.append(src[tok.start : tokens[nxt].end])
                        access = tok.text
                        private_explicit = False
                        saw_private_decl = False
                        private_marker_emitted = False
                        cursor = nxt + 1
                        continue
                    # Another `private:` inside private
                    flush_private_marker_if_needed(lbl_indent)
                    private_explicit = True
                    private_indent = lbl_indent
                    private_pp_depth = len(pp_access_stack)
                    saw_private_decl = False
                    private_marker_emitted = False
                    cursor = nxt + 1
                    continue

            # Skip nested `{ ... }` so a nested class's `public:` doesn't end outer `private:`
            if tok.kind == "PUNCT" and tok.text == "{":
                saw_private_decl = True
                close_b = _find_matching_brace(tokens, t, end)
                cursor = close_b + 1
                continue

            saw_private_decl = True
            cursor = t + 1
            continue

        # 2. Public / Protected / Namespace mode
        t = _skip_trivia(tokens, cursor, end)
        if t >= end:
            out.append(_slice(src, tokens, cursor, end))
            break

        # Emit trivia before `t` (unless `t` is `private:` which handles its own indent cleanly)
        tok = tokens[t]
        if is_type_scope and tok.kind == "IDENT" and tok.text == "private":
            nxt = _skip_trivia(tokens, t + 1, end)
            if nxt < end and tokens[nxt].text == ":":
                # Emit trivia up to the start of the `private:` line indentation
                line_start = src.rfind("\n", tokens[cursor].start, tok.start)
                if line_start != -1:
                    out.append(src[tokens[cursor].start : line_start + 1])
                else:
                    # Keep trivia if no newline before `private:` (e.g. single-line `class C { public: int a; private: int b; };`)
                    pre = src[tokens[cursor].start : tok.start]
                    if pre.strip("\t "):
                        out.append(pre)
                    elif out and not out[-1].endswith("\n"):
                        out.append("\n")
                access = "private"
                private_explicit = True
                private_indent = _line_indent_before(src, tok.start)
                private_pp_depth = len(pp_access_stack)
                saw_private_decl = False
                private_marker_emitted = False
                cursor = nxt + 1
                continue

        out.append(_slice(src, tokens, cursor, t))

        # Access specifier in public/protected mode (`public:` / `protected:`)
        if is_type_scope and tok.kind == "IDENT" and tok.text in ("public", "protected"):
            nxt = _skip_trivia(tokens, t + 1, end)
            if nxt < end and tokens[nxt].text == ":":
                out.append(src[tok.start : tokens[nxt].end])
                access = tok.text
                cursor = nxt + 1
                continue

        # Preprocessor directive
        if tok.kind == "PP":
            kind = _pp_kind(tok)
            if is_type_scope:
                if kind in ("if", "ifdef", "ifndef"):
                    pp_access_stack.append(access)
                elif kind in ("elif", "elifdef", "elifndef", "else") and pp_access_stack:
                    access = pp_access_stack[-1]
                elif kind == "endif" and pp_access_stack:
                    access = pp_access_stack.pop()
            out.append(_format_pp_directive(tok))
            cursor = t + 1
            continue

        # Stray semicolon
        if tok.kind == "PUNCT" and tok.text == ";":
            out.append(";")
            cursor = t + 1
            continue

        # Stray brace block (e.g. rare bare compound block)
        if tok.kind == "PUNCT" and tok.text == "{":
            close_b = _find_matching_brace(tokens, t, end)
            out.append(_slice(src, tokens, t, close_b + 1))
            cursor = close_b + 1
            continue

        # 3. Parse one declaration starting at `decl_start = t`
        decl_start = t
        p = t
        saw_typedef = False

        # Scan leading specifiers, `template <...>`, leading `requires`, attributes, `extern "C" {`
        handled_block = False
        while p < end:
            p = _skip_trivia_and_pp(tokens, p, end)
            if p >= end:
                break
            pt = tokens[p]

            if pt.kind == "PUNCT" and pt.text == "[":
                p = _skip_balanced_brackets(tokens, p, end) + 1
                continue

            if pt.kind == "IDENT" and pt.text in PAREN_SPECIFIERS:
                nxt = _skip_trivia(tokens, p + 1, end)
                if nxt < end and tokens[nxt].text == "(":
                    p = _skip_balanced_parens(tokens, nxt, end) + 1
                    continue

            if pt.kind == "IDENT" and pt.text == "extern":
                nxt = _skip_trivia(tokens, p + 1, end)
                if nxt < end and tokens[nxt].kind == "STRING":
                    nxt2 = _skip_trivia(tokens, nxt + 1, end)
                    if nxt2 < end and tokens[nxt2].text == "{":
                        close_b = _find_matching_brace(tokens, nxt2, end)
                        out.append(src[tokens[decl_start].start : tokens[nxt2].end])
                        out.append(_strip_scope(src, tokens, nxt2 + 1, close_b, "namespace"))
                        out.append(src[tokens[close_b].start : tokens[close_b].end])
                        cursor = close_b + 1
                        handled_block = True
                        break
                    p = nxt + 1
                    continue
                p += 1
                continue

            if pt.kind == "IDENT" and pt.text == "template":
                nxt = _skip_trivia(tokens, p + 1, end)
                if nxt < end and tokens[nxt].text == "<":
                    close_ang = _try_skip_template_angles(tokens, nxt, end)
                    if close_ang is not None:
                        p = close_ang + 1
                        # Optional leading `requires` clause right after `template <...>`
                        nxt2 = _skip_trivia_and_pp(tokens, p, end)
                        if nxt2 < end and tokens[nxt2].kind == "IDENT" and tokens[nxt2].text == "requires":
                            p = _skip_leading_requires_clause(tokens, nxt2, end) + 1
                        continue

            if pt.kind == "IDENT" and pt.text in LEADING_DECL_SPECIFIERS:
                if pt.text == "typedef":
                    saw_typedef = True
                p += 1
                continue

            break

        if handled_block:
            continue

        if p >= end:
            out.append(_slice(src, tokens, decl_start, end))
            cursor = end
            break

        head = tokens[p]

        # Branch A: `namespace`
        if head.kind == "IDENT" and head.text == "namespace":
            q = _skip_trivia(tokens, p + 1, end)
            ns_parts: list[str] = []
            while q < end:
                qt = tokens[q]
                if qt.kind in ("WS", "COMMENT"):
                    q += 1
                    continue
                if qt.kind == "IDENT":
                    ns_parts.append(qt.text)
                    q += 1
                    continue
                if qt.kind == "PUNCT" and qt.text == "::":
                    q += 1
                    continue
                break
            if q < end and tokens[q].text == "{":
                close_b = _find_matching_brace(tokens, q, end)
                if "detail" in ns_parts:
                    out.append(src[tokens[decl_start].start : tokens[q].end])
                    out.append(" /* stripped */ }")
                else:
                    out.append(src[tokens[decl_start].start : tokens[q].end])
                    out.append(_strip_scope(src, tokens, q + 1, close_b, "namespace"))
                    out.append("}")
                cursor = close_b + 1
                continue
            # Namespace alias (`namespace fs = ...;`) or broken: scan to `;`
            q = _scan_to_semicolon(tokens, q, end)
            out.append(_slice(src, tokens, decl_start, q + 1))
            cursor = q + 1
            continue

        # Branch B: `concept`
        if head.kind == "IDENT" and head.text == "concept":
            semi = _scan_to_semicolon(tokens, p + 1, end)
            out.append(_slice(src, tokens, decl_start, semi + 1))
            cursor = semi + 1
            continue

        # Branch C: `using` / `static_assert`
        if head.kind == "IDENT" and head.text in ("using", "static_assert"):
            semi = _scan_to_semicolon(tokens, p + 1, end)
            out.append(_slice(src, tokens, decl_start, semi + 1))
            cursor = semi + 1
            continue

        # Branch D: `enum` / `enum class` / `enum struct`
        if head.kind == "IDENT" and head.text == "enum":
            q = _skip_trivia(tokens, p + 1, end)
            if q < end and tokens[q].kind == "IDENT" and tokens[q].text in ("class", "struct"):
                q = _skip_trivia(tokens, q + 1, end)
            enum_brace = _find_enum_definition_brace(tokens, q, end)
            if enum_brace is not None:
                close_b = _find_matching_brace(tokens, enum_brace, end)
                semi = _scan_to_semicolon(tokens, close_b + 1, end)
                out.append(_slice(src, tokens, decl_start, semi + 1))
                cursor = semi + 1
                continue

        # Branch E: `class` / `struct` / `union` definition
        if head.kind == "IDENT" and head.text in ("class", "struct", "union"):
            cls_brace = _find_class_definition_brace(tokens, p + 1, end)
            if cls_brace is not None:
                close_b = _find_matching_brace(tokens, cls_brace, end)
                out.append(src[tokens[decl_start].start : tokens[cls_brace].end])
                out.append(_strip_scope(src, tokens, cls_brace + 1, close_b, head.text))
                out.append("}")
                # Consume declarator tail after `}` up to `;` (e.g., `};` or `typedef struct {...} Name;`)
                semi = _scan_to_semicolon(tokens, close_b + 1, end)
                out.append(_slice(src, tokens, close_b + 1, semi + 1))
                cursor = semi + 1
                continue

        # Also handle `typedef ...;` without struct/enum block
        if saw_typedef:
            semi = _scan_to_semicolon(tokens, p, end)
            out.append(_slice(src, tokens, decl_start, semi + 1))
            cursor = semi + 1
            continue

        # Branch F: General declaration (function, method, ctor, dtor, operator, variable, field, CTAD)
        next_cursor, emitted = _process_general_declaration(src, tokens, decl_start, p, end)
        out.append(emitted)
        cursor = next_cursor

    return "".join(out)


def _scan_to_semicolon(tokens: list[Token], start: int, end: int) -> int:
    """Scan forward from `start` to top-level `;` respecting `()`, `[]`, `{}`."""
    paren = 0
    bracket = 0
    i = start
    while i < end:
        t = tokens[i]
        if t.kind == "PUNCT":
            if t.text == "(":
                paren += 1
            elif t.text == ")":
                paren = max(0, paren - 1)
            elif t.text == "[":
                bracket += 1
            elif t.text == "]":
                bracket = max(0, bracket - 1)
            elif t.text == "{":
                i = _find_matching_brace(tokens, i, end) + 1
                continue
            elif t.text == ";" and paren == 0 and bracket == 0:
                return i
        i += 1
    return end - 1


def _find_enum_definition_brace(tokens: list[Token], q: int, end: int) -> int | None:
    """
    Starting after `enum [class|struct]`, return `{` token index if this is an enum definition,
    or None if it is a forward declaration or function returning an enum.
    """
    i = q
    saw_colon = False
    while i < end:
        t = tokens[i]
        if t.kind in ("WS", "COMMENT", "PP"):
            i += 1
            continue
        if t.kind == "PUNCT" and t.text == "[":
            i = _skip_balanced_brackets(tokens, i, end) + 1
            continue
        if t.kind == "IDENT" and t.text in PAREN_SPECIFIERS:
            nxt = _skip_trivia(tokens, i + 1, end)
            if nxt < end and tokens[nxt].text == "(":
                i = _skip_balanced_parens(tokens, nxt, end) + 1
                continue
        if t.kind == "PUNCT" and t.text == "{":
            return i
        if t.kind == "PUNCT" and t.text in (";", "=", "(", "*", "&"):
            return None
        if t.kind == "PUNCT" and t.text == ":":
            saw_colon = True
            i += 1
            continue
        if t.kind == "PUNCT" and t.text == "<" and saw_colon:
            ca = _try_skip_template_angles(tokens, i, end)
            if ca is not None:
                i = ca + 1
                continue
        i += 1
    return None


def _find_class_definition_brace(tokens: list[Token], q: int, end: int) -> int | None:
    """
    Starting after `class`/`struct`/`union`, return `{` token index if this is a type definition,
    or None if it is a forward declaration, friend declaration, or function returning `struct Foo`.
    """
    i = q
    saw_colon = False
    saw_name = False
    while i < end:
        t = tokens[i]
        if t.kind in ("WS", "COMMENT", "PP"):
            i += 1
            continue
        if t.kind == "PUNCT" and t.text == "[":
            i = _skip_balanced_brackets(tokens, i, end) + 1
            continue
        if t.kind == "IDENT" and t.text in PAREN_SPECIFIERS:
            nxt = _skip_trivia(tokens, i + 1, end)
            if nxt < end and tokens[nxt].text == "(":
                i = _skip_balanced_parens(tokens, nxt, end) + 1
                continue
        if t.kind == "PUNCT" and t.text == "{":
            return i
        if t.kind == "PUNCT" and t.text in (";", "=", "("):
            return None
        if not saw_colon and t.kind == "PUNCT" and t.text in ("*", "&", "&&"):
            return None
        if t.kind == "PUNCT" and t.text == ":":
            saw_colon = True
            i += 1
            continue
        if t.kind == "PUNCT" and t.text == "::":
            i += 1
            continue
        if t.kind == "PUNCT" and t.text == "<":
            ca = _try_skip_template_angles(tokens, i, end)
            if ca is not None:
                i = ca + 1
                continue
            return None
        if not saw_colon and t.kind == "IDENT":
            # Attribute macro before name (`struct IDF_CPP_PACKED_ATTR Header`) vs `struct Foo bar(`
            if t.text.startswith("IDF_") and t.text.isupper():
                i += 1
                continue
            if saw_name and t.text != "final":
                # Two non-macro identifiers before `:` or `{`? Could be `struct Foo bar(...)`
                # unless followed by `final`/`:`/`{`. Peek ahead: if `(` follows, it's a function!
                nxt = _skip_trivia(tokens, i + 1, end)
                if nxt < end and tokens[nxt].text in ("(", ";", "="):
                    return None
            saw_name = True
            i += 1
            continue
        i += 1
    return None


def _process_general_declaration(
    src: str,
    tokens: list[Token],
    decl_start: int,
    p: int,
    end: int,
) -> tuple[int, str]:
    """
    Parse one general declaration (function/method/ctor/dtor/operator/variable/field/CTAD)
    starting at `decl_start` (body scan from `p`), returning `(next_cursor, emitted_text)`.
    """
    q = p
    func_params_end: int | None = None
    is_var_ptr = False
    in_requires_clause = False
    last_sig_tok = p

    while q < end:
        tok = tokens[q]
        if tok.kind in ("WS", "COMMENT", "PP"):
            q += 1
            continue

        # Handle `operator ...`
        if tok.kind == "IDENT" and tok.text == "operator":
            op_end = _consume_operator_name(tokens, q, end)
            last_sig_tok = op_end
            q = op_end + 1
            continue

        # Handle `[[ ... ]]` or `[ ... ]`
        if tok.kind == "PUNCT" and tok.text == "[":
            close_b = _skip_balanced_brackets(tokens, q, end)
            last_sig_tok = close_b
            q = close_b + 1
            continue

        # Handle `explicit(...)`, `noexcept(...)`, `decltype(...)`, `alignas(...)`, `__attribute__((...))`
        if tok.kind == "IDENT" and tok.text in PAREN_SPECIFIERS:
            nxt = _skip_trivia(tokens, q + 1, end)
            if nxt < end and tokens[nxt].text == "(":
                close_p = _skip_balanced_parens(tokens, nxt, end)
                last_sig_tok = close_p
                q = close_p + 1
                continue

        # Handle template `<...>` after identifier or `>`
        if tok.kind == "PUNCT" and tok.text == "<":
            prev = _prev_non_trivia(tokens, q, decl_start)
            if prev is not None and (
                tokens[prev].kind == "IDENT" or tokens[prev].text == ">"
            ):
                close_ang = _try_skip_template_angles(tokens, q, end)
                if close_ang is not None:
                    last_sig_tok = close_ang
                    q = close_ang + 1
                    continue

        # Handle trailing `requires` clause & nested `requires`-expressions
        if tok.kind == "IDENT" and tok.text == "requires":
            if not in_requires_clause:
                in_requires_clause = True
                last_sig_tok = q
                q += 1
                continue
            # Nested `requires` expression inside trailing `requires`-clause
            close_req = _skip_requires_expression_if_present(tokens, q, end)
            last_sig_tok = close_req
            q = close_req + 1
            continue

        if in_requires_clause and tok.kind == "PUNCT" and tok.text in ("&&", "||", "!"):
            last_sig_tok = q
            q += 1
            continue

        # Handle top-level `=` (initializer vs `= default` / `= delete(...)` / `= 0`)
        if tok.kind == "PUNCT" and tok.text == "=":
            nxt = _skip_trivia(tokens, q + 1, end)
            if nxt < end and (
                (tokens[nxt].kind == "IDENT" and tokens[nxt].text in ("default", "delete"))
                or (tokens[nxt].kind == "NUMBER" and tokens[nxt].text == "0")
            ):
                semi = _scan_to_semicolon(tokens, nxt, end)
                return semi + 1, _slice(src, tokens, decl_start, semi + 1)

            # Variable/constant initializer: preserve simple values, strip lambda bodies
            semi = _scan_to_semicolon(tokens, q + 1, end)
            prefix = _slice(src, tokens, decl_start, q + 1)
            init_stripped = _strip_lambdas_in_slice(src, tokens, q + 1, semi + 1)
            return semi + 1, prefix + init_stripped

        # Handle `(` (parameter list vs fn-ptr declarator vs constraint parens)
        if tok.kind == "PUNCT" and tok.text == "(":
            close_p = _skip_balanced_parens(tokens, q, end)
            if in_requires_clause:
                last_sig_tok = close_p
                q = close_p + 1
                continue
            if func_params_end is None and not is_var_ptr:
                if _is_fn_ptr_declarator_paren(tokens, q, close_p):
                    is_var_ptr = True
                else:
                    func_params_end = close_p
            elif func_params_end is not None:
                # e.g. `int (*make_fn(int a))(double)` -> update params_end to outer `(double)`
                func_params_end = close_p
            last_sig_tok = close_p
            q = close_p + 1
            continue

        # Handle constructor member initializer list `:` after parameter list
        if (
            tok.kind == "PUNCT"
            and tok.text == ":"
            and func_params_end is not None
            and not is_var_ptr
        ):
            body_brace = _skip_member_initializer_list(tokens, q, end)
            if body_brace is not None:
                close_b = _find_matching_brace(tokens, body_brace, end)
                after = _skip_trivia(tokens, close_b + 1, end)
                next_cursor = (after + 1) if (after < end and tokens[after].text == ";") else (close_b + 1)
                return next_cursor, _emit_stripped_signature(src, tokens, decl_start, last_sig_tok, q)

        # Handle `{`: function body OR variable brace initializer
        if tok.kind == "PUNCT" and tok.text == "{":
            close_b = _find_matching_brace(tokens, q, end)
            if func_params_end is not None and not is_var_ptr:
                after = _skip_trivia(tokens, close_b + 1, end)
                next_cursor = (after + 1) if (after < end and tokens[after].text == ";") else (close_b + 1)
                return next_cursor, _emit_stripped_signature(src, tokens, decl_start, last_sig_tok, q)

            # Brace initializer (`int a{0};`, `char data[N]{};`, `void (*cb)(int){nullptr};`)
            last_sig_tok = close_b
            q = close_b + 1
            continue

        # Handle `;`: declaration complete without body
        if tok.kind == "PUNCT" and tok.text == ";":
            return q + 1, _slice(src, tokens, decl_start, q + 1)

        last_sig_tok = q
        q += 1

    return end, _slice(src, tokens, decl_start, end)


def strip_hpp_source(source: str, *, include_banner: bool = True) -> str:
    """Strip function bodies, private sections, detail namespaces, and complex macro bodies."""
    # Normalize CRLF internally for clean token/banner output while keeping logical text intact
    normalized = source.replace("\r\n", "\n")
    tokens = tokenize(normalized)
    stripped = _strip_scope(normalized, tokens, 0, len(tokens), "namespace")
    if include_banner:
        first_line = stripped.lstrip().splitlines()[0] if stripped.strip() else ""
        if first_line != DEFAULT_BANNER:
            stripped = f"{DEFAULT_BANNER}\n\n{stripped}"
    return stripped


def strip_directory(
    input_dir: Path,
    output_dir: Path,
    *,
    include_banner: bool = True,
    extensions: Iterable[str] = HEADER_EXTENSIONS,
) -> list[tuple[Path, Path]]:
    """Mirror relative directory structure from `input_dir` into `output_dir`, stripping headers."""
    in_resolved = input_dir.resolve()
    out_resolved = output_dir.resolve()

    if not in_resolved.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    if out_resolved == in_resolved or out_resolved.is_relative_to(in_resolved):
        raise ValueError(
            f"Safety error: --output-dir ({out_resolved}) must not equal or lie inside --input-dir ({in_resolved})"
        )

    ext_set = {e.lower() for e in extensions}
    header_files = sorted(
        (p for p in in_resolved.rglob("*") if p.is_file() and p.suffix.lower() in ext_set),
        key=lambda p: p.relative_to(in_resolved).as_posix(),
    )

    processed: list[tuple[Path, Path]] = []
    for src_path in header_files:
        rel = src_path.relative_to(in_resolved)
        dst_path = out_resolved / rel
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        raw = src_path.read_text(encoding="utf-8")
        try:
            stripped = strip_hpp_source(raw, include_banner=include_banner)
        except ParseError as exc:
            raise ParseError(f"Failed stripping {src_path}: {exc}") from exc
        dst_path.write_text(stripped, encoding="utf-8", newline="\n")
        processed.append((src_path, dst_path))

    return processed


def run_self_test() -> None:
    """Verify parser accuracy on tricky C++26 constructs, macros, comments, and directory mirroring."""
    tests: list[tuple[str, str, list[str], list[str]]] = []

    # 1. C++26 = delete("reason"), = default, member init list with {} brace init
    tests.append((
        "delete_reason_and_member_init_braces",
        """\
#pragma once
namespace idf_cpp::test {
class Handle {
public:
    constexpr Handle() noexcept = default;
    Handle(const Handle&) = delete("Handle is move-only; use borrow()");
    constexpr explicit Handle(int a, int b) noexcept : x_{a}, y_{b}, z_(a + b) {
        secret_register(x_, y_);
    }
private:
    int x_{0};
    int y_{0};
    int z_{0};
    void secret_register(int, int) noexcept {}
};
} // namespace idf_cpp::test
""",
        [
            'Handle(const Handle&) = delete("Handle is move-only; use borrow()");',
            "constexpr explicit Handle(int a, int b) noexcept; /* body stripped */",
            "private:\n    /* private members stripped */",
            "} // namespace idf_cpp::test",
        ],
        ["secret_register", "x_{a}", "y_{b}", "int z_{0};"],
    ))

    # 2. Deducing `this`, pack indexing P2662, raw string literals, comments with braces
    tests.append((
        "deducing_this_pack_indexing_raw_strings",
        r'''
#pragma once
namespace idf_cpp::core {
template <typename Tag, typename Rep>
struct StrongValue {
    Rep value{};
    template <typename Self>
    constexpr auto&& raw(this Self&& self) noexcept {
        const char* tricky = R"delim( } /* fake */ " )delim";
        (void)tricky; // } fake brace in comment
        return std::forward_like<Self>(self.value);
    }
};

template <typename... Ts>
constexpr Ts...[0] pick_first(Ts&&... args) noexcept {
    /* nested { { } } block comment */
    return args...[0];
}
} // namespace idf_cpp::core
''',
        [
            "Rep value{};",
            "constexpr auto&& raw(this Self&& self) noexcept; /* body stripped */",
            "constexpr Ts...[0] pick_first(Ts&&... args) noexcept; /* body stripped */",
        ],
        ["R\"delim", "forward_like", "args...[0]", "fake brace"],
    ))

    # 3. Concept definitions and trailing/leading `requires` clauses + `requires { ... }` expressions
    tests.append((
        "concepts_and_requires_clauses",
        """\
#pragma once
namespace idf_cpp::core {
template <typename Traits>
concept HandleTraits =
    std::default_initializable<Traits> &&
    requires(typename Traits::Pointer p, Traits& t) {
        typename Traits::Pointer;
        requires std::is_trivially_copyable_v<typename Traits::Pointer>;
        { Traits::invalid() } noexcept -> std::same_as<typename Traits::Pointer>;
        { t.destroy(p) } noexcept;
    };

template <typename T>
    requires requires(T t) { { t.size() } -> std::convertible_to<std::size_t>; }
constexpr std::size_t measure(const T& val) noexcept {
    return val.size() + 42;
}

template <typename F>
void run_both(F&& fn) requires std::invocable<F> && requires(F f) { f(); } {
    fn();
    secret_side_effect();
}

template <typename T>
constexpr T twice(T x) noexcept requires (std::integral<T>) {
    return x * 2;
}
} // namespace idf_cpp::core
""",
        [
            "concept HandleTraits =",
            "{ Traits::invalid() } noexcept -> std::same_as<typename Traits::Pointer>;",
            "requires requires(T t) { { t.size() } -> std::convertible_to<std::size_t>; }",
            "constexpr std::size_t measure(const T& val) noexcept; /* body stripped */",
            "void run_both(F&& fn) requires std::invocable<F> && requires(F f) { f(); }; /* body stripped */",
            "constexpr T twice(T x) noexcept requires (std::integral<T>); /* body stripped */",
        ],
        ["val.size() + 42", "secret_side_effect", "return x * 2"],
    ))

    # 4. Aggregate struct default member initializers, bitfields, fn-ptr fields, enum class
    tests.append((
        "aggregates_enums_and_fnptrs",
        """\
#pragma once
namespace idf_cpp::log {
enum class Level : uint8_t {
    None = 0,
    Error = 1,
    Warn = 2,
};

struct LogConfig {
    Level level{Level::None};
    bool constrained_env{false};
    uint32_t flags : 4 {0};
    void (*on_emit)(const char*){nullptr};

    static constexpr LogConfig defaults(Level lvl = Level::Warn) noexcept {
        return LogConfig{lvl, false, 0, nullptr};
    }
};
} // namespace idf_cpp::log
""",
        [
            "enum class Level : uint8_t {",
            "Error = 1,",
            "Level level{Level::None};",
            "bool constrained_env{false};",
            "uint32_t flags : 4 {0};",
            "void (*on_emit)(const char*){nullptr};",
            "static constexpr LogConfig defaults(Level lvl = Level::Warn) noexcept; /* body stripped */",
        ],
        ["return LogConfig{lvl"],
    ))

    # 5. namespace detail, inline constexpr, lambda initializers, preprocessor guards & macros
    tests.append((
        "detail_namespace_macros_and_pp_guards",
        """\
#pragma once
#ifdef IDF_CPP_MODULE_INTERFACE
#  define IDF_CPP_EXPORT export
#else
#  define IDF_CPP_EXPORT
#endif
#define IDF_CPP_IRAM_ATTR IRAM_ATTR
#define IDF_CPP_RETURN_IF_ERROR(expr)                                          \\
    do {                                                                   \\
        if (const auto idf_err_status_ = (expr);                           \\
            !idf_err_status_.has_value()) {                                \\
            return std::unexpected(idf_err_status_.error());               \\
        }                                                                  \\
    } while (false)

namespace idf_cpp::soc::caps {
#if defined(SOC_DAC_SUPPORTED) && (SOC_DAC_SUPPORTED)
inline constexpr bool kHasDac = true;
#else
inline constexpr bool kHasDac = false;
#endif
} // namespace idf_cpp::soc::caps

namespace idf_cpp::core {
namespace detail {
template <typename Callable>
static IDF_CPP_IRAM_ATTR void isr_trampoline(void* ctx) noexcept {
    static_cast<Callable*>(ctx)->operator()();
}
} // namespace detail

inline constexpr auto kHelperLambda = [](int x) noexcept -> int {
    return x + 99;
};
} // namespace idf_cpp::core
""",
        [
            "#ifdef IDF_CPP_MODULE_INTERFACE",
            "#  define IDF_CPP_EXPORT export",
            "#define IDF_CPP_IRAM_ATTR IRAM_ATTR",
            "#define IDF_CPP_RETURN_IF_ERROR(expr) /* implementation stripped */",
            "#if defined(SOC_DAC_SUPPORTED) && (SOC_DAC_SUPPORTED)",
            "inline constexpr bool kHasDac = true;",
            "namespace detail { /* stripped */ }",
            "inline constexpr auto kHelperLambda = [](int x) noexcept -> int { /* body stripped */ };",
        ],
        ["idf_err_status_", "isr_trampoline", "return x + 99"],
    ))

    # 6. Template specialization with `(Args...)` inside `<...>`, implicit class private, digit seps, unbalanced PP inside body
    tests.append((
        "specializations_implicit_private_digit_sep_pp_body",
        """\
#pragma once
namespace idf_cpp::core {
class ImplicitSecret {
    int hidden_{1'000'000};
    void hidden_fn() { }
public:
    template <typename R, typename... Args>
    class Callback<R(Args...) noexcept> {
    public:
        constexpr Callback() noexcept = default;
        R invoke(Args... args) const noexcept {
        #ifdef TEST_FLAG
            if (true) {
        #else
            if (false) {
        #endif
                return call_secret(args...);
            }
            return R{};
        }
    protected:
        void hook() noexcept { internal_hook(); }
    private:
        void* fn_{nullptr};
    };
};
} // namespace idf_cpp::core
""",
        [
            "/* private members stripped */",
            "class Callback<R(Args...) noexcept> {",
            "constexpr Callback() noexcept = default;",
            "R invoke(Args... args) const noexcept; /* body stripped */",
            "protected:\n        void hook() noexcept; /* body stripped */",
            "private:\n        /* private members stripped */",
        ],
        ["hidden_", "1'000'000", "call_secret", "internal_hook", "void* fn_"],
    ))

    # 7. Friend inline operator, out-of-line inline member, explicit(cond), trailing return decltype, nested struct
    tests.append((
        "friend_inline_explicit_cond_nested_struct",
        """\
#pragma once
namespace idf_cpp::core {
class Error {
public:
    constexpr Error() noexcept = default;
    constexpr explicit(true) Error(int c) noexcept : code_{c} {}
    friend constexpr bool operator==(Error a, Error b) noexcept = default;
    friend constexpr bool operator==(Error a, int b) noexcept {
        return a.code_ == b;
    }
    struct PublicInfo {
        int a{1};
    private:
        int priv_{2};
    };
    auto make_info() const noexcept -> decltype(PublicInfo{1}) {
        return PublicInfo{code_};
    }
private:
    int code_{0};
};

inline bool is_zero(Error e) noexcept {
    return e == 0;
}
} // namespace idf_cpp::core
""",
        [
            "constexpr explicit(true) Error(int c) noexcept; /* body stripped */",
            "friend constexpr bool operator==(Error a, Error b) noexcept = default;",
            "friend constexpr bool operator==(Error a, int b) noexcept; /* body stripped */",
            "int a{1};",
            "auto make_info() const noexcept -> decltype(PublicInfo{1}); /* body stripped */",
            "inline bool is_zero(Error e) noexcept; /* body stripped */",
        ],
        ["code_{c}", "a.code_ == b", "priv_{2}", "return PublicInfo{code_}", "e == 0"],
    ))

    # 8. Function-like macro on single line & header banner verification
    tests.append((
        "single_line_macro_and_banner",
        """\
#pragma once
#define IDF_CHECK_IMPL(x) do { secret_check(x); } while (0)
#define IDF_BIT_MASK(n) (1U << (n))
""",
        [
            DEFAULT_BANNER,
            "#define IDF_CHECK_IMPL(x) /* implementation stripped */",
            "#define IDF_BIT_MASK(n) (1U << (n))",
        ],
        ["secret_check"],
    ))

    # 9. Full 12-archetype end-to-end stress test (mirrors Phase 1 Charter constructs)
    tests.append((
        "charter_12_archetype_stress",
        """\
#pragma once
#include <cstdint>
#include <span>
#include <type_traits>

namespace idf_cpp::core {
template <std::size_t N>
struct FixedString {
    char data[N]{};
    constexpr FixedString(const char (&lit)[N]) noexcept {
        for (std::size_t i = 0; i < N; ++i) { data[i] = lit[i]; }
    }
    [[nodiscard]] constexpr std::size_t size() const noexcept { return N - 1; }
    friend constexpr auto operator<=>(const FixedString&, const FixedString&) noexcept = default;
};

class zstring_view {
public:
    constexpr zstring_view() noexcept = default;
    zstring_view(std::string_view) = delete("std::string_view is not guaranteed null-terminated");
    [[nodiscard]] constexpr const char* c_str() const noexcept { return data_; }
private:
    const char* data_{""};
    std::size_t size_{0};
};

template <typename Traits, typename StateTag>
class TypestateHandle {
public:
    using Pointer = typename Traits::Pointer;
    constexpr explicit TypestateHandle(Pointer p) noexcept : handle_{p} {}
    template <typename NextStateTag, typename Fn>
    [[nodiscard]] auto transition(Fn&& fn) && noexcept {
        return fn(handle_);
    }
    template <typename NextStateTag, typename Fn>
    auto transition(Fn&&) & = delete("TypestateHandle::transition requires std::move(handle)");
private:
    Pointer handle_{Traits::invalid()};
};

template <typename Sig>
class IsrCallback;

namespace detail {
template <typename Callable, typename R, typename... Args>
static IDF_CPP_IRAM_ATTR R isr_trampoline(void* ctx, Args... args) noexcept {
    return (*static_cast<Callable*>(ctx))(args...);
}
} // namespace detail

template <typename R, typename... Args>
class IsrCallback<R(Args...) noexcept> {
public:
    template <typename F>
        requires std::is_trivially_copyable_v<F> && (!std::is_polymorphic_v<F>)
    static constexpr IsrCallback bind(F& state) noexcept {
        return IsrCallback{&detail::isr_trampoline<F, R, Args...>, &state};
    }
    IsrCallback(const IsrCallback&) noexcept = default;
private:
    constexpr IsrCallback(R (*fn)(void*, Args...) noexcept, void* ctx) noexcept
        : fn_{fn}, ctx_{ctx} {}
    R (*fn_)(void*, Args...) noexcept {nullptr};
    void* ctx_{nullptr};
};
} // namespace idf_cpp::core
""",
        [
            "char data[N]{};",
            "constexpr FixedString(const char (&lit)[N]) noexcept; /* body stripped */",
            'zstring_view(std::string_view) = delete("std::string_view is not guaranteed null-terminated");',
            "[[nodiscard]] auto transition(Fn&& fn) && noexcept; /* body stripped */",
            'auto transition(Fn&&) & = delete("TypestateHandle::transition requires std::move(handle)");',
            "namespace detail { /* stripped */ }",
            "class IsrCallback<R(Args...) noexcept> {",
            "requires std::is_trivially_copyable_v<F> && (!std::is_polymorphic_v<F>)",
            "static constexpr IsrCallback bind(F& state) noexcept; /* body stripped */",
        ],
        [
            "data[i] = lit[i]",
            "return fn(handle_)",
            "isr_trampoline",
            "fn_{fn}",
            "void* ctx_{nullptr}",
        ],
    ))

    for name, src, must_contain, must_omit in tests:
        stripped = strip_hpp_source(src, include_banner=True)
        for needle in must_contain:
            if needle not in stripped:
                raise AssertionError(
                    f"[SELF-TEST FAIL:{name}] Missing expected text:\n{needle!r}\n--- OUTPUT ---\n{stripped}"
                )
        for forbidden in must_omit:
            if forbidden in stripped:
                raise AssertionError(
                    f"[SELF-TEST FAIL:{name}] Leaked stripped text:\n{forbidden!r}\n--- OUTPUT ---\n{stripped}"
                )

    # 9. Directory tree mirroring + read-only input invariance + .cpp non-leakage check
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        in_dir = tmp_root / "in_include"
        out_dir = tmp_root / "out_stripped"
        (in_dir / "idf" / "core").mkdir(parents=True)
        hpp = in_dir / "idf" / "core" / "sample.hpp"
        cpp_decoy = in_dir / "idf" / "core" / "secret_impl.cpp"
        orig_text = "#pragma once\nnamespace idf { inline int f() { return 7; } }\n"
        hpp.write_text(orig_text, encoding="utf-8")
        cpp_decoy.write_text("int secret_impl() { return 99; }\n", encoding="utf-8")

        processed = strip_directory(in_dir, out_dir, include_banner=True)
        assert len(processed) == 1, f"Expected 1 file, got {len(processed)}"
        expected_out = out_dir / "idf" / "core" / "sample.hpp"
        assert expected_out.is_file(), f"Missing mirrored output {expected_out}"
        assert not (out_dir / "idf" / "core" / "secret_impl.cpp").exists(), ".cpp file leaked into output!"
        assert hpp.read_text(encoding="utf-8") == orig_text, "Input file was modified!"
        out_txt = expected_out.read_text(encoding="utf-8")
        assert DEFAULT_BANNER in out_txt
        assert "inline int f(); /* body stripped */" in out_txt
        assert "return 7" not in out_txt

        # Verify safety guard rejects output_dir == input_dir or inside input_dir
        for bad_out in (in_dir, in_dir / "nested"):
            try:
                strip_directory(in_dir, bad_out)
            except ValueError:
                pass
            else:
                raise AssertionError(f"Expected ValueError for unsafe output dir {bad_out}")

    print(f"[SELF-TEST PASS] All {len(tests) + 1} C++26 declaration-stripper test suites passed.", flush=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strip C++26 implementation bodies and private details from public .hpp headers (ADR-007 Leg 2 -> Leg 3)."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        help="Input directory containing public .hpp headers (strictly read-only).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="Output directory receiving declaration-only stripped .hpp headers.",
    )
    parser.add_argument(
        "--header-banner",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include the ADR-007 Leg 2 -> Leg 3 warning banner at top of each stripped file (default: enabled).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in C++26 syntax/stripping unit tests.",
    )
    args = parser.parse_args(argv)
    if not args.self_test and (args.input_dir is None or args.output_dir is None):
        parser.error("--input-dir and --output-dir are required unless --self-test is specified.")
    if (args.input_dir is None) != (args.output_dir is None):
        parser.error("--input-dir and --output-dir must be provided together.")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        run_self_test()
    if args.input_dir is not None and args.output_dir is not None:
        processed = strip_directory(
            args.input_dir,
            args.output_dir,
            include_banner=args.header_banner,
        )
        in_resolved = args.input_dir.resolve()
        for _, dst in processed:
            rel = dst.relative_to(args.output_dir.resolve()).as_posix()
            print(f"[STRIP] {rel} -> {dst}", flush=True)
        print(
            f"[OK] Stripped {len(processed)} header(s) from {in_resolved} into {args.output_dir.resolve()}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
