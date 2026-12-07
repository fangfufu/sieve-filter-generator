"""RFC 5228 Sieve script lexer and recursive-descent parser."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import cast

from sieve_filter_generator.sieve.ast import (
    RELATIONAL_OPS,
    AddFlagAction,
    AddressPart,
    AddressTest,
    AllOfTest,
    AnyOfTest,
    BodyTest,
    BodyTransform,
    DiscardAction,
    EnvelopeTest,
    ExistsTest,
    FalseTest,
    FileIntoAction,
    HeaderTest,
    KeepAction,
    MatchType,
    NotTest,
    RelationalOp,
    SetFlagAction,
    SieveAction,
    SieveRule,
    SieveScript,
    SieveTest,
    SizeTest,
    StopAction,
    TrueTest,
)


class SieveParseError(ValueError):
    """Raised when a Sieve script fails lexical or syntax analysis."""


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str
    value: str
    pos: int


_SIZE_SUFFIXES = {"K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024}
_RULE_COMMENT_RE = re.compile(r"^#\s*rule:\[(.*?)\]\s*$")


def _tokenise(text: str) -> tuple[list[_Token], dict[int, str]]:
    tokens: list[_Token] = []
    rule_comments: dict[int, str] = {}
    pos = 0
    length = len(text)

    while pos < length:
        ch = text[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "#":
            end = text.find("\n", pos)
            if end == -1:
                end = length
            comment_line = text[pos:end].strip()
            match = _RULE_COMMENT_RE.match(comment_line)
            if match:
                rule_comments[len(tokens)] = match.group(1)
            pos = end + 1
            continue
        if text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end == -1:
                raise SieveParseError(f"Unterminated block comment at {pos}")
            pos = end + 2
            continue
        if ch in "{}()[],;":
            tokens.append(_Token(ch, ch, pos))
            pos += 1
            continue
        if ch == '"':
            pos += 1
            chars: list[str] = []
            closed = False
            while pos < length:
                cur = text[pos]
                if cur == "\\":
                    pos += 1
                    if pos >= length:
                        raise SieveParseError("Dangling escape in string")
                    chars.append(text[pos])
                    pos += 1
                elif cur == '"':
                    pos += 1
                    closed = True
                    break
                else:
                    chars.append(cur)
                    pos += 1
            if not closed:
                raise SieveParseError("Unterminated quoted string")
            tokens.append(_Token("STRING", "".join(chars), pos))
            continue
        if ch == ":":
            start = pos
            pos += 1
            while pos < length and (text[pos].isalnum() or text[pos] in "_-"):
                pos += 1
            if pos == start + 1:
                raise SieveParseError(f"Empty tag at {start}")
            tokens.append(_Token("TAG", text[start:pos].lower(), start))
            continue
        if text.startswith("text:", pos):
            after = pos + 5
            if after < length and text[after] in " \t\r\n#":
                nl = text.find("\n", after)
                if nl == -1:
                    raise SieveParseError("Unterminated text: header")
                pos = nl + 1
                lines: list[str] = []
                found_dot = False
                while pos < length:
                    next_nl = text.find("\n", pos)
                    if next_nl == -1:
                        line = text[pos:]
                        pos = length
                    else:
                        line = text[pos:next_nl]
                        pos = next_nl + 1
                    stripped = line.rstrip("\r")
                    if stripped == ".":
                        found_dot = True
                        break
                    if stripped.startswith(".."):
                        stripped = stripped[1:]
                    lines.append(stripped)
                if not found_dot:
                    raise SieveParseError("Unterminated text: literal")
                tokens.append(_Token("STRING", "\n".join(lines), pos))
                continue
        if ch.isdigit():
            start = pos
            while pos < length and text[pos].isdigit():
                pos += 1
            if pos < length and text[pos].upper() in _SIZE_SUFFIXES:
                pos += 1
            tokens.append(_Token("NUMBER", text[start:pos], start))
            continue
        if ch.isalpha() or ch == "_":
            start = pos
            while pos < length and (text[pos].isalnum() or text[pos] == "_"):
                pos += 1
            tokens.append(_Token("IDENT", text[start:pos].lower(), start))
            continue
        raise SieveParseError(f"Unexpected character {ch!r} at {pos}")

    return tokens, rule_comments


class _Parser:
    def __init__(
        self,
        tokens: list[_Token],
        rule_comments: dict[int, str],
    ) -> None:
        self.tokens = tokens
        self.rule_comments = rule_comments
        self.idx = 0

    def _peek(self, offset: int = 0) -> _Token | None:
        pos = self.idx + offset
        return self.tokens[pos] if pos < len(self.tokens) else None

    def _next(self) -> _Token:
        tok = self._peek()
        if tok is None:
            raise SieveParseError("Unexpected end of Sieve script")
        self.idx += 1
        return tok

    def _expect(self, kind: str) -> _Token:
        tok = self._next()
        if tok.kind != kind:
            raise SieveParseError(
                f"Expected {kind}, got {tok.kind} ({tok.value!r}) at {tok.pos}"
            )
        return tok

    def _parse_string_list(self) -> tuple[str, ...]:
        tok = self._peek()
        if tok is None:
            raise SieveParseError("Expected string or string list")
        if tok.kind == "STRING":
            self._next()
            return (tok.value,)
        if tok.kind == "[":
            self._next()
            items: list[str] = []
            while True:
                item = self._expect("STRING")
                items.append(item.value)
                sep = self._next()
                if sep.kind == "]":
                    break
                if sep.kind != ",":
                    raise SieveParseError(
                        f"Expected ',' or ']', got {sep.value!r}"
                    )
            return tuple(items)
        raise SieveParseError(f"Expected string or '[', got {tok.value!r}")

    def parse_script(self) -> SieveScript:
        requires: list[str] = []
        rules: list[SieveRule] = []
        rule_counter = 0

        while (tok := self._peek()) is not None:
            rule_name = self.rule_comments.get(self.idx)
            if tok.kind == "IDENT" and tok.value == "require":
                self._next()
                requires.extend(self._parse_string_list())
                self._expect(";")
            elif tok.kind == "IDENT" and tok.value == "if":
                self._next()
                test = self._parse_test()
                actions = self._parse_block()
                rule_counter += 1
                rules.append(
                    SieveRule(
                        name=rule_name or f"Rule {rule_counter}",
                        test=test,
                        actions=actions,
                    )
                )
                # Handle optional elsif / else chains as subsequent rules.
                prior_negations: list[SieveTest] = [NotTest(test)]
                while (nxt := self._peek()) is not None and nxt.kind == "IDENT":
                    if nxt.value == "elsif":
                        self._next()
                        branch_test = self._parse_test()
                        branch_actions = self._parse_block()
                        rule_counter += 1
                        guarded = AllOfTest(
                            tuple([*prior_negations, branch_test])
                        )
                        rules.append(
                            SieveRule(
                                name=f"Rule {rule_counter}",
                                test=guarded,
                                actions=branch_actions,
                            )
                        )
                        prior_negations.append(NotTest(branch_test))
                    elif nxt.value == "else":
                        self._next()
                        else_actions = self._parse_block()
                        rule_counter += 1
                        guarded_else: SieveTest = (
                            prior_negations[0]
                            if len(prior_negations) == 1
                            else AllOfTest(tuple(prior_negations))
                        )
                        rules.append(
                            SieveRule(
                                name=f"Rule {rule_counter}",
                                test=guarded_else,
                                actions=else_actions,
                            )
                        )
                        break
                    else:
                        break
            else:
                actions = self._parse_single_action()
                rule_counter += 1
                rules.append(
                    SieveRule(
                        name=rule_name or f"Rule {rule_counter}",
                        test=TrueTest(),
                        actions=actions,
                    )
                )

        return SieveScript(
            requires=tuple(dict.fromkeys(requires)),
            rules=tuple(rules),
        )

    def _parse_block(self) -> tuple[SieveAction, ...]:
        self._expect("{")
        actions: list[SieveAction] = []
        while True:
            tok = self._peek()
            if tok is None:
                raise SieveParseError("Unterminated '{' block")
            if tok.kind == "}":
                self._next()
                break
            actions.extend(self._parse_single_action())
        return tuple(actions)

    def _parse_single_action(self) -> tuple[SieveAction, ...]:
        tok = self._expect("IDENT")
        cmd = tok.value
        if cmd == "fileinto":
            mailbox = self._expect("STRING").value
            self._expect(";")
            return (FileIntoAction(mailbox=mailbox),)
        if cmd == "addflag":
            flags = self._parse_string_list()
            self._expect(";")
            return (AddFlagAction(flags=flags),)
        if cmd == "setflag":
            flags = self._parse_string_list()
            self._expect(";")
            return (SetFlagAction(flags=flags),)
        if cmd == "discard":
            self._expect(";")
            return (DiscardAction(),)
        if cmd == "keep":
            self._expect(";")
            return (KeepAction(),)
        if cmd == "stop":
            self._expect(";")
            return (StopAction(),)
        raise SieveParseError(f"Unsupported Sieve action {cmd!r} at {tok.pos}")

    def _parse_test(self) -> SieveTest:
        tok = self._expect("IDENT")
        name = tok.value
        if name == "true":
            return TrueTest()
        if name == "false":
            return FalseTest()
        if name == "not":
            return NotTest(test=self._parse_test())
        if name in {"allof", "anyof"}:
            self._expect("(")
            children: list[SieveTest] = []
            while True:
                children.append(self._parse_test())
                sep = self._next()
                if sep.kind == ")":
                    break
                if sep.kind != ",":
                    raise SieveParseError(
                        f"Expected ',' or ')', got {sep.value!r}"
                    )
            return (
                AllOfTest(tuple(children))
                if name == "allof"
                else AnyOfTest(tuple(children))
            )
        if name == "exists":
            return ExistsTest(headers=self._parse_string_list())
        if name == "size":
            tag = self._expect("TAG").value
            if tag not in {":over", ":under"}:
                raise SieveParseError(f"Invalid size tag {tag!r}")
            num_tok = self._expect("NUMBER").value
            suffix = num_tok[-1].upper()
            if suffix in _SIZE_SUFFIXES:
                limit = int(num_tok[:-1]) * _SIZE_SUFFIXES[suffix]
            else:
                limit = int(num_tok)
            return SizeTest(over=(tag == ":over"), limit_bytes=limit)
        if name in {"header", "address", "envelope"}:
            return self._parse_header_or_address(name)
        if name == "body":
            return self._parse_body_test()
        raise SieveParseError(f"Unsupported Sieve test {name!r} at {tok.pos}")

    def _parse_header_or_address(self, kind: str) -> SieveTest:
        match_type: MatchType = "is"
        address_part: AddressPart = "all"
        comparator = "i;ascii-casemap"
        relational_op: RelationalOp | None = None

        while (tok := self._peek()) is not None and tok.kind == "TAG":
            tag = self._next().value
            if tag in {":is", ":contains", ":matches", ":regex"}:
                match_type = cast(MatchType, tag[1:])
            elif tag in {":value", ":count"}:
                match_type = cast(MatchType, tag[1:])
                op_val = self._expect("STRING").value.lower()
                if op_val not in RELATIONAL_OPS:
                    raise SieveParseError(
                        f"Invalid relational operator {op_val!r}"
                    )
                relational_op = cast(RelationalOp, op_val)
            elif tag == ":comparator":
                comparator = self._expect("STRING").value
            elif tag in {":all", ":localpart", ":domain", ":user", ":detail"}:
                if kind == "header":
                    raise SieveParseError(
                        f"Tag {tag} not valid on header test"
                    )
                address_part = cast(AddressPart, tag[1:])
            else:
                raise SieveParseError(f"Unsupported tag {tag} on {kind}")

        headers = self._parse_string_list()
        keys = self._parse_string_list()
        if kind == "header":
            return HeaderTest(
                headers=headers,
                keys=keys,
                match_type=match_type,
                comparator=comparator,
                relational_op=relational_op,
            )
        if kind == "address":
            return AddressTest(
                headers=headers,
                keys=keys,
                address_part=address_part,
                match_type=match_type,
                comparator=comparator,
                relational_op=relational_op,
            )
        return EnvelopeTest(
            headers=headers,
            keys=keys,
            address_part=address_part,
            match_type=match_type,
            comparator=comparator,
            relational_op=relational_op,
        )

    def _parse_body_test(self) -> BodyTest:
        transform: BodyTransform = "text"
        content_types: tuple[str, ...] = ()
        match_type: MatchType = "is"
        comparator = "i;ascii-casemap"
        relational_op: RelationalOp | None = None

        while (tok := self._peek()) is not None and tok.kind == "TAG":
            tag = self._next().value
            if tag in {":raw", ":text"}:
                transform = cast(BodyTransform, tag[1:])
            elif tag == ":content":
                transform = "content"
                content_types = self._parse_string_list()
            elif tag in {":is", ":contains", ":matches", ":regex"}:
                match_type = cast(MatchType, tag[1:])
            elif tag in {":value", ":count"}:
                match_type = cast(MatchType, tag[1:])
                op_val = self._expect("STRING").value.lower()
                if op_val not in RELATIONAL_OPS:
                    raise SieveParseError(
                        f"Invalid relational operator {op_val!r}"
                    )
                relational_op = cast(RelationalOp, op_val)
            elif tag == ":comparator":
                comparator = self._expect("STRING").value
            else:
                raise SieveParseError(f"Unsupported tag {tag} on body")

        keys = self._parse_string_list()
        return BodyTest(
            keys=keys,
            transform=transform,
            content_types=content_types,
            match_type=match_type,
            comparator=comparator,
            relational_op=relational_op,
        )


def parse_script(text: str) -> SieveScript:
    """Parse an RFC 5228 Sieve script string into a SieveScript AST."""
    tokens, rule_comments = _tokenise(text)
    return _Parser(tokens, rule_comments).parse_script()


def parse_test(text: str) -> SieveTest:
    """Parse a single RFC 5228 Sieve test expression into a SieveTest AST."""
    tokens, rule_comments = _tokenise(text)
    if not tokens:
        raise SieveParseError("Empty Sieve test expression")
    parser = _Parser(tokens, rule_comments)
    test = parser._parse_test()
    trailing = parser._peek()
    if trailing is not None:
        raise SieveParseError(
            f"Unexpected trailing token {trailing.value!r} at {trailing.pos}"
        )
    return test
