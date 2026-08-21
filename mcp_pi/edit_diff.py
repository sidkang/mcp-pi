"""Pi edit-diff matching: independent patches, fuzzy fallback, overlap checks.

Ported from packages/agent/src/harness/tools/edit-diff.ts. Error strings are
kept identical so the MCP tool matches Pi's caller-visible contract.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import NamedTuple


class EditApplyError(ValueError):
    """Caller-visible edit failure (mapped to ToolError by the tool wrapper)."""


_SMART_SINGLE = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201A": "'",
        "\u201B": "'",
    }
)
_SMART_DOUBLE = str.maketrans(
    {
        "\u201C": '"',
        "\u201D": '"',
        "\u201E": '"',
        "\u201F": '"',
    }
)
_DASHES = re.compile(r"[\u2010\u2011\u2012\u2013\u2014\u2015\u2212]")
_SPECIAL_SPACES = re.compile(r"[\u00A0\u2002-\u200A\u202F\u205F\u3000]")
_LINES_WITH_ENDINGS = re.compile(r"[^\n]*\n|[^\n]+")


def normalize_to_lf(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def normalize_for_fuzzy_match(text: str) -> str:
    """NFKC, trimEnd per line, smart quotes, dashes, and special spaces → ASCII."""
    text = unicodedata.normalize("NFKC", text)
    text = "\n".join(line.rstrip() for line in text.split("\n"))
    text = text.translate(_SMART_SINGLE).translate(_SMART_DOUBLE)
    text = _DASHES.sub("-", text)
    return _SPECIAL_SPACES.sub(" ", text)


def _split_lines_with_endings(content: str) -> list[str]:
    if not content:
        return []
    return _LINES_WITH_ENDINGS.findall(content)


class _LineSpan(NamedTuple):
    start: int
    end: int


class _TextReplacement(NamedTuple):
    match_index: int
    match_length: int
    new_text: str


@dataclass
class _MatchedEdit:
    edit_index: int
    match_index: int
    match_length: int
    new_text: str


def _get_line_spans(content: str) -> list[_LineSpan]:
    offset = 0
    spans: list[_LineSpan] = []
    for line in _split_lines_with_endings(content):
        spans.append(_LineSpan(offset, offset + len(line)))
        offset += len(line)
    return spans


def _get_replacement_line_range(
    lines: list[_LineSpan], replacement: _TextReplacement
) -> tuple[int, int]:
    replacement_start = replacement.match_index
    replacement_end = replacement.match_index + replacement.match_length
    start_line = -1
    for index, line in enumerate(lines):
        if replacement_start >= line.start and replacement_start < line.end:
            start_line = index
            break
    if start_line < 0:
        raise EditApplyError("Replacement range is outside the base content.")
    end_line = start_line
    while end_line < len(lines) and lines[end_line].end < replacement_end:
        end_line += 1
    if end_line >= len(lines):
        raise EditApplyError("Replacement range is outside the base content.")
    return start_line, end_line + 1


def _apply_replacements(content: str, replacements: list[_TextReplacement], offset: int = 0) -> str:
    result = content
    for replacement in reversed(replacements):
        match_index = replacement.match_index - offset
        result = (
            result[:match_index]
            + replacement.new_text
            + result[match_index + replacement.match_length :]
        )
    return result


@dataclass
class _ReplacementGroup:
    start_line: int
    end_line: int
    replacements: list[_TextReplacement]


def apply_replacements_preserving_unchanged_lines(
    original_content: str,
    base_content: str,
    replacements: list[_TextReplacement],
) -> str:
    original_lines = _split_lines_with_endings(original_content)
    base_lines = _get_line_spans(base_content)
    if len(original_lines) != len(base_lines):
        raise EditApplyError(
            "Cannot preserve unchanged lines because the base content has a different line count."
        )
    groups: list[_ReplacementGroup] = []
    for replacement in sorted(replacements, key=lambda item: item.match_index):
        start_line, end_line = _get_replacement_line_range(base_lines, replacement)
        if groups and start_line < groups[-1].end_line:
            current = groups[-1]
            current.end_line = max(current.end_line, end_line)
            current.replacements.append(replacement)
            continue
        groups.append(
            _ReplacementGroup(start_line=start_line, end_line=end_line, replacements=[replacement])
        )
    original_line_index = 0
    result = ""
    for group in groups:
        result += "".join(original_lines[original_line_index : group.start_line])
        group_start = base_lines[group.start_line].start
        group_end = base_lines[group.end_line - 1].end
        result += _apply_replacements(
            base_content[group_start:group_end],
            group.replacements,
            group_start,
        )
        original_line_index = group.end_line
    result += "".join(original_lines[original_line_index:])
    return result


@dataclass
class _FuzzyMatch:
    found: bool
    index: int
    match_length: int
    used_fuzzy_match: bool
    content_for_replacement: str


def fuzzy_find_text(content: str, old_text: str) -> _FuzzyMatch:
    exact_index = content.find(old_text)
    if exact_index != -1:
        return _FuzzyMatch(
            found=True,
            index=exact_index,
            match_length=len(old_text),
            used_fuzzy_match=False,
            content_for_replacement=content,
        )
    fuzzy_content = normalize_for_fuzzy_match(content)
    fuzzy_old = normalize_for_fuzzy_match(old_text)
    fuzzy_index = fuzzy_content.find(fuzzy_old)
    if fuzzy_index == -1:
        return _FuzzyMatch(
            found=False,
            index=-1,
            match_length=0,
            used_fuzzy_match=False,
            content_for_replacement=content,
        )
    return _FuzzyMatch(
        found=True,
        index=fuzzy_index,
        match_length=len(fuzzy_old),
        used_fuzzy_match=True,
        content_for_replacement=fuzzy_content,
    )


def _count_occurrences(content: str, old_text: str) -> int:
    fuzzy_content = normalize_for_fuzzy_match(content)
    fuzzy_old = normalize_for_fuzzy_match(old_text)
    if not fuzzy_old:
        return 0
    return len(fuzzy_content.split(fuzzy_old)) - 1


def _not_found_error(path: str, edit_index: int, total: int) -> EditApplyError:
    if total == 1:
        return EditApplyError(
            f"Could not find the exact text in {path}. "
            "The old text must match exactly including all whitespace and newlines."
        )
    return EditApplyError(
        f"Could not find edits[{edit_index}] in {path}. "
        "The oldText must match exactly including all whitespace and newlines."
    )


def _duplicate_error(path: str, edit_index: int, total: int, occurrences: int) -> EditApplyError:
    if total == 1:
        return EditApplyError(
            f"Found {occurrences} occurrences of the text in {path}. "
            "The text must be unique. Please provide more context to make it unique."
        )
    return EditApplyError(
        f"Found {occurrences} occurrences of edits[{edit_index}] in {path}. "
        "Each oldText must be unique. Please provide more context to make it unique."
    )


def apply_edits_to_normalized_content(
    normalized_content: str,
    edits: list[tuple[str, str]],
    path: str,
) -> str:
    total = len(edits)
    normalized_edits = [(normalize_to_lf(old), normalize_to_lf(new)) for old, new in edits]
    for index, (old, _new) in enumerate(normalized_edits):
        if old == "":
            if total == 1:
                raise EditApplyError(f"oldText must not be empty in {path}.")
            raise EditApplyError(f"edits[{index}].oldText must not be empty in {path}.")

    initial_matches = [fuzzy_find_text(normalized_content, old) for old, _new in normalized_edits]
    used_fuzzy = any(match.used_fuzzy_match for match in initial_matches)
    replacement_base = (
        normalize_for_fuzzy_match(normalized_content) if used_fuzzy else normalized_content
    )

    matched: list[_MatchedEdit] = []
    for index, (old, new) in enumerate(normalized_edits):
        match = fuzzy_find_text(replacement_base, old)
        if not match.found:
            raise _not_found_error(path, index, total)
        occurrences = _count_occurrences(replacement_base, old)
        if occurrences > 1:
            raise _duplicate_error(path, index, total, occurrences)
        matched.append(
            _MatchedEdit(
                edit_index=index,
                match_index=match.index,
                match_length=match.match_length,
                new_text=new,
            )
        )

    matched.sort(key=lambda item: item.match_index)
    for previous, current in zip(matched, matched[1:]):
        if previous.match_index + previous.match_length > current.match_index:
            raise EditApplyError(
                f"edits[{previous.edit_index}] and edits[{current.edit_index}] overlap in {path}. "
                "Merge them into one edit or target disjoint regions."
            )

    replacements = [
        _TextReplacement(item.match_index, item.match_length, item.new_text) for item in matched
    ]
    if used_fuzzy:
        new_content = apply_replacements_preserving_unchanged_lines(
            normalized_content, replacement_base, replacements
        )
    else:
        new_content = _apply_replacements(replacement_base, replacements)

    if new_content == normalized_content:
        if total == 1:
            raise EditApplyError(
                f"No changes made to {path}. The replacement produced identical content. "
                "This might indicate an issue with special characters or the text not existing as expected."
            )
        raise EditApplyError(f"No changes made to {path}. The replacements produced identical content.")
    return new_content
