from __future__ import annotations

import re

_FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")

# Ranges covering standard Emoji blocks, Dingbats, Variation Selectors, Skin Tone modifiers
_EMOJI_CODEPOINT_RE = re.compile(
    r"[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0E\uFE0F\u20E3\U0001F3FB-\U0001F3FF]"
)


def compute_fenced_code_lines(markdown_text: str) -> set[int]:
    """Return 1-based line numbers that reside inside fenced code blocks (``` or ~~~)."""
    in_fence = False
    fence_char = ""
    fence_len = 0
    fenced_lines: set[int] = set()

    for idx, line in enumerate(markdown_text.splitlines(), start=1):
        match = _FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            rest = match.group(2).strip()
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fenced_lines.add(idx)
            elif marker[0] == fence_char and len(marker) >= fence_len and not rest:
                fenced_lines.add(idx)
                in_fence = False
                fence_char = ""
                fence_len = 0
            else:
                fenced_lines.add(idx)
        elif in_fence:
            fenced_lines.add(idx)

    return fenced_lines


def is_emoji_zwj(text: str, index: int) -> bool:
    """Return True if a U+200D Zero-Width Joiner at `index` legitimately joins two Emoji glyphs."""
    if index < 0 or index >= len(text) or text[index] != "\u200d":
        return False
    prev_char = text[index - 1] if index > 0 else ""
    next_char = text[index + 1] if index + 1 < len(text) else ""
    return bool(_EMOJI_CODEPOINT_RE.match(prev_char) and _EMOJI_CODEPOINT_RE.match(next_char))


def is_markdown_file(rel_path: str) -> bool:
    return rel_path.lower().endswith((".md", ".mdx", ".markdown"))


def is_executable_script(rel_path: str) -> bool:
    return rel_path.lower().endswith(
        (".py", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".ts")
    )
