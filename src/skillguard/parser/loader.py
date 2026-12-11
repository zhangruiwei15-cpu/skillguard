from __future__ import annotations

import re
from pathlib import Path

import yaml

from skillguard.models.skill import SkillAsset, SkillFrontmatter, SkillPackage

IGNORED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "fixtures",
}

IGNORED_FILENAMES = {
    "skillguard.eval.yaml",
    "skillguard.eval.yml",
}

TEXT_EXTENSIONS = {
    ".md",
    ".txt",
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".bat",
    ".cmd",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".sql",
    ".rb",
    ".go",
    ".rs",
}

MAX_ASSET_BYTES = 1_048_576  # 1 MiB text inspection cap

_FRONTMATTER_RE = re.compile(r"\A(?:\ufeff)?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_CJK_RE = re.compile(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]")


def estimate_tokens(text: str, use_tiktoken: bool = False) -> int:
    """Estimate LLM token count offline in O(N) without network I/O.

    Uses a CJK-aware heuristic by default to guarantee deterministic, zero-network
    static audits in air-gapped CI environments. Pass ``use_tiktoken=True`` to use
    tiktoken when its vocabulary cache is available locally.
    """
    if not text:
        return 0
    if use_tiktoken:
        try:
            import tiktoken  # type: ignore[import-not-found]

            enc = tiktoken.get_encoding("cl100k_base")
            return len(enc.encode(text))
        except Exception:
            pass
    cjk_chars = len(_CJK_RE.findall(text))
    non_cjk_chars = max(0, len(text) - cjk_chars)
    return max(1, int(cjk_chars / 1.4 + non_cjk_chars / 3.8))


def parse_frontmatter(raw_text: str) -> tuple[SkillFrontmatter, str]:
    """Extract YAML frontmatter and Markdown body from SKILL.md content."""
    match = _FRONTMATTER_RE.match(raw_text)
    if not match:
        return SkillFrontmatter(has_frontmatter=False), raw_text

    yaml_block = match.group(1)
    body = raw_text[match.end() :]
    try:
        data = yaml.safe_load(yaml_block)
        if data is None:
            data = {}
        if not isinstance(data, dict):
            return (
                SkillFrontmatter(
                    has_frontmatter=True,
                    parse_error=f"Frontmatter must be a YAML mapping, got {type(data).__name__}",
                ),
                body,
            )
        name = data.get("name")
        description = data.get("description")
        return (
            SkillFrontmatter(
                name=str(name).strip() if name is not None else None,
                description=str(description).strip() if description is not None else None,
                raw=data,
                has_frontmatter=True,
            ),
            body,
        )
    except yaml.YAMLError as exc:
        return (
            SkillFrontmatter(
                has_frontmatter=True,
                parse_error=f"Invalid YAML frontmatter: {exc}",
            ),
            body,
        )


def load_skill(skill_md_path: Path) -> SkillPackage:
    """Load a SkillPackage given the path to its SKILL.md file (or containing directory)."""
    path = skill_md_path.resolve()
    if path.is_dir():
        candidate = path / "SKILL.md"
        if not candidate.is_file():
            raise FileNotFoundError(f"No SKILL.md found in directory: {path}")
        path = candidate

    root_dir = path.parent
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    frontmatter, body_text = parse_frontmatter(raw_text)
    skill_name = frontmatter.name or root_dir.name

    assets: list[SkillAsset] = []
    for item in sorted(root_dir.rglob("*")):
        if item == path or item.is_dir():
            continue
        if item.name.lower() in IGNORED_FILENAMES or item.name.lower().endswith(".eval.yaml"):
            continue
        if any(part in IGNORED_DIRS for part in item.relative_to(root_dir).parts):
            continue

        rel = item.relative_to(root_dir).as_posix()
        ext = item.suffix.lower()
        try:
            size = item.stat().st_size
        except OSError:
            continue

        content: str | None = None
        is_binary = ext not in TEXT_EXTENSIONS
        if not is_binary and size <= MAX_ASSET_BYTES:
            try:
                raw_bytes = item.read_bytes()
                if b"\x00" in raw_bytes[:4096]:
                    is_binary = True
                else:
                    content = raw_bytes.decode("utf-8", errors="replace")
            except OSError:
                is_binary = True

        assets.append(
            SkillAsset(
                relative_path=rel,
                absolute_path=item,
                extension=ext,
                size_bytes=size,
                content=content,
                is_binary=is_binary,
            )
        )

    return SkillPackage(
        name=skill_name,
        root_dir=root_dir,
        skill_md_path=path,
        raw_text=raw_text,
        body_text=body_text,
        frontmatter=frontmatter,
        estimated_tokens=estimate_tokens(raw_text),
        assets=assets,
    )


def discover_skills(target: Path) -> list[SkillPackage]:
    """Discover one or more SKILL.md packages under a file or directory."""
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {resolved}")

    if resolved.is_file():
        return [load_skill(resolved)]

    if (resolved / "SKILL.md").is_file():
        return [load_skill(resolved / "SKILL.md")]

    skill_files: list[Path] = []
    for candidate in sorted(resolved.rglob("SKILL.md")):
        rel_parts = candidate.relative_to(resolved).parts
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        skill_files.append(candidate)

    return [load_skill(sf) for sf in skill_files]
