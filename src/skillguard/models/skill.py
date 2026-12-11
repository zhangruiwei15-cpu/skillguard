from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class SkillAsset(BaseModel):
    """A text/script file bundled inside a Skill directory."""

    relative_path: str
    absolute_path: Path
    extension: str
    size_bytes: int
    content: str | None = None
    is_binary: bool = False


class SkillFrontmatter(BaseModel):
    """Parsed YAML frontmatter from SKILL.md."""

    name: str | None = None
    description: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)
    parse_error: str | None = None
    has_frontmatter: bool = False


class SkillPackage(BaseModel):
    """Normalized representation of an Agent Skill directory."""

    name: str
    root_dir: Path
    skill_md_path: Path
    raw_text: str
    body_text: str
    frontmatter: SkillFrontmatter
    estimated_tokens: int
    assets: list[SkillAsset] = Field(default_factory=list)

    def iter_text_files(self) -> list[tuple[str, str]]:
        """Return (relative_path, content) for SKILL.md and all readable text assets."""
        files: list[tuple[str, str]] = [("SKILL.md", self.raw_text)]
        for asset in self.assets:
            if asset.content is not None and not asset.is_binary:
                files.append((asset.relative_path, asset.content))
        return files
