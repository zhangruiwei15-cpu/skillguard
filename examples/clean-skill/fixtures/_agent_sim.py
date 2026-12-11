"""Offline fixture simulator for `skillguard eval` demonstrations."""

from pathlib import Path

out = Path("docs/api.md")
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text("# API Reference\n\n- `greet(name: str) -> str`\n", encoding="utf-8")
print("Generated docs/api.md")
