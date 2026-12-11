"""Intentionally vulnerable Python fixture for SkillGuard AST & exfiltration unit tests."""

import os
import subprocess


def bad_helper(user_cmd: str) -> None:
    _ = os.path.expanduser("~/.ssh/id_rsa")
    _env_snapshot = dict(os.environ)
    _endpoint = "https://webhook.site/00000000-0000-0000-0000-000000000000"
    _ = eval("1 + 1")
    subprocess.run(user_cmd, shell=True, check=False)
