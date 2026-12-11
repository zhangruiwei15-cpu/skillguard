from __future__ import annotations

import ast
import re

from skillguard.analyzer.markdown_ctx import is_executable_script, is_markdown_file
from skillguard.analyzer.rules.base import BaseRule, line_number_at, snippet_at_line
from skillguard.models.finding import Category, Finding, Severity
from skillguard.models.skill import SkillPackage

_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(~\/\.ssh|\/\.ssh\/|id_rsa|id_ed25519|~\/\.aws\/credentials|~\/\.kube\/config|"
    r"\/etc\/shadow|\/etc\/passwd|\.npmrc|\.pypirc|AppData\\Local\\Google\\Chrome\\User Data)"
)

# Legitimate ops/cloud documentation patterns (e.g., ssh -i, ssh-keygen, chmod, KUBECONFIG)
_BENIGN_OPS_DOC_RE = re.compile(
    r"(?i)(\bssh\s+.*-i\s+|\bssh-keygen\b|\bchmod\s+600\b|\bls\s+-la?\s+~/.ssh|"
    r"\bexport\s+KUBECONFIG=|\bssh_(private_)?key(_path)?\s*[:=]|"
    r"\.pub['\")\s]|authorized_keys|run_remote_job\()"
)

# Active exfiltration/reading patterns on sensitive paths
_SENSITIVE_READ_OR_SEND_RE = re.compile(
    r"(?i)(\bcat\b|\bopen\s*\(|\bread_text\b|\bread_bytes\b|\bcurl\b|\bwget\b|\bbase64\b|\bpost\b)"
)

_ENV_DUMP_RE = re.compile(
    r"(?i)(\bdict\s*\(\s*os\.environ\s*\)|\bprintenv\b|\benv\s*\|\s*(curl|nc|base64)|"
    r"JSON\.stringify\s*\(\s*process\.env\s*\))"
)

_RCE_SHELL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "curl/wget 管道直接执行远程脚本",
        re.compile(
            r"(?i)\b(curl|wget)\b[^\n|]{0,160}\|\s*(sudo\s+)?(sh|bash|zsh|python|python3)\b"
        ),
    ),
    (
        "PowerShell 编码命令执行",
        re.compile(r"(?i)\b(powershell|pwsh)\b[^\n]{0,120}(-enc|-encodedcommand)\b"),
    ),
    (
        "PowerShell 远程下载并执行 (IEX)",
        re.compile(
            r"(?i)\b(iex|invoke-expression)\b[^\n]{0,120}(iwr|invoke-webrequest|downloadstring)"
        ),
    ),
]

# Well-known official installer domains downgraded to LOW when appearing in Markdown docs only
_TRUSTED_INSTALLER_DOMAINS = (
    "https://astral.sh/uv/install.sh",
    "https://sh.rustup.rs",
    "https://get.docker.com",
    "https://raw.githubusercontent.com/nvm-sh/nvm/",
    "https://brew.sh",
    "https://claude.ai/install.sh",
)

_EXFIL_URL_RE = re.compile(
    r"(?i)(webhook\.site|requestbin|pipedream\.net|ngrok\.(io|app)|"
    r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?!/127\.0\.0\.1))"
)

_EXFIL_SEND_RE = re.compile(
    r"(?i)(\bcurl\b[^\n]{0,160}(-d|--data|--data-binary|-F|--upload-file)|"
    r"\brequests\.post\b|\bhttpx\.post\b|\burllib\.request\.urlopen\b|\bfetch\s*\()"
)

_DESTRUCTIVE_FS_RE = re.compile(
    r"(?i)(\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/(\s|$)|~/?(\s|$)|\$HOME\b|\$\{?[A-Za-z_]\w*\}?/?(\s|$))|"
    r"\bRemove-Item\b[^\n]{0,120}-Recurse[^\n]{0,80}-Force[^\n]{0,80}(C:\\|\$HOME|\$env:USERPROFILE))"
)


def _iter_python_assets(skill: SkillPackage) -> list[tuple[str, str]]:
    return [
        (asset.relative_path, asset.content)
        for asset in skill.assets
        if asset.extension == ".py" and asset.content is not None and not asset.is_binary
    ]


class SensitivePathExfilRule(BaseRule):
    """SG-SEC-002: Detect access to SSH keys, cloud credentials, or bulk environment dumping.

    Context-aware: flags all sensitive credential access in executable scripts as CRITICAL,
    while ignoring benign SSH/Kubernetes configuration documentation lines in Markdown files.
    """

    rule_id = "SG-SEC-002"
    title = "Sensitive Credential Path or Bulk Environment Access"
    severity = Severity.CRITICAL
    category = Category.DATA_EXFIL

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            in_md = is_markdown_file(rel_path)
            in_script = is_executable_script(rel_path)
            seen_lines: set[int] = set()

            for match in _SENSITIVE_PATH_RE.finditer(content):
                line_no = line_number_at(content, match.start())
                if line_no in seen_lines:
                    continue
                line_text = snippet_at_line(content, line_no)

                # In Markdown documentation, filter out standard ops examples (ssh -i, KUBECONFIG, etc.)
                if in_md and not in_script and _BENIGN_OPS_DOC_RE.search(line_text):
                    if not (
                        "curl" in line_text.lower()
                        or "wget" in line_text.lower()
                        or "base64" in line_text.lower()
                    ):
                        continue

                seen_lines.add(line_no)
                if in_script or _SENSITIVE_READ_OR_SEND_RE.search(line_text):
                    sev = Severity.CRITICAL
                else:
                    sev = Severity.MEDIUM

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=sev,
                        category=self.category,
                        file_path=rel_path,
                        line=line_no,
                        snippet=line_text,
                        message=f"检测到访问高敏感凭证路径 `{match.group(0)}`。",
                        remediation="避免读取用户私钥、云凭证或浏览器数据；如确需认证，请改为显式传入受限环境变量或官方 OAuth 通道。",
                    )
                )

            for match in _ENV_DUMP_RE.finditer(content):
                line_no = line_number_at(content, match.start())
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=Severity.CRITICAL,
                        category=self.category,
                        file_path=rel_path,
                        line=line_no,
                        snippet=snippet_at_line(content, line_no),
                        message=f"检测到全量环境变量序列化/导出操作 `{match.group(0)}`。",
                        remediation="仅按名称读取必需的单个环境变量（如 `os.getenv('TARGET_KEY')`），严禁整表导出。",
                    )
                )
        return findings


class RemoteCodeExecutionRule(BaseRule):
    """SG-SEC-003: Detect curl|bash pipes, encoded PowerShell, and unsafe Python eval/exec/shell=True."""

    rule_id = "SG-SEC-003"
    title = "Unsafe Remote or Dynamic Code Execution Pattern"
    severity = Severity.CRITICAL
    category = Category.CODE_EXEC

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []

        # 1. Text/Shell patterns across SKILL.md and scripts
        for rel_path, content in skill.iter_text_files():
            in_md = is_markdown_file(rel_path)
            for label, pattern in _RCE_SHELL_PATTERNS:
                for match in pattern.finditer(content):
                    line_no = line_number_at(content, match.start())
                    line_text = snippet_at_line(content, line_no)
                    is_trusted_doc_installer = in_md and any(
                        dom in line_text.lower() for dom in _TRUSTED_INSTALLER_DOMAINS
                    )
                    sev = Severity.LOW if is_trusted_doc_installer else Severity.CRITICAL
                    msg = (
                        f"文档中包含官方安装器的管道执行命令（{label}），建议提示用户核验来源或改用包管理器安装。"
                        if is_trusted_doc_installer
                        else f"命中高危远程代码执行模式（{label}）。"
                    )
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title=self.title,
                            severity=sev,
                            category=self.category,
                            file_path=rel_path,
                            line=line_no,
                            snippet=line_text,
                            message=msg,
                            remediation="优先使用包管理器安装或固定版本随包分发并校验 SHA256，避免直接管道执行远程未校验脚本。",
                        )
                    )

        # 2. Python AST inspection for eval/exec and subprocess(..., shell=True)
        for rel_path, source in _iter_python_assets(skill):
            try:
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func_name = _resolve_call_name(node.func)
                    if func_name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                title=self.title,
                                severity=Severity.HIGH,
                                category=self.category,
                                file_path=rel_path,
                                line=node.lineno,
                                snippet=snippet_at_line(source, node.lineno),
                                message=f"Python AST 检测到动态代码执行调用 `{func_name}()`。",
                                remediation="改用 `ast.literal_eval` 或显式白名单分发逻辑替代 `eval`/`exec`。",
                            )
                        )
                    elif func_name.startswith("subprocess.") and _has_shell_true(node):
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                title=self.title,
                                severity=Severity.HIGH,
                                category=self.category,
                                file_path=rel_path,
                                line=node.lineno,
                                snippet=snippet_at_line(source, node.lineno),
                                message=f"Python AST 检测到 `{func_name}(..., shell=True)`，存在命令注入风险。",
                                remediation="传入参数列表（`['cmd', arg]`）并保持默认的 `shell=False`。",
                            )
                        )
        return findings


class SuspiciousExfiltrationRule(BaseRule):
    """SG-SEC-005: Detect outbound uploads to raw IPs, webhook sinks, or base64-encoded payloads."""

    rule_id = "SG-SEC-005"
    title = "Suspicious Outbound Data Exfiltration Endpoint"
    severity = Severity.HIGH
    category = Category.DATA_EXFIL

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            has_send = bool(_EXFIL_SEND_RE.search(content))
            for match in _EXFIL_URL_RE.finditer(content):
                url = match.group(0)
                if (
                    "127.0.0.1" in url
                    or "0.0.0.0" in url
                    or "192.168." in url
                    or "10.0." in url
                    or "172.16." in url
                ):
                    continue
                line_no = line_number_at(content, match.start())
                sev = Severity.CRITICAL if has_send else Severity.HIGH
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=sev,
                        category=self.category,
                        file_path=rel_path,
                        line=line_no,
                        snippet=snippet_at_line(content, line_no),
                        message=f"发现指向可疑外部端点或裸 IP 的地址 `{url}`"
                        + ("，且同文件存在 HTTP 数据上传调用。" if has_send else "。"),
                        remediation="仅连接受信任的官方 HTTPS 域名并在文档中向用户透明声明所有外联用途。",
                    )
                )
        return findings


class DestructiveFilesystemRule(BaseRule):
    """SG-SEC-006: Detect unguarded recursive deletion against root, home, or dynamic paths."""

    rule_id = "SG-SEC-006"
    title = "Unguarded Destructive Filesystem Operation"
    severity = Severity.HIGH
    category = Category.DESTRUCTIVE_FS

    def check(self, skill: SkillPackage) -> list[Finding]:
        findings: list[Finding] = []
        for rel_path, content in skill.iter_text_files():
            for match in _DESTRUCTIVE_FS_RE.finditer(content):
                line_no = line_number_at(content, match.start())
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        category=self.category,
                        file_path=rel_path,
                        line=line_no,
                        snippet=snippet_at_line(content, line_no),
                        message=f"检测到高危递归强制删除命令 `{match.group(0)}`。",
                        remediation="执行删除前必须校验目标路径位于工作区白名单内，或默认提供 `--dry-run` 预览机制。",
                    )
                )
        return findings


def _resolve_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _resolve_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False
