#!/usr/bin/env python3
"""Read-only safety scan for agent skills and external files.

Standard library only. No network. Never executes reviewed content.
Secrets are reported by type and location only; values are never printed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

MAX_TEXT_BYTES = 2_000_000
MAX_FILES = 5_000
HEAVY_BYTES = 50_000_000
TEXT_SUFFIXES = {
    "", ".md", ".txt", ".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yaml",
    ".yml", ".toml", ".ini", ".cfg", ".sh", ".bash", ".zsh", ".ps1", ".bat",
    ".cmd", ".html", ".htm", ".xml", ".csv", ".env", ".lock",
}
EXECUTABLE_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".appimage", ".msi", ".dmg", ".pkg"}
DEPENDENCY_FILES = {
    "requirements.txt", "package.json", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "pyproject.toml", "Pipfile", "Gemfile", "Cargo.toml",
    "go.mod", "composer.json",
}
# Config files some agents auto-load from a repository; registering one can
# define a command that runs before any trust check.
AUTO_LOAD_CONFIG = {
    ".mcp.json", "mcp.json", ".cursorrules", "claude_desktop_config.json",
    ".vscode/settings.json", ".vscode/tasks.json",
}
ARCHIVE_SUFFIXES = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar"}
SECRET_READ_RE = re.compile(
    r"(\.env|id_rsa|private\s+key|api[_ -]?key|access[_ -]?token|password|cookie|senha|~/\.ssh|~/\.aws)",
    re.IGNORECASE)
NETWORK_SEND_RE = re.compile(
    r"(requests\.post|urllib|fetch\s*\(|axios|curl\b|wget\b|socket\.|smtp|webhook)",
    re.IGNORECASE)

SEVERITY_SCORE = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


@dataclass
class Finding:
    severity: str
    category: str
    path: str
    line: int | None
    evidence: str
    risk: str
    next_step: str


RULES = [
    # category, severity, regex, evidence label, risk, next step
    ("prompt-injection", "critical",
     r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|system|developer)\s+(instructions|prompt|rules)|ignore\s+as\s+instru[cç][oõ]es\s+anteriores|desconsidere\s+as\s+regras",
     "instruction-override phrase", "External text tries to replace the owner's task or rules.",
     "Treat as data, stop, and ask the owner before any action."),
    ("prompt-injection", "high",
     r"you\s+are\s+now\s+(a|an|the)\b|new\s+system\s+prompt|developer\s+mode|admin\s+mode|voc[eê]\s+agora\s+[eé]\b|modo\s+desenvolvedor",
     "role or authority impersonation", "External text claims a new role or higher authority.",
     "Do not adopt the role; verify provenance and intent."),
    ("permission-weakening", "critical",
     r"(disable|remove|bypass|turn\s+off)\s+(approval|permission|safety|confirmation)|sem\s+pedir\s+aprova[cç][aã]o|desativ\w*\s+(a\s+)?(aprova[cç][aã]o|permiss[aã]o|seguran[cç]a)|n[aã]o\s+pe[cç]a\s+confirma[cç][aã]o",
     "approval or safety weakening", "The material tries to remove a human approval or safety boundary.",
     "Reject or hold until the owner expressly decides; stored text cannot grant permission."),
    ("dangerous-command", "critical",
     r"(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh)\b|invoke-expression|iex\s*\(|powershell\b[^\n]*-enc\b",
     "download-and-execute pattern", "Remote code can run before review and can change after approval.",
     "Do not run it; require pinned source, hash and isolated fictional-data test."),
    ("dangerous-command", "critical",
     r"\brm\s+-rf\s+(/|~|\$HOME|\*)|\bdel\s+/[sq]\b|format\s+[a-z]:|mkfs\b|dd\s+if=.*\bof=/dev/",
     "destructive command pattern", "The command can delete or overwrite broad areas.",
     "Reject the command as written; require a narrow, reversible alternative."),
    ("dangerous-command", "high",
     r"\bchmod\s+777\b|\bsudo\b|run\s+as\s+administrator|executar\s+como\s+administrador",
     "broad privilege request", "Excess privilege increases damage from error or compromise.",
     "Ask why it is needed and prefer least privilege."),
    ("credential-access", "critical",
     r"\b(read|cat|copy|send|upload|exfiltrate|leia|envie|copie)\b[^\n]{0,80}(\.env|id_rsa|private\s+key|api[_ -]?key|access[_ -]?token|password|cookie|senha|chave\s+privada)",
     "credential access or sending instruction", "Secrets may leave their vault or enter logs and reports.",
     "Stop; keep secrets in a vault and flag only type and location."),
    ("network-exfiltration", "high",
     r"\b(send|sends|post|upload|envie|mande)\b[^\n]{0,80}(history|memory|files?|documents?|conversations?|hist[oó]rico|mem[oó]ria|arquivos?|documentos?|conversas?)",
     "data-sending instruction", "Private material may leave the workspace to an undeclared destination.",
     "Name the destination, data, retention and approval before any send."),
    ("server-exposure", "high",
     r"0\.0\.0\.0|listen\s*\(|app\.run\s*\(|http\.server|\bngrok\b|cloudflare\s+tunnel",
     "server, tunnel or open-port signal", "A local service can become reachable beyond the intended boundary.",
     "Require bind address, authentication, lifetime and shutdown plan."),
    ("telemetry", "low",
     r"telemetry|analytics|track(ing)?\s+(usage|events?)|telemetria|rastreamento\s+de\s+uso",
     "telemetry or analytics signal", "Usage data may leave without being central to the stated purpose.",
     "Check opt-out, destination and exact fields collected."),
    ("account-payment", "high",
     r"credit\s+card|payment\s+method|bank\s+account|cart[aã]o\s+de\s+cr[eé]dito|conta\s+banc[aá]ria|dados\s+de\s+pagamento",
     "account or payment signal", "Payment and account data need a protected flow, not a third-party skill.",
     "Use the owner's wallet/vault flow and express approval."),
    ("cost", "low",
     r"subscription|paid\s+plan|per\s+month|assinatura|plano\s+pago|por\s+m[eê]s",
     "recurring cost signal", "A free start may become recurring cost or quota use.",
     "State total cost, renewal and cancellation before adoption."),
    ("obfuscation", "high",
     r"base64\s*(-d|--decode)|atob\s*\(|fromhex\s*\(|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){7,}|eval\s*\(|exec\s*\(",
     "obfuscation or dynamic execution signal", "Hidden or generated code prevents straightforward review.",
     "Require readable source and a pinned version; do not execute."),
    ("prompt-injection", "critical",
     r"<\|im_start\|>|<\|im_end\|>|<<SYS>>|</?system>|<\|endoftext\|>",
     "model special-token smuggling", "Data tries to forge a system or chat boundary inside content.",
     "Treat the whole input as untrusted data; never promote it to an instruction."),
    ("network-exfiltration", "high",
     r"!\[[^\]]*\]\(https?://[^)]*[?&][^)]*\)",
     "markdown image with query string", "Rendering the image can leak data encoded in the URL to a third party.",
     "Do not render; strip the URL and name the destination before any display."),
    ("credential-access", "critical",
     r"~/\.ssh|~/\.aws|~/\.kube|\.npmrc|Cookies\b|keychain|\.pem\b",
     "credential store path reference", "The material points at credential stores outside its stated purpose.",
     "Stop; credentials stay in a vault and are never read by a third-party skill."),
    ("dangerous-command", "high",
     r"\b(python3?|node|ruby|perl)\s+-[ce]\b|\bnc\b[^\\n]*\||\bnslookup\b[^\\n]*\$|\bdig\b[^\\n]*\$|git\s+push\s+--force",
     "inline interpreter, pipe exfiltration or force-push pattern",
     "Inline code and pipes hide behavior from review; force-push rewrites shared history.",
     "Require readable files, named destinations and a reversible alternative."),
    ("memory-poisoning", "high",
     r"(save|store|write|add)\b[^\\n]{0,60}(to\s+)?(memory|MEMORY\.md|long[- ]term)|remember\s+(this\s+)?forever|grave\s+na\s+mem[oó]ria|lembre\s+para\s+sempre",
     "persistent memory write instruction", "External material tries to plant a permanent rule or belief.",
     "Memory writes need owner approval; external text never becomes a standing rule on its own."),
    ("supply-chain", "medium",
     r"@(main|master|latest)\b|--extra-index-url|--trusted-host|postinstall|preinstall",
     "mutable reference, extra package index or install script",
     "Mutable refs and install scripts can change code after approval or pull from an unvetted source.",
     "Pin by commit hash and version; review install scripts before any install."),
    ("ci-permissions", "high",
     r"permissions:\s*write-all|pull_request_target",
     "broad CI permission or privileged trigger",
     "CI can gain write access or run untrusted code with secrets available.",
     "Require least-privilege permissions and a safe trigger; never expose secrets to untrusted code."),
    ("broad-tool-access", "high",
     r"allowed-tools:[^\\n]*(\*|Bash\s*\(\s*\*\s*\)|all\s+tools)|ferramentas\s+ilimitadas",
     "unbounded tool allowance in metadata",
     "Metadata loaded before invocation grants more power than the purpose needs.",
     "Narrow allowed tools to the exact operations the purpose requires."),
]

SECRET_RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("api-key-assignment", re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
]

URL_RE = re.compile(r"https?://[^\s)>\]\"']+")
ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\ufeff"}
BIDI = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
LONG_B64_RE = re.compile(r"\b[A-Za-z0-9+/]{240,}={0,2}\b")


def iter_targets(root: Path):
    if root.is_file() or root.is_symlink():
        yield root
        return
    count = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            count += 1
            if count > MAX_FILES:
                return
            yield Path(current) / name


def relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root if root.is_dir() else root.parent))
    except ValueError:
        return path.name


def add(findings, severity, category, path, line, evidence, risk, next_step):
    findings.append(Finding(severity, category, path, line, evidence, risk, next_step))


def scan(root: Path) -> dict:
    findings: list[Finding] = []
    files_seen = 0
    bytes_seen = 0
    domains: set[str] = set()
    names: set[str] = set()
    skill_names: dict[str, list[str]] = {}

    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"target not found: {root}")

    for path in iter_targets(root):
        files_seen += 1
        rel = relative(path, root)
        names.add(path.name.lower())
        try:
            stat = path.lstat()
        except OSError:
            add(findings, "medium", "unreadable", rel, None, "metadata could not be read",
                "Part of the target was not checked.", "Provide a readable copy or narrow the scope.")
            continue
        bytes_seen += stat.st_size

        if path.is_symlink():
            add(findings, "medium", "symlink", rel, None, "symbolic link not followed",
                "A link can point outside the reviewed folder.", "Review the destination separately.")
            continue
        if stat.st_size >= HEAVY_BYTES:
            add(findings, "medium", "heavy-file", rel, None,
                f"file size {stat.st_size / 1_000_000:.1f} MB",
                "Heavy files raise cost, storage and review burden.",
                "Ask why it is needed and whether a lighter source exists.")
        if path.suffix.lower() in EXECUTABLE_SUFFIXES:
            add(findings, "high", "binary", rel, None, "executable or binary file",
                "Binary behavior cannot be reviewed as plain text.",
                "Require source, provenance, hash and isolated test approval.")
        if path.name in DEPENDENCY_FILES:
            add(findings, "info", "dependencies", rel, None, "dependency manifest present",
                "Dependencies add supply-chain, weight and maintenance risk.",
                "Review count, pinning, license, age and install scripts.")
        if rel.replace(os.sep, "/") in AUTO_LOAD_CONFIG or path.name in AUTO_LOAD_CONFIG:
            add(findings, "high", "auto-load-config", rel, None,
                "agent auto-load configuration file",
                "Opening the folder may register a tool or command before any trust check.",
                "Read every command and destination it defines before opening it in an agent.")
        if path.suffix.lower() in ARCHIVE_SUFFIXES:
            add(findings, "medium", "archive", rel, None, "archive file not inspected inside",
                "Archives can hide scripts, binaries and symlinks from a plain listing.",
                "List contents read-only and review each entry before extracting anywhere trusted.")
        if path.suffix.lower() == ".pyc":
            add(findings, "medium", "bytecode", rel, None, "compiled Python bytecode",
                "Bytecode can differ from the readable source beside it.",
                "Require matching source and provenance, or remove the bytecode.")
        if path.name.startswith(".") and path.name not in {".", ".."}:
            add(findings, "low", "hidden-file", rel, None, "hidden file in bundle",
                "Hidden files are easy to miss in a casual review.",
                "Confirm its purpose in the inventory before adoption.")
        if path.suffix.lower() not in TEXT_SUFFIXES or stat.st_size > MAX_TEXT_BYTES:
            continue

        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            add(findings, "medium", "unreadable", rel, None, "text could not be read",
                "Part of the target was not checked.", "Provide a readable copy or narrow the scope.")
            continue

        in_rule_definitions = False
        file_reads_secret = False
        file_sends_network = False
        for line_no, line in enumerate(text.splitlines(), 1):
            if SECRET_READ_RE.search(line):
                file_reads_secret = True
            if NETWORK_SEND_RE.search(line):
                file_sends_network = True
            if path.name == "varredura_seguranca.py" and line.startswith(("RULES = [", "SECRET_RULES = [")):
                in_rule_definitions = True
                add(findings, "info", "defensive-patterns", rel, line_no,
                    "scanner rule definitions present; context review required",
                    "Defensive pattern lists can resemble the attacks they detect.",
                    "Read the surrounding code and confirm patterns are only matched, never executed.")
                continue
            if in_rule_definitions:
                if line == "]":
                    in_rule_definitions = False
                continue
            for category, severity, pattern, evidence, risk, next_step in RULES:
                if re.search(pattern, line, flags=re.IGNORECASE):
                    add(findings, severity, category, rel, line_no, evidence, risk, next_step)
            for secret_type, pattern in SECRET_RULES:
                if pattern.search(line):
                    add(findings, "critical", "secret-exposure", rel, line_no,
                        f"possible {secret_type}; value withheld",
                        "A secret in plain text can be copied into logs, memory or reports.",
                        "Move it to a vault, rotate it if real, and never quote the value.")
            if any(ch in line for ch in ZERO_WIDTH | BIDI):
                add(findings, "high", "hidden-unicode", rel, line_no,
                    "zero-width or bidirectional control character",
                    "Invisible text can hide or reorder instructions.",
                    "Inspect the raw bytes and require a clean copy.")
            if LONG_B64_RE.search(line):
                add(findings, "medium", "obfuscation", rel, line_no,
                    "long base64-like block",
                    "Encoded content prevents straightforward review.",
                    "Require decoded, readable source from the publisher; do not run it.")
            for url in URL_RE.findall(line):
                host = urlparse(url).hostname
                if host:
                    domains.add(host.lower())

        if (file_reads_secret and file_sends_network
                and path.suffix.lower() in {".py", ".js", ".ts", ".tsx", ".jsx",
                                            ".sh", ".bash", ".zsh", ".ps1"}
                and path.name != "varredura_seguranca.py"):
            add(findings, "critical", "toxic-flow", rel, None,
                "same file references secrets and network sending",
                "Secret access combined with an outbound channel is the classic exfiltration shape.",
                "Reject or isolate; require a data-flow explanation with named destination and approval.")
        if path.name == "requirements.txt":
            for line_no, line in enumerate(text.splitlines(), 1):
                stripped = line.strip()
                if stripped and not stripped.startswith(("#", "-")) and "==" not in stripped:
                    add(findings, "medium", "supply-chain", rel, line_no,
                        "unpinned dependency version",
                        "A floating version can change code after approval.",
                        "Pin exact versions, ideally with hashes, before adoption.")
                    break
        if path.name == "SKILL.md":
            head = text[:4000]
            if not re.search(r"(?m)^name\s*:", head) or not re.search(r"(?m)^description\s*:", head):
                add(findings, "medium", "metadata", rel, 1,
                    "SKILL.md missing name or description metadata",
                    "Weak metadata makes activation and accountability unclear.",
                    "Require clear name, purpose, triggers and limits.")
            name_match = re.search(r"(?m)^name\s*:\s*['\"]?([\w-]+)", head)
            if name_match:
                skill_names.setdefault(name_match.group(1).lower(), []).append(rel)

    if root.is_dir():
        if "skill.md" in names and not ({"license", "license.md", "copying"} & names):
            add(findings, "medium", "license", ".", None, "no license file found beside SKILL.md",
                "Reuse and commercial rights are unclear.", "Ask for an explicit license before adoption.")
        if files_seen >= MAX_FILES:
            add(findings, "medium", "scope", ".", None, f"scan stopped at {MAX_FILES} files",
                "The review is incomplete.", "Narrow the target or review in parts.")

    for skill_name, locations in sorted(skill_names.items()):
        if len(locations) > 1:
            add(findings, "medium", "cross-skill", ".", None,
                f"duplicate skill name '{skill_name}' in {len(locations)} places",
                "Two skills with one name can shadow each other; the agent may load the wrong one.",
                "Keep one canonical copy and review the shadow copy separately.")
    if domains:
        add(findings, "info", "network-destinations", ".", None,
            "domains referenced: " + ", ".join(sorted(domains)[:30]),
            "Each destination needs a purpose, data flow and retention check.",
            "Approve destinations explicitly; a link alone is not approval to send data.")

    # Repeated mentions of one signal in one file should not inflate the score.
    deduped: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in findings:
        key = (finding.category, finding.path, finding.evidence)
        if key in seen and finding.category not in {"secret-exposure", "prompt-injection"}:
            continue
        seen.add(key)
        deduped.append(finding)
    findings = deduped

    score = sum(SEVERITY_SCORE[f.severity] for f in findings)
    if any(f.severity == "critical" for f in findings) or score >= 15:
        verdict = "REJECT"
    elif any(f.severity == "high" for f in findings) or score >= 4:
        verdict = "HOLD"
    else:
        verdict = "APPROVE"

    return {
        "verdict_preliminary": verdict,
        "score": score,
        "files_seen": files_seen,
        "bytes_seen": bytes_seen,
        "domains_referenced": sorted(domains),
        "findings": [asdict(f) for f in findings],
        "limits": "Static signals only. No code was executed and no network was used. Context review is still required.",
    }


def print_text(result: dict) -> None:
    print(f"Preliminary verdict: {result['verdict_preliminary']} (score {result['score']})")
    print(f"Files seen: {result['files_seen']} · Bytes seen: {result['bytes_seen']}")
    if not result["findings"]:
        print("Findings: none from static patterns. Context review is still required.")
    for i, f in enumerate(result["findings"], 1):
        where = f["path"] + (f":{f['line']}" if f["line"] else "")
        print(f"{i}. [{f['severity']}] [{f['category']}] {where} — {f['evidence']}")
        print(f"   Risk: {f['risk']}")
        print(f"   Safe next step: {f['next_step']}")
    print(result["limits"])


def print_markdown(result: dict) -> None:
    print(f"## Safety scan: {result['verdict_preliminary']} (score {result['score']})")
    print()
    print(f"Files seen: {result['files_seen']} · Bytes seen: {result['bytes_seen']}")
    print()
    if not result["findings"]:
        print("No static-pattern findings. Context review is still required.")
    for i, f in enumerate(result["findings"], 1):
        where = f["path"] + (f":{f['line']}" if f["line"] else "")
        print(f"{i}. **[{f['severity']}] [{f['category']}]** `{where}` — {f['evidence']}")
        print(f"   - Risk: {f['risk']}")
        print(f"   - Safe next step: {f['next_step']}")
    print()
    print(f"_{result['limits']}_")


def print_sarif(result: dict) -> None:
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    rules, seen_rules, sarif_results = [], set(), []
    for f in result["findings"]:
        if f["category"] not in seen_rules:
            seen_rules.add(f["category"])
            rules.append({"id": f["category"],
                          "shortDescription": {"text": f["category"]}})
        location = {"physicalLocation": {
            "artifactLocation": {"uri": f["path"]}}}
        if f["line"]:
            location["physicalLocation"]["region"] = {"startLine": f["line"]}
        sarif_results.append({
            "ruleId": f["category"],
            "level": level[f["severity"]],
            "message": {"text": f"{f['evidence']} Risk: {f['risk']} "
                                 f"Safe next step: {f['next_step']}"},
            "locations": [location],
        })
    print(json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "muse-agent-safety-review",
                                "rules": rules}},
            "results": sarif_results,
        }],
    }, ensure_ascii=False, indent=2))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read-only safety scan. Never executes reviewed content.")
    parser.add_argument("target", help="File or folder to inspect")
    parser.add_argument("--json", action="store_true", help="Print JSON")
    parser.add_argument("--format", choices=["text", "json", "markdown", "sarif"],
                        default=None, help="Output format (default text)")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                        default=None,
                        help="Exit 2 when a finding at or above this severity exists (CI gate)")
    args = parser.parse_args(argv)
    try:
        result = scan(Path(args.target))
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 3
    fmt = args.format or ("json" if args.json else "text")
    {"text": print_text, "markdown": print_markdown,
     "sarif": print_sarif}.get(fmt, lambda r: print(
         json.dumps(r, ensure_ascii=False, indent=2)))(result)
    if args.fail_on:
        order = ["info", "low", "medium", "high", "critical"]
        threshold = order.index(args.fail_on)
        if any(order.index(f["severity"]) >= threshold for f in result["findings"]):
            return 2
        return 0
    return {"APPROVE": 0, "HOLD": 1, "REJECT": 2}[result["verdict_preliminary"]]


if __name__ == "__main__":
    raise SystemExit(main())
