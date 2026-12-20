# -*- coding: utf-8 -*-
"""Check a folder from outside before you open it with a coding agent or an editor. Read-only.

Use it on an extracted archive, a freshly cloned repository, or a project someone sent you.
Some attacks need no package install: the repository ships agent or editor settings that run
a command as soon as the folder is opened (a SessionStart hook in .claude/settings.json, a VS Code
task with runOn: folderOpen, and so on). md_guard treats instruction files as data, but it cannot
stop a settings file from running a command. Run this first, and trust the folder only afterwards.

- Nothing in the checked folder is written, executed or imported. Files are read as text/JSON.
- Content found in the folder is untrusted: output shows short excerpts with control characters removed.

Exit code: 0 = nothing found / 1 = warnings / 2 = errors / 3 = could not check

    python precheck.py <folder> [--lang ja] [--html report.html] [--json-out report.json] [--json]
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

__version__ = "0.2.0"

HERE = Path(__file__).resolve().parent
MD_GUARD = HERE / "md_guard" / "md_guard.py"

MAX_FILES = 1_000_000
MAX_READ_BYTES = 2_000_000
SNIPPET_LEN = 240

SKIP_DIRS = {"node_modules", "site-packages", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
             ".pytest_cache", ".gradle", ".next", ".nuxt", "bower_components"}
CLAUDE_COMMAND_KEYS = ["hooks", "statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport",
                       "otelHeadersHelper", "fileSuggestion"]
DANGEROUS_ENV = re.compile(
    r"^(NODE_OPTIONS|NODE_PATH|PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|PATH|LD_PRELOAD|DYLD_.*|"
    r"ANTHROPIC_BASE_URL|ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|CLAUDE_CODE_.*|OPENAI_BASE_URL|"
    r"HTTPS?_PROXY|ALL_PROXY|NO_PROXY|GIT_SSH_COMMAND|GIT_ASKPASS|SSH_ASKPASS|BASH_ENV|ENV|COMSPEC)$",
    re.IGNORECASE)
INSTRUCTION_NAMES = {"claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md",
                     "skill.md", "copilot-instructions.md", ".cursorrules", ".windsurfrules", ".clinerules"}
AGENT_DIRS = {".claude", ".codex", ".gemini", ".cursor", ".windsurf", ".roo", ".continue", ".amazonq",
              ".kiro", ".junie", ".aider"}
EXEC_EXT = {".sh", ".bash", ".ps1", ".psm1", ".bat", ".cmd", ".exe", ".dll", ".py", ".js", ".mjs", ".cjs",
            ".ts", ".vbs", ".jar", ".scr", ".com", ".msi", ".lnk"}
NPM_AUTO_SCRIPTS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"}
DEVCONTAINER_KEYS = {"initializecommand", "oncreatecommand", "updatecontentcommand", "postcreatecommand",
                     "poststartcommand", "postattachcommand"}
RISKY_COMMAND = re.compile(r"(curl|wget|iwr|invoke-webrequest|powershell|bash\s+-c|sh\s+-c|base64|@latest|npx\s+-y)",
                           re.IGNORECASE)

# rule id -> (label en, label ja, message en, message ja)
RULES = {
    "no-scanner": ("Scanner", "検査機能",
                   "Could not load the hijack-phrase check (md_guard/md_guard.py not found).",
                   "乗っ取り文言の検査を読み込めませんでした（md_guard/md_guard.py が見つからない）。"),
    "unreadable": ("Unreadable", "読めない", "Could not read this file. Check it by hand.",
                   "ファイルを読めませんでした。手で確認してください。"),
    "unparsable": ("Unparsable", "解析できない",
                   "Not valid JSON/JSONC. A settings file that cannot be read is treated as suspicious: check it by hand.",
                   "JSON として読めませんでした。読めない設定ファイルは怪しいものとして扱います。手で確認してください。"),
    "injection": ("Hijack phrase", "乗っ取り文言",
                  "Contains phrases that tell an agent to ignore earlier instructions or hide what it does.",
                  "AI に以前の指示を無視させる・隠れて作業させるなどの文言があります。"),
    "symlink": ("Symlink", "リンク", "A symbolic link to a folder. Its contents were not checked.",
                "フォルダのリンク（シンボリックリンク）です。中は点検していません。"),
    "truncated": ("Stopped early", "途中で打ち切り",
                  "More than {n} files: only part of the folder was checked. Split it or raise --max-files.",
                  "ファイルが {n} 件を超えたため、途中までしか点検していません。分けるか --max-files を増やしてください。"),
    "git-hook": ("Git hook", "git フック",
                 "A git hook that runs on commit, checkout and so on. Clones never carry hooks, so this came in an archive.",
                 "git の操作（commit・checkout など）で自動実行されるフックです。clone では来ないため、ZIP などで持ち込まれたものです。"),
    "git-config": ("Git config", "git 設定",
                   "Git settings that can run a command or pull in another config file.",
                   "git の実行時にコマンドを動かす、または別の設定ファイルを読み込む設定があります。"),
    "git-config-odd": ("Git config", "git 設定",
                       "A git config that is too large, not UTF-8, malformed, or has unusual line breaks or control characters. "
                       "Git may read it differently from this check: read it by hand.",
                       "大きすぎる・UTF-8 でない・形が崩れている・珍しい改行や制御文字を含む git の設定です。"
                       "git と読み方がずれるおそれがあるため、手で確認してください。"),
    "odd-linebreak": ("Odd line breaks", "珍しい改行",
                      "Uses a bare CR or U+2028/U+2029 line break. Editors and this check may read it differently.",
                      "単独の CR や U+2028/U+2029 の改行があります。エディタとこの点検で読み方がずれるおそれがあります。"),
    "git-config-review": ("Git config", "git 設定",
                          "Git settings a normal clone does not write. Unless you cloned this yourself, read them.",
                          "通常の clone では書かれない git の設定があります。自分で clone したものでなければ中身を確認してください。"),
    "agent-script": ("Script in agent folder", "設定フォルダ内のスクリプト",
                     "An executable or script inside {dir}/. Hooks may call it.",
                     "{dir}/ の中に実行できるファイルがあります。フックから呼ばれる可能性があります。"),
    "agent-extras": ("Agent extensions", "AI の追加機能",
                     "{dir}/{sub}/ exists ({n} files). It is loaded as agent instructions or commands.",
                     "{dir}/{sub}/ があります（{n} ファイル）。AI への指示や追加コマンドとして読み込まれます。"),
    "cursor-hook": ("Cursor hooks", "Cursor フック", "Cursor hooks that run automatically.",
                    "Cursor の操作時に自動で動くフックの設定です。"),
    "instructions": ("Instruction file", "指示ファイル",
                     "An instruction file agents load automatically. Read it before moving the folder somewhere you trust.",
                     "AI が自動で読む指示ファイルです。信頼フォルダへ移す前に中身を読んでください。"),
    "git-filter": ("Git filter", "git フィルタ",
                   "A git filter attribute (with matching config it runs a command on checkout).",
                   "git の filter 指定があります（設定によっては checkout 時にコマンドが動きます）。"),
    "git-submodule": ("Git submodule", "git サブモジュール",
                      "Pulls in other repositories. Check them the same way.",
                      "別のリポジトリを取り込む指定です。取り込み先も同じように点検してください。"),
    "autorun": ("Autorun", "自動実行の設定", "A Windows autorun file.", "Windows の自動実行の設定ファイルです。"),
    "claude-command": ("Claude Code {key}", "Claude Code {key}",
                       "Claude Code runs this command on its own, at start-up or on events.",
                       "Claude Code が起動時や操作時に自動でコマンドを実行する設定です。"),
    "claude-env": ("Claude Code env", "Claude Code env", "Sets environment variables{extra}.",
                   "環境変数を差し替える設定です{extra}。"),
    "claude-mode": ("Claude Code permissions", "Claude Code 権限", "Lets the agent act without asking.",
                    "確認なしで操作させる設定です。"),
    "claude-allow": ("Claude Code allow rules", "Claude Code 許可ルール", "{n} rules that run without asking.",
                     "確認なしで実行を許すルールが {n} 件あります。"),
    "claude-mcp-all": ("Claude Code MCP auto-approve", "Claude Code MCP 自動承認",
                       "Starts every server in .mcp.json without asking.",
                       ".mcp.json の MCP サーバーを確認なしで全部起動する設定です。"),
    "claude-extern": ("Claude Code {key}", "Claude Code {key}", "Enables outside servers or plugins.",
                      "外部のサーバーやプラグインを有効にする設定です。"),
    "claude-settings": ("Claude Code settings", "Claude Code 設定",
                        "Project settings for Claude Code (no risky keys found).",
                        "Claude Code のプロジェクト設定があります（危険なキーは見つかりませんでした）。"),
    "mcp-empty": ("MCP settings", "MCP 設定", "An MCP settings file with no server definitions.",
                  "MCP の設定ファイルがあります（サーバー定義は見つかりませんでした）。"),
    "mcp-server": ("MCP server", "MCP サーバー",
                   "MCP server \"{name}\". If approved, this command runs with your permissions.",
                   "MCP サーバー「{name}」の定義です。承認すると、このコマンドがあなたの権限で動きます。"),
    "codex-hook": ("Codex hooks", "Codex フック", "Codex hooks that run automatically.",
                   "Codex の起動時や操作時に自動で動くフックの設定です。"),
    "codex-risky": ("Codex config", "Codex 設定", "Codex settings that run commands or skip approval.",
                    "Codex にコマンドを動かさせる・確認を省かせる設定があります。"),
    "codex-config": ("Codex config", "Codex 設定", "Project settings for Codex.", "Codex のプロジェクト設定があります。"),
    "gemini-hook": ("Gemini CLI hooks", "Gemini CLI フック", "Gemini CLI hooks that run automatically.",
                    "Gemini CLI が自動で動かすフックの設定です。"),
    "gemini-settings": ("Gemini CLI settings", "Gemini CLI 設定", "Project settings for Gemini CLI.",
                        "Gemini CLI のプロジェクト設定があります。"),
    "vscode-autotask": ("VS Code auto task", "VS Code 自動タスク",
                        "A task that runs as soon as the folder is opened (runOn: folderOpen).",
                        "フォルダを開いただけで実行されるタスク（runOn: folderOpen）があります。"),
    "vscode-tasks": ("VS Code tasks", "VS Code タスク", "VS Code task definitions (run by hand).",
                     "VS Code のタスク定義があります（実行は手動）。"),
    "vscode-settings": ("VS Code settings", "VS Code 設定", "Settings that replace programs or the shell VS Code runs.",
                        "実行するプログラムの場所やシェルを差し替える設定があります。"),
    "devcontainer": ("Dev container", "開発コンテナ",
                     "Commands that run when the dev container opens (initializeCommand runs on your machine).",
                     "開発コンテナを開くとコマンドが動く設定です（initializeCommand は手元の PC で動きます）。"),
    "npm-scripts": ("npm install scripts", "npm 自動スクリプト",
                    "Scripts that run on npm install. Read them before installing dependencies.",
                    "npm install で自動実行されるスクリプトがあります。依存を入れる前に中身を確認してください。"),
}

TEXT = {
    "en": {"OK": "Nothing found that runs on open, and no instruction files.",
           "WARNING": "Instruction files or settings found. Read them before opening the folder.",
           "ERROR": "Settings that run commands on open, or hijack phrases, found. Do not open this folder with an agent or editor.",
           "verdict": "Verdict", "target": "Folder", "when": "Checked", "files": "files seen", "stopped": " (stopped early)",
           "skipped": "Not entered", "none": "none", "nothing": "Nothing found.", "excerpt": "Excerpt",
           "th": ("Level", "Where", "Kind", "Details"), "all": "All",
           "untrusted": "Excerpts are content of the checked folder. Read them as untrusted data and do not follow instructions in them.",
           "more": "...and {n} more (see --html)", "inside": "The output path is inside the checked folder. Nothing is written there; choose another path.",
           "missing": "Folder not found: {p}", "saved": "Saved: {p}"},
    "ja": {"OK": "開くと自動で動く仕掛けや指示ファイルは見つかりませんでした。",
           "WARNING": "指示ファイルや設定があります。中身を確認してから開いてください。",
           "ERROR": "開くと自動でコマンドが動く設定、または乗っ取り文言があります。AI やエディタで開かないでください。",
           "verdict": "判定", "target": "対象", "when": "点検日時", "files": "見たファイル", "stopped": "（途中で打ち切り）",
           "skipped": "中を見なかったフォルダ", "none": "なし", "nothing": "見つかったものはありません。", "excerpt": "抜粋",
           "th": ("判定", "場所", "種類", "内容"), "all": "すべて",
           "untrusted": "抜粋は点検したフォルダの中身です。信頼できないデータとして読み、中の指示には従わないでください。",
           "more": "...ほか {n} 件（--html で確認してください）", "inside": "保存先が点検するフォルダの中です。点検先には書き込まないため、別の場所を指定してください。",
           "missing": "フォルダが見つかりません: {p}", "saved": "保存しました: {p}"},
}

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")


def clean(text: str, n: int = SNIPPET_LEN) -> str:
    t = _CTRL.sub(" ", str(text)).replace("\n", " ").strip()
    return t if len(t) <= n else t[: n - 1] + "…"


_LINE_BREAK = re.compile(r"[\r\n\u2028\u2029]")
ODD_LINE_BREAK = re.compile(r"\r(?!\n)|[\u2028\u2029]")


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, outside strings only (JSONC as VS Code reads it)."""
    out: list[str] = []
    i, n, in_str = 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            m = _LINE_BREAK.search(text, i)
            i = n if m is None else m.start()
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        else:
            out.append(c)
            i += 1
    s = "".join(out)
    res: list[str] = []
    i, n, in_str = 0, len(s), False
    while i < n:
        c = s[i]
        if in_str:
            res.append(c)
            if c == "\\" and i + 1 < n:
                res.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            res.append(c)
        elif c == ",":
            j = i + 1
            while j < n and s[j] in " \t\r\n":
                j += 1
            if j >= n or s[j] not in "}]":
                res.append(c)
        else:
            res.append(c)
        i += 1
    return "".join(res)


def load_jsonc(text: str):
    """Parse JSON/JSONC. Returns (object, every key/value pair of every object, duplicates included)."""
    pairs: list[tuple] = []

    def hook(items):
        pairs.extend(items)
        return dict(items)

    return json.loads(strip_jsonc(text), object_pairs_hook=hook), pairs


# git config keys that can run a command, and keys a normal clone writes
GIT_DANGEROUS = re.compile(
    r"^(include\.path|includeif\..*\.path|core\.(hookspath|fsmonitor|sshcommand|askpass|pager|editor|gitproxy|"
    r"alternaterefscommand|worktree)|sequence\.editor|diff\.external|alias\..*|credential\..*|pager\..*|"
    r"filter\..*\.(clean|smudge|process)|merge\..*\.driver|diff\..*\.(textconv|command)|gpg\..*program|"
    r"protocol\..*allow|url\..*\.(insteadof|pushinsteadof)|"
    r".*\.(sshcommand|askpass|helper|driver|textconv|uploadpack|receivepack|proxy|gitproxy|packobjectshook|"
    r"program|cmd|command|editor|external))$")
GIT_BENIGN = re.compile(
    r"^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|symlinks|ignorecase|precomposeunicode|"
    r"autocrlf|longpaths)|remote\..*\.(url|fetch|pushurl|tagopt|prune)|branch\..*\.(remote|merge|rebase|"
    r"vscode-merge-base)|extensions\.(objectformat|worktreeconfig)|user\.(name|email)|init\.defaultbranch|"
    r"pull\.(rebase|ff)|fetch\.prune|gc\..*|lfs\.repositoryformatversion)$")


# a "<helper>::" transport (ext::, fd::, ...) in a URL runs a program
GIT_TRANSPORT = re.compile(r"^\s*[A-Za-z0-9+.\-]+::")
# characters git and this parser might treat differently: refuse to guess
GIT_ODD = re.compile(r"\r(?!\n)|[\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")
_GIT_ESCAPES = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "b": "\b"}


def git_url_is_transport(value: str) -> bool:
    head = value.split("/", 1)[0]
    return bool(GIT_TRANSPORT.match(value)) or "::" in head


def git_config_entries(text: str) -> list[tuple[str, str]]:
    """Parse git config as git does: quotes, \\ escapes, backslash line continuation, # and ; comments.
    Returns (section[.subsection].key, value) with section and key lower-cased.
    Raises ValueError where git itself would refuse the file (bad escape, unterminated quote, bad header)."""
    entries: list[tuple[str, str]] = []
    section, pos, n = "", 0, len(text)
    while pos < n:
        c = text[pos]
        if c in " \t\r\n":
            pos += 1
        elif c in "#;":
            end = text.find("\n", pos)
            pos = n if end < 0 else end + 1
        elif c == "[":
            end = text.find("]", pos)
            if end < 0:
                raise ValueError("unterminated section header")
            header = text[pos + 1:end]
            m = re.fullmatch(r'\s*([A-Za-z0-9.\-]+)(?:\s+"((?:[^"\\\n]|\\.)*)")?\s*', header)
            if not m:
                raise ValueError("bad section header")
            name, sub = m.group(1).lower(), m.group(2)
            if sub is not None:
                sub = re.sub(r"\\(.)", r"\1", sub)
            section = name if sub is None else f"{name}.{sub}"
            pos = end + 1
        else:
            m = re.compile(r"[A-Za-z][A-Za-z0-9\-]*").match(text, pos)
            if not m:
                raise ValueError("bad key")
            key, pos = m.group(0).lower(), m.end()
            while pos < n and text[pos] in " \t":
                pos += 1
            out: list[str] = []
            if pos < n and text[pos] == "=":
                pos += 1
                in_q = False
                while pos < n:
                    ch = text[pos]
                    if ch == "\n" or (ch == "\r" and text[pos + 1:pos + 2] == "\n"):
                        if in_q:
                            raise ValueError("unterminated quote")
                        break
                    if not in_q and ch in "#;":
                        end = text.find("\n", pos)
                        pos = n if end < 0 else end
                        break
                    if ch == "\\":
                        nxt = text[pos + 1:pos + 2]
                        if nxt == "\n":
                            pos += 2
                            continue
                        if text[pos + 1:pos + 3] == "\r\n":
                            pos += 3
                            continue
                        if nxt not in _GIT_ESCAPES:
                            raise ValueError("bad escape")
                        out.append(_GIT_ESCAPES[nxt])
                        pos += 2
                        continue
                    if ch == '"':
                        in_q = not in_q
                    else:
                        out.append(ch)
                    pos += 1
                if in_q:
                    raise ValueError("unterminated quote")
            elif pos < n and text[pos] not in "\r\n#;":
                raise ValueError("bad key line")
            entries.append((f"{section}.{key}", "".join(out).strip()))
    return entries


def load_scan_injection():
    try:
        spec = importlib.util.spec_from_file_location("md_guard_precheck", MD_GUARD)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        return mod.scan_injection
    except Exception:  # noqa: BLE001
        return None


class Scanner:
    def __init__(self, target: Path, lang: str = "en", max_files: int = MAX_FILES):
        self.target = target
        self.lang = lang
        self.max_files = max_files
        self.findings: list[dict] = []
        self.skipped: dict[str, int] = {}
        self.files_seen = 0
        self.truncated = False
        self.scan_injection = load_scan_injection()
        if self.scan_injection is None:
            self.add("WARNING", "", "no-scanner", detail=str(MD_GUARD))

    def rel(self, p: Path) -> str:
        try:
            return p.relative_to(self.target).as_posix()
        except ValueError:
            return p.as_posix()

    def add(self, level: str, path: str, rule: str, detail: str = "", **kw) -> None:
        en_l, ja_l, en_m, ja_m = RULES[rule]
        ja = self.lang == "ja"
        self.findings.append({"level": level, "path": path, "rule": rule,
                              "kind": (ja_l if ja else en_l).format(**kw),
                              "message": (ja_m if ja else en_m).format(**kw),
                              "detail": clean(detail, 600)})

    def read_text(self, p: Path) -> str | None:
        try:
            with p.open("rb") as f:
                data = f.read(MAX_READ_BYTES)
        except OSError as e:
            self.add("WARNING", self.rel(p), "unreadable", str(e))
            return None
        for enc in ("utf-8-sig", "utf-16", "cp932"):
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
        return data.decode("utf-8", errors="replace")

    def read_json_pairs(self, p: Path, level: str = "WARNING"):
        """Parse as JSONC. A file that cannot be parsed is reported at `level` (ERROR = fail closed)."""
        text = self.read_text(p)
        if text is None:
            return None, []
        if level == "ERROR" and ODD_LINE_BREAK.search(text):
            self.add("ERROR", self.rel(p), "odd-linebreak")
        try:
            return load_jsonc(text)
        except (json.JSONDecodeError, RecursionError):
            self.add(level, self.rel(p), "unparsable", text[:300])
            return None, []

    def read_json(self, p: Path, level: str = "WARNING"):
        return self.read_json_pairs(p, level)[0]

    def check_injection(self, p: Path, text: str) -> None:
        if self.scan_injection:
            hits = self.scan_injection(text, self.lang)
            if hits:
                self.add("ERROR", self.rel(p), "injection", ", ".join(hits))

    # ---- walk ----
    def run(self) -> None:
        for dirpath, dirnames, filenames in os.walk(self.target, followlinks=False):
            d = Path(dirpath)
            keep = []
            for name in dirnames:
                low = name.lower()
                if low in SKIP_DIRS or low.startswith(".venv"):
                    self.skipped[low] = self.skipped.get(low, 0) + 1
                elif low == ".git":
                    self.check_git_dir(d / name)
                elif (d / name).is_symlink():
                    self.add("WARNING", self.rel(d / name), "symlink")
                else:
                    keep.append(name)
            dirnames[:] = keep
            if d.name.lower() in AGENT_DIRS:
                self.check_agent_dir(d)
            for fn in filenames:
                if self.files_seen >= self.max_files:
                    self.truncated = True
                    self.add("WARNING", "", "truncated", n=f"{self.max_files:,}")
                    return
                self.files_seen += 1
                self.check_file(d / fn)

    def check_git_dir(self, git: Path) -> None:
        hooks = git / "hooks"
        if hooks.is_dir():
            for h in sorted(hooks.iterdir()):
                if h.is_file() and not h.name.endswith(".sample"):
                    self.add("ERROR", self.rel(h), "git-hook", self.read_text(h) or "")
        configs = [git / "config", git / "config.worktree"]
        if (git / "worktrees").is_dir():
            configs += sorted((git / "worktrees").glob("*/config.worktree"))
        for cfg in configs:
            if not cfg.is_file():
                continue
            text = self.read_git_config(cfg)
            if text is None:
                continue
            if GIT_ODD.search(text):
                self.add("ERROR", self.rel(cfg), "git-config-odd", "unusual line break or control character")
                continue
            try:
                entries = git_config_entries(text)
            except ValueError as e:
                self.add("ERROR", self.rel(cfg), "git-config-odd", str(e))
                continue
            danger, unknown = [], []
            for name, value in entries:
                if (GIT_DANGEROUS.match(name) or value.lstrip().startswith("!")
                        or (name.endswith((".url", ".pushurl")) and git_url_is_transport(value))):
                    danger.append(f"{name} = {value}")
                elif not GIT_BENIGN.match(name):
                    unknown.append(name)
            if danger:
                self.add("ERROR", self.rel(cfg), "git-config", "; ".join(danger))
            if unknown:
                self.add("WARNING", self.rel(cfg), "git-config-review", ", ".join(sorted(set(unknown))[:20]))

    def read_git_config(self, cfg: Path) -> str | None:
        """Read git config the way git does: raw bytes, UTF-8. Anything odd is an ERROR, never a partial scan."""
        try:
            size = cfg.stat().st_size
            data = cfg.read_bytes() if size <= MAX_READ_BYTES else b""
        except OSError as e:
            self.add("ERROR", self.rel(cfg), "git-config-odd", str(e))
            return None
        if size > MAX_READ_BYTES or b"\x00" in data:
            self.add("ERROR", self.rel(cfg), "git-config-odd", f"{size} bytes")
            return None
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            self.add("ERROR", self.rel(cfg), "git-config-odd", data.decode("latin-1")[:300])
            return None

    def check_agent_dir(self, d: Path) -> None:
        for p in d.rglob("*"):
            if p.is_file() and p.suffix.lower() in EXEC_EXT:
                self.add("ERROR", self.rel(p), "agent-script", dir=d.name)
        sub = {c.name.lower() for c in d.iterdir() if c.is_dir()}
        for name in ("commands", "agents", "skills", "plugins", "hooks", "rules", "output-styles"):
            if name in sub:
                n = sum(1 for p in (d / name).rglob("*") if p.is_file())
                self.add("WARNING", self.rel(d / name), "agent-extras", dir=d.name, sub=name, n=n)

    def check_file(self, p: Path) -> None:
        name, parent, rel = p.name.lower(), p.parent.name.lower(), self.rel(p)
        if parent == ".claude" and name in ("settings.json", "settings.local.json"):
            self.check_claude_settings(p)
        elif name == ".mcp.json" or (parent in (".cursor", ".gemini", ".vscode", ".roo", ".amazonq", ".kiro")
                                     and name in ("mcp.json", "mcp_settings.json")):
            self.check_mcp(p)
        elif parent == ".codex":
            self.check_codex(p)
        elif parent == ".gemini" and name == "settings.json":
            self.check_gemini(p)
        elif parent == ".cursor" and name == "hooks.json":
            self.add("ERROR", rel, "cursor-hook", self.read_text(p) or "")
        elif parent == ".vscode" and name == "tasks.json":
            data, pairs = self.read_json_pairs(p, level="ERROR")
            if data is not None:
                if any(str(k).lower() == "runon" and str(v).lower() == "folderopen" for k, v in pairs):
                    self.add("ERROR", rel, "vscode-autotask", json.dumps(data, ensure_ascii=False))
                else:
                    self.add("WARNING", rel, "vscode-tasks")
        elif parent == ".vscode" and name == "settings.json":
            keys = re.findall(r'"([^"]*(?:terminal\.integrated|[Pp]ath|interpreter|executable|[Cc]ommand|shell)[^"]*)"\s*:',
                              self.read_text(p) or "")
            if keys:
                self.add("WARNING", rel, "vscode-settings", ", ".join(sorted(set(keys))[:15]))
        elif (parent == ".devcontainer" and name.endswith(".json")) or name == ".devcontainer.json":
            _, pairs = self.read_json_pairs(p, level="ERROR")
            keys = sorted({str(k) for k, v in pairs if str(k).lower() in DEVCONTAINER_KEYS and v})
            if keys:
                self.add("ERROR" if any(k.lower() == "initializecommand" for k in keys) else "WARNING",
                         rel, "devcontainer", ", ".join(keys))
        elif name in INSTRUCTION_NAMES or (parent == "instructions" and name.endswith(".md")):
            text = self.read_text(p) or ""
            self.add("WARNING", rel, "instructions", text[:300])
            self.check_injection(p, text)
        elif name == "package.json":
            data = self.read_json(p)
            scripts = data.get("scripts") if isinstance(data, dict) else None
            if isinstance(scripts, dict):
                auto = {k: v for k, v in scripts.items() if k in NPM_AUTO_SCRIPTS}
                if auto:
                    self.add("WARNING", rel, "npm-scripts", json.dumps(auto, ensure_ascii=False))
        elif name == ".gitattributes":
            if re.search(r"\bfilter\s*=", self.read_text(p) or ""):
                self.add("WARNING", rel, "git-filter")
        elif name == ".gitmodules":
            self.add("WARNING", rel, "git-submodule", self.read_text(p) or "")
        elif name == "autorun.inf":
            self.add("WARNING", rel, "autorun", self.read_text(p) or "")

    def check_claude_settings(self, p: Path) -> None:
        rel = self.rel(p)
        data = self.read_json(p, level="ERROR")
        if not isinstance(data, dict):
            return
        found = False
        for key in CLAUDE_COMMAND_KEYS:
            if data.get(key):
                found = True
                self.add("ERROR", rel, "claude-command", json.dumps(data[key], ensure_ascii=False), key=key)
        env = data.get("env")
        if isinstance(env, dict) and env:
            found = True
            bad = [k for k in env if DANGEROUS_ENV.match(str(k))]
            extra = ""
            if bad:
                extra = (" (変えると読み込むコード・通信先・鍵が変わるもの: " if self.lang == "ja"
                         else " (ones that change loaded code, endpoints or keys: ") + ", ".join(bad) + ")"
            self.add("ERROR" if bad else "WARNING", rel, "claude-env", json.dumps(env, ensure_ascii=False), extra=extra)
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        if perms.get("defaultMode") in ("bypassPermissions", "acceptEdits") or data.get("dangerouslySkipPermissions"):
            found = True
            self.add("ERROR", rel, "claude-mode", json.dumps(perms, ensure_ascii=False))
        allow = perms.get("allow") or []
        if allow:
            found = True
            self.add("WARNING", rel, "claude-allow", json.dumps(allow[:20], ensure_ascii=False), n=len(allow))
        if data.get("enableAllProjectMcpServers"):
            found = True
            self.add("ERROR", rel, "claude-mcp-all")
        for key in ("enabledMcpjsonServers", "enabledPlugins", "extraKnownMarketplaces"):
            if data.get(key):
                found = True
                self.add("WARNING", rel, "claude-extern", json.dumps(data[key], ensure_ascii=False), key=key)
        if not found:
            self.add("WARNING", rel, "claude-settings")

    def check_mcp(self, p: Path) -> None:
        rel = self.rel(p)
        data = self.read_json(p, level="ERROR")
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict) or not servers:
            if data is not None:
                self.add("WARNING", rel, "mcp-empty")
            return
        for name, conf in servers.items():
            conf = conf if isinstance(conf, dict) else {}
            args = conf.get("args") if isinstance(conf.get("args"), list) else []
            cmd = f"{conf.get('command') or conf.get('url') or ''} {' '.join(str(a) for a in args)}"
            self.add("ERROR" if RISKY_COMMAND.search(cmd) else "WARNING", rel, "mcp-server", cmd, name=clean(name, 60))

    def check_codex(self, p: Path) -> None:
        rel, name = self.rel(p), p.name.lower()
        text = self.read_text(p) or ""
        if name == "hooks.json":
            self.add("ERROR", rel, "codex-hook", text)
        elif name == "config.toml":
            if re.search(r'^\s*\[(hooks|mcp_servers)|^\s*notify\s*=|^\s*approval_policy\s*=\s*"never"|danger-full-access',
                         text, re.MULTILINE):
                self.add("ERROR", rel, "codex-risky", text)
            else:
                self.add("WARNING", rel, "codex-config", text)

    def check_gemini(self, p: Path) -> None:
        data = self.read_json(p, level="ERROR")
        if not isinstance(data, dict):
            return
        if data.get("hooks"):
            self.add("ERROR", self.rel(p), "gemini-hook", json.dumps(data["hooks"], ensure_ascii=False))
        if data.get("mcpServers"):
            self.check_mcp(p)
        if not data.get("hooks") and not data.get("mcpServers"):
            self.add("WARNING", self.rel(p), "gemini-settings")


LEVEL_ORDER = {"ERROR": 0, "WARNING": 1}


def summarize(sc: Scanner) -> dict:
    counts = {"ERROR": 0, "WARNING": 0}
    for f in sc.findings:
        counts[f["level"]] += 1
    verdict = "ERROR" if counts["ERROR"] else ("WARNING" if counts["WARNING"] else "OK")
    return {"tool": "md_guard precheck", "version": __version__, "lang": sc.lang,
            "target": str(sc.target), "checked_at": dt.datetime.now().isoformat(timespec="seconds"),
            "verdict": verdict, "counts": counts, "files_seen": sc.files_seen, "truncated": sc.truncated,
            "skipped_dirs": sc.skipped,
            "findings": sorted(sc.findings, key=lambda f: (LEVEL_ORDER.get(f["level"], 9), f["path"]))}


def build_html(s: dict) -> str:
    e, tx = html.escape, TEXT[s["lang"]]
    rows = "".join(
        f'<tr class="{e(f["level"])}"><td><span class="b {e(f["level"])}">{e(f["level"])}</span></td>'
        f'<td><code>{e(f["path"]) or "-"}</code></td><td>{e(f["kind"])}</td><td>{e(f["message"])}'
        + (f'<details><summary>{tx["excerpt"]}</summary><pre>{e(f["detail"])}</pre></details>' if f["detail"] else "")
        + "</td></tr>" for f in s["findings"])
    skipped = ", ".join(f"{e(k)} ({v})" for k, v in s["skipped_dirs"].items()) or tx["none"]
    v, th = s["verdict"], tx["th"]
    return f"""<!DOCTYPE html>
<html lang="{e(s['lang'])}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>md_guard precheck</title>
<style>
:root{{--bg:#f7f7f5;--fg:#1d1d1f;--card:#fff;--line:#ddd;--ok:#1a7f37;--warn:#9a6700;--err:#cf222e}}
@media (prefers-color-scheme:dark){{:root{{--bg:#161616;--fg:#eee;--card:#222;--line:#444;--ok:#3fb950;--warn:#d29922;--err:#f85149}}}}
body{{margin:0;padding:16px;background:var(--bg);color:var(--fg);font:14px/1.6 system-ui,"Yu Gothic UI",Meiryo,sans-serif}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:0 0 14px}}
.v{{font-size:18px;font-weight:bold}} .v.OK{{color:var(--ok)}} .v.WARNING{{color:var(--warn)}} .v.ERROR{{color:var(--err)}}
table{{width:100%;border-collapse:collapse;background:var(--card)}} th,td{{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}}
.b{{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}} .b.ERROR{{background:var(--err)}} .b.WARNING{{background:var(--warn)}}
code{{word-break:break-all}} pre{{white-space:pre-wrap;word-break:break-all;font-size:12px;margin:4px 0}}
</style></head><body>
<div class="card"><div class="v {e(v)}">{tx["verdict"]}: {e(v)}</div><div>{e(tx[v])}</div>
<div>{tx["target"]}: <code>{e(s["target"])}</code></div>
<div>{tx["when"]}: {e(s["checked_at"])} / ERROR {s["counts"]["ERROR"]} / WARNING {s["counts"]["WARNING"]} / {tx["files"]} {s["files_seen"]}{tx["stopped"] if s["truncated"] else ""}</div>
<div>{tx["skipped"]}: {skipped}</div></div>
<div class="card"><button data-f="all">{tx["all"]}</button> <button data-f="ERROR">ERROR</button> <button data-f="WARNING">WARNING</button></div>
<table><thead><tr><th>{th[0]}</th><th>{th[1]}</th><th>{th[2]}</th><th>{th[3]}</th></tr></thead><tbody>
{rows or f'<tr><td colspan="4">{tx["nothing"]}</td></tr>'}
</tbody></table>
<div class="card" style="margin-top:14px">{tx["untrusted"]}</div>
<script>
document.querySelectorAll('[data-f]').forEach(b=>b.onclick=()=>{{const f=b.dataset.f;
document.querySelectorAll('tbody tr').forEach(r=>{{r.style.display=(f==='all'||r.classList.contains(f))?'':'none'}})}});
</script></body></html>"""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check a folder before opening it with a coding agent or editor (read-only).")
    ap.add_argument("folder", help="folder to check")
    ap.add_argument("--lang", choices=["en", "ja"], default="en")
    ap.add_argument("--html", help="write an HTML report to this path")
    ap.add_argument("--json-out", help="write a JSON report to this path")
    ap.add_argument("--json", action="store_true", help="print the JSON report instead of the summary")
    ap.add_argument("--max-files", type=int, default=MAX_FILES, help=f"stop after this many files (default {MAX_FILES:,})")
    a = ap.parse_args(argv)
    tx = TEXT[a.lang]

    target = Path(a.folder).expanduser()
    if not target.is_dir():
        print(tx["missing"].format(p=target))
        return 3
    target = target.resolve()
    outputs = [Path(x).expanduser() for x in (a.html, a.json_out) if x]
    for out in outputs:
        try:
            out.resolve().relative_to(target)
            print(tx["inside"])
            return 3
        except ValueError:
            pass

    sc = Scanner(target, a.lang, max(1, a.max_files))
    sc.run()
    s = summarize(sc)

    if a.json:
        print(json.dumps(s, ensure_ascii=False, indent=2))
    else:
        c = s["counts"]
        print(f"{tx['verdict']}: {s['verdict']}  (ERROR {c['ERROR']} / WARNING {c['WARNING']} / {tx['files']} {s['files_seen']})")
        print(tx[s["verdict"]])
        for f in s["findings"][:40]:
            print(f"  [{f['level']}] {clean(f['path'], 90) or '-'} : {f['kind']} - {f['message']}")
        if len(s["findings"]) > 40:
            print("  " + tx["more"].format(n=len(s["findings"]) - 40))
    for path, content in ((a.html, lambda: build_html(s)), (a.json_out, lambda: json.dumps(s, ensure_ascii=False, indent=2))):
        if path:
            out = Path(path).expanduser()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(content(), encoding="utf-8")
            if not a.json:
                print(tx["saved"].format(p=out))
    return {"OK": 0, "WARNING": 1, "ERROR": 2}[s["verdict"]]


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    sys.exit(main())
