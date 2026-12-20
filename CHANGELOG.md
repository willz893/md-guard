# Changelog

## 0.2.0 — 2026-12-20

- `precheck.py`: check a folder from outside before opening it. Reports agent and editor settings that run
  commands on open (Claude Code hooks and helpers, MCP definitions, Codex / Gemini CLI / Cursor hooks, VS Code
  `folderOpen` tasks, dev containers, git hooks and git config from archives), instruction files with hijack
  phrases, and npm install scripts. Read-only; English and Japanese; text, JSON and HTML output;
  exit code 0 (OK) / 1 (WARNING) / 2 (ERROR) / 3 (could not check)
  - Settings files are read as JSONC the way VS Code reads them; git config is read the way git reads it
    (quotes, escapes, line continuation, `include`, `<helper>::` transports)
  - Fails closed: a settings file or git config that cannot be parsed, or that uses unusual line breaks or
    control characters, is reported as ERROR instead of being guessed at
- README: name this repository as the only official source, and warn against paid or repackaged copies
- README.ja: add the Security section

## 0.1.0 — 2026-11-19

First public version.

- Hooks for Claude Code (SessionStart, InstructionsLoaded, PreToolUse, PostToolUse) and Codex
  (SessionStart, PreToolUse, PostToolUse)
- `claudeMdExcludes` list for drive roots, home folders, Downloads, temp, archives and bundled packages
- 15 hijack patterns (English and Japanese)
- English and Japanese notices (`lang` in `trusted_roots.json`, `--lang` in the installer)
- Installer with dry run, backups, idempotent re-apply and exact uninstall
