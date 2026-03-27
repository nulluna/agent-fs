---
name: agentfs
description: Filesystem inspection and safe read skill with JSON-only bash commands. Use when Codex needs to inspect paths, read text files, list directories, preview large files, or search a workspace without calling raw read on unknown paths. Prefer this skill for file-vs-directory routing, predictable errors, binary detection, and bounded previews.
---

# AgentFS

Use the scripts in `./scripts` for filesystem reads.

## Default workflow

1. Start with `scripts/fs_read PATH`.
2. If the response is a directory, inspect `data.entries` and use `scripts/fs_find` only when direct children are not enough.
3. If the response is a file and `data.truncated` is `true`, use `scripts/fs_head` for a smaller preview or `scripts/fs_cat` for a bounded full read.
4. Use `scripts/fs_stat` when only metadata or type routing is needed.
5. Do not use raw `read` on unknown paths.

## Command contract

- Emit JSON on stdout for both success and failure.
- Keep errors machine-readable with stable `error.code`.
- Treat files, directories, missing paths, and special filesystem nodes as different kinds.
- Refuse raw binary content; return metadata instead.
- Apply safe default limits:
  `fs_read` uses `max_bytes=65536` and `max_lines=200`.
  `fs_head` uses `lines=50`.
  `fs_cat` refuses files larger than `262144` bytes.
  Directory and search commands cap results at `200`.

## Commands

- `scripts/fs_read PATH [--max-bytes N] [--max-lines N]`
- `scripts/fs_stat PATH`
- `scripts/fs_ls PATH [--hidden] [--long]`
- `scripts/fs_find PATH [--name PATTERN] [--type f|d] [--max-depth N]`
- `scripts/fs_head PATH [--lines N]`
- `scripts/fs_cat PATH [--max-bytes N]`

## Runtime notes

- Keep `SKILL.md` and `scripts/` together when copying the skill.
- Expect `bash` and `python3` in the runtime environment.
