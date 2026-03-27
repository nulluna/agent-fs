#!/usr/bin/env python3

from __future__ import annotations

import fnmatch
import json
import mimetypes
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_READ_BYTES = 65536
DEFAULT_READ_LINES = 200
DEFAULT_HEAD_LINES = 50
DEFAULT_CAT_BYTES = 262144
DEFAULT_LIST_LIMIT = 200
DEFAULT_FIND_LIMIT = 200

TEXT_MIME_ALLOWLIST = {
    "application/json",
    "application/ld+json",
    "application/xml",
    "application/x-sh",
    "application/x-shellscript",
    "application/javascript",
    "application/x-javascript",
    "application/yaml",
    "application/x-yaml",
}


@dataclass
class FsInfo:
    path: Path
    exists: bool
    kind: str
    subtype: str | None
    is_symlink: bool
    target: str | None
    stat_result: os.stat_result | None


class CliError(Exception):
    def __init__(self, code: str, message: str, kind: str = "other", next_actions: list[str] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.kind = kind
        self.next_actions = next_actions or []


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        emit_error("fs", "", "other", "INVALID_ARGUMENT", "missing subcommand", [])
        return 1

    command = argv[1]
    handlers = {
        "read": handle_read,
        "stat": handle_stat,
        "ls": handle_ls,
        "find": handle_find,
        "head": handle_head,
        "cat": handle_cat,
    }
    handler = handlers.get(command)
    if handler is None:
        emit_error("fs", "", "other", "INVALID_ARGUMENT", f"unknown subcommand: {command}", [])
        return 1

    try:
        payload = handler(argv[2:])
        emit(payload)
        return 0 if payload["ok"] else 1
    except CliError as exc:
        target_path = argv[2] if len(argv) > 2 else ""
        emit_error(f"fs_{command}", target_path, exc.kind, exc.code, exc.message, exc.next_actions)
        return 1


def handle_stat(args: list[str]) -> dict[str, Any]:
    path = parse_single_path("fs_stat", args)
    info = inspect_path(path)
    if not info.exists:
        return error_payload("fs_stat", path, "not_found", "NOT_FOUND", "path does not exist", ["fs_find"])

    data = base_metadata(info)
    return ok_payload("fs_stat", path, info.kind, data, next_actions_for_kind(info.kind))


def handle_read(args: list[str]) -> dict[str, Any]:
    path, options = parse_options(
        "fs_read",
        args,
        {
            "--max-bytes": int,
            "--max-lines": int,
        },
    )
    max_bytes = positive_int(options.get("--max-bytes", DEFAULT_READ_BYTES), "--max-bytes")
    max_lines = positive_int(options.get("--max-lines", DEFAULT_READ_LINES), "--max-lines")

    info = inspect_path(path)
    if not info.exists:
        return error_payload("fs_read", path, "not_found", "NOT_FOUND", "path does not exist", ["fs_find"])

    if info.kind == "directory":
        entries, truncated = list_directory(Path(path), hidden=False, long_mode=False, limit=DEFAULT_LIST_LIMIT)
        data = {
            "name": path_name(path),
            "size": stat_size(info.stat_result),
            "mtime": iso_mtime(info.stat_result),
            "entry_count": len(entries),
            "entries": entries,
            "truncated": truncated,
            "limit": {"max_entries": DEFAULT_LIST_LIMIT},
        }
        return ok_payload("fs_read", path, "directory", data, ["fs_ls", "fs_find", "fs_read"])

    if info.kind == "file":
        return read_text_or_binary("fs_read", path, info, max_bytes=max_bytes, max_lines=max_lines, allow_full=False)

    data = base_metadata(info)
    return ok_payload("fs_read", path, "other", data, ["fs_stat"])


def handle_ls(args: list[str]) -> dict[str, Any]:
    path, options = parse_options(
        "fs_ls",
        args,
        {
            "--hidden": bool,
            "--long": bool,
        },
    )
    info = inspect_path(path)
    if not info.exists:
        return error_payload("fs_ls", path, "not_found", "NOT_FOUND", "path does not exist", ["fs_find"])
    if info.kind != "directory":
        return error_payload("fs_ls", path, info.kind, "NOT_DIRECTORY", "path is not a directory", ["fs_stat", "fs_read"])

    entries, truncated = list_directory(
        Path(path),
        hidden=bool(options.get("--hidden", False)),
        long_mode=bool(options.get("--long", False)),
        limit=DEFAULT_LIST_LIMIT,
    )
    data = {
        "name": path_name(path),
        "entry_count": len(entries),
        "entries": entries,
        "truncated": truncated,
        "limit": {"max_entries": DEFAULT_LIST_LIMIT},
    }
    return ok_payload("fs_ls", path, "directory", data, ["fs_read", "fs_find"])


def handle_find(args: list[str]) -> dict[str, Any]:
    path, options = parse_options(
        "fs_find",
        args,
        {
            "--name": str,
            "--type": str,
            "--max-depth": int,
        },
    )
    max_depth_raw = options.get("--max-depth")
    max_depth = positive_int(max_depth_raw, "--max-depth") if max_depth_raw is not None else None
    wanted_type = options.get("--type")
    if wanted_type not in (None, "f", "d"):
        raise CliError("INVALID_ARGUMENT", "--type must be f or d", "other")

    info = inspect_path(path)
    if not info.exists:
        return error_payload("fs_find", path, "not_found", "NOT_FOUND", "path does not exist", [])
    if info.kind != "directory":
        return error_payload("fs_find", path, info.kind, "NOT_DIRECTORY", "path is not a directory", ["fs_stat", "fs_read"])

    matches, truncated = find_matches(Path(path), options.get("--name"), wanted_type, max_depth, DEFAULT_FIND_LIMIT)
    data = {
        "matches": matches,
        "count": len(matches),
        "truncated": truncated,
        "limit": {"max_matches": DEFAULT_FIND_LIMIT},
    }
    return ok_payload("fs_find", path, "directory", data, ["fs_read", "fs_stat"])


def handle_head(args: list[str]) -> dict[str, Any]:
    path, options = parse_options(
        "fs_head",
        args,
        {
            "--lines": int,
        },
    )
    lines = positive_int(options.get("--lines", DEFAULT_HEAD_LINES), "--lines")
    info = inspect_path(path)
    if not info.exists:
        return error_payload("fs_head", path, "not_found", "NOT_FOUND", "path does not exist", [])
    if info.kind != "file":
        return error_payload("fs_head", path, info.kind, "NOT_FILE", "path is not a file", ["fs_stat", "fs_read"])

    return head_text("fs_head", path, info, lines)


def handle_cat(args: list[str]) -> dict[str, Any]:
    path, options = parse_options(
        "fs_cat",
        args,
        {
            "--max-bytes": int,
        },
    )
    max_bytes = positive_int(options.get("--max-bytes", DEFAULT_CAT_BYTES), "--max-bytes")
    info = inspect_path(path)
    if not info.exists:
        return error_payload("fs_cat", path, "not_found", "NOT_FOUND", "path does not exist", [])
    if info.kind != "file":
        return error_payload("fs_cat", path, info.kind, "NOT_FILE", "path is not a file", ["fs_stat", "fs_read"])

    return cat_text("fs_cat", path, info, max_bytes)


def parse_single_path(cmd: str, args: list[str]) -> str:
    if len(args) != 1:
        raise CliError("INVALID_ARGUMENT", f"{cmd} expects exactly one path argument")
    return normalize_path(args[0])


def parse_options(cmd: str, args: list[str], option_spec: dict[str, type]) -> tuple[str, dict[str, Any]]:
    if not args:
        raise CliError("INVALID_ARGUMENT", f"{cmd} expects a path argument")

    path = normalize_path(args[0])
    options: dict[str, Any] = {}
    idx = 1
    while idx < len(args):
        token = args[idx]
        expected_type = option_spec.get(token)
        if expected_type is None:
            raise CliError("INVALID_ARGUMENT", f"unknown option: {token}")
        if expected_type is bool:
            options[token] = True
            idx += 1
            continue
        if idx + 1 >= len(args):
            raise CliError("INVALID_ARGUMENT", f"missing value for option: {token}")
        raw_value = args[idx + 1]
        try:
            options[token] = expected_type(raw_value)
        except ValueError as exc:
            raise CliError("INVALID_ARGUMENT", f"invalid value for {token}: {raw_value}") from exc
        idx += 2
    return path, options


def normalize_path(raw_path: str) -> str:
    if not raw_path:
        raise CliError("INVALID_ARGUMENT", "path must not be empty")
    return str(Path(raw_path).expanduser().resolve(strict=False))


def inspect_path(path_str: str) -> FsInfo:
    path = Path(path_str)
    try:
        st = path.lstat()
    except FileNotFoundError:
        return FsInfo(path, False, "not_found", None, False, None, None)
    except PermissionError as exc:
        raise CliError("PERMISSION_DENIED", str(exc), "other") from exc

    is_link = stat.S_ISLNK(st.st_mode)
    target = None
    effective_path = path
    effective_stat = st

    if is_link:
        target = os.readlink(path)
        try:
            effective_stat = path.stat()
            effective_path = path.resolve()
        except FileNotFoundError:
            return FsInfo(path, True, "other", "broken_symlink", True, target, st)
        except PermissionError as exc:
            raise CliError("PERMISSION_DENIED", str(exc), "other") from exc

    mode = effective_stat.st_mode
    if stat.S_ISREG(mode):
        kind = "file"
        subtype = None
    elif stat.S_ISDIR(mode):
        kind = "directory"
        subtype = None
    else:
        kind = "other"
        subtype = subtype_for_mode(mode)

    return FsInfo(path, True, kind, subtype, is_link, target, effective_stat)


def subtype_for_mode(mode: int) -> str:
    if stat.S_ISCHR(mode):
        return "character_device"
    if stat.S_ISBLK(mode):
        return "block_device"
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    return "special"


def base_metadata(info: FsInfo) -> dict[str, Any]:
    data: dict[str, Any] = {
        "name": info.path.name or str(info.path),
        "size": stat_size(info.stat_result),
        "mtime": iso_mtime(info.stat_result),
        "is_symlink": info.is_symlink,
        "target": info.target,
    }
    if info.kind == "file":
        data["mime"] = detect_mime(info.path)
    if info.subtype is not None:
        data["subtype"] = info.subtype
    return data


def stat_size(st: os.stat_result | None) -> int | None:
    return None if st is None else int(st.st_size)


def iso_mtime(st: os.stat_result | None) -> str | None:
    if st is None:
        return None
    return datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def detect_mime(path: Path) -> str:
    try:
        result = subprocess.run(
            ["file", "--mime-type", "-b", str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        result = None
    if result and result.returncode == 0:
        mime = result.stdout.strip()
        if mime:
            return mime
    guessed, _ = mimetypes.guess_type(str(path))
    return guessed or "application/octet-stream"


def looks_like_text(path: Path, mime: str) -> bool:
    if mime.startswith("text/") or mime in TEXT_MIME_ALLOWLIST:
        return True
    try:
        with path.open("rb") as handle:
            sample = handle.read(4096)
    except OSError as exc:
        raise CliError("READ_ERROR", str(exc), "file") from exc
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def path_name(path_str: str) -> str:
    path = Path(path_str)
    return path.name or path_str


def next_actions_for_kind(kind: str) -> list[str]:
    if kind == "file":
        return ["fs_read", "fs_head", "fs_cat"]
    if kind == "directory":
        return ["fs_read", "fs_ls", "fs_find"]
    return []


def read_text_or_binary(command: str, path_str: str, info: FsInfo, max_bytes: int, max_lines: int, allow_full: bool) -> dict[str, Any]:
    mime = detect_mime(info.path)
    data = base_metadata(info)
    data["mime"] = mime

    if not looks_like_text(info.path, mime):
        data.update(
            {
                "binary": True,
                "encoding": None,
                "truncated": False,
                "content": None,
                "content_preview": None,
                "line_count": None,
            }
        )
        return ok_payload(command, path_str, "file", data, ["fs_stat"])

    preview = read_preview(info.path, max_bytes=max_bytes, max_lines=max_lines)
    data.update(
        {
            "binary": False,
            "encoding": "utf-8",
            "truncated": preview["truncated"],
            "content": preview["content"],
            "content_preview": preview["content"],
            "line_count": count_lines(info.path),
            "limit": {
                "max_bytes": max_bytes,
                "max_lines": max_lines,
            },
        }
    )
    next_actions = ["fs_head", "fs_cat", "fs_stat"] if preview["truncated"] or allow_full else ["fs_head", "fs_stat"]
    return ok_payload(command, path_str, "file", data, next_actions)


def read_preview(path: Path, max_bytes: int, max_lines: int) -> dict[str, Any]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise CliError("READ_ERROR", str(exc), "file") from exc

    truncated = len(raw) > max_bytes
    raw = raw[:max_bytes]
    decoded = raw.decode("utf-8", errors="replace")
    lines = decoded.splitlines(keepends=True)
    if len(lines) > max_lines:
        decoded = "".join(lines[:max_lines])
        truncated = True
    return {"content": decoded, "truncated": truncated}


def count_lines(path: Path) -> int:
    count = 0
    saw_bytes = False
    last_byte = b""
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(8192), b""):
                saw_bytes = True
                count += chunk.count(b"\n")
                last_byte = chunk[-1:]
    except OSError as exc:
        raise CliError("READ_ERROR", str(exc), "file") from exc
    if saw_bytes and last_byte != b"\n":
        count += 1
    return count


def list_directory(path: Path, hidden: bool, long_mode: bool, limit: int) -> tuple[list[dict[str, Any]], bool]:
    try:
        entries = sorted(path.iterdir(), key=lambda item: item.name)
    except PermissionError as exc:
        raise CliError("PERMISSION_DENIED", str(exc), "directory") from exc
    except OSError as exc:
        raise CliError("READ_ERROR", str(exc), "directory") from exc

    visible = []
    for entry in entries:
        if not hidden and entry.name.startswith("."):
            continue
        visible.append(entry)

    truncated = len(visible) > limit
    selected = visible[:limit]
    payload = [directory_entry_payload(entry, long_mode) for entry in selected]
    return payload, truncated


def directory_entry_payload(entry: Path, long_mode: bool) -> dict[str, Any]:
    info = inspect_path(str(entry))
    payload: dict[str, Any] = {
        "name": entry.name,
        "path": str(entry.resolve(strict=False)),
        "kind": info.kind,
        "ext": "" if info.kind != "file" else entry.suffix,
    }
    if long_mode:
        payload["size"] = stat_size(info.stat_result)
        payload["mtime"] = iso_mtime(info.stat_result)
    return payload


def find_matches(root: Path, pattern: str | None, wanted_type: str | None, max_depth: int | None, limit: int) -> tuple[list[dict[str, Any]], bool]:
    matches: list[dict[str, Any]] = []
    truncated = False
    root_depth = len(root.parts)

    for current_root, dirnames, filenames in os.walk(root):
        current_path = Path(current_root)
        depth = len(current_path.parts) - root_depth
        if max_depth is not None and depth >= max_depth:
            dirnames[:] = []

        if wanted_type in (None, "d"):
            for name in sorted(dirnames):
                full_path = current_path / name
                if pattern and not fnmatch.fnmatch(name, pattern):
                    continue
                matches.append({"path": str(full_path.resolve(strict=False)), "kind": "directory"})
                if len(matches) >= limit:
                    return matches, True

        if wanted_type in (None, "f"):
            for name in sorted(filenames):
                full_path = current_path / name
                if pattern and not fnmatch.fnmatch(name, pattern):
                    continue
                matches.append({"path": str(full_path.resolve(strict=False)), "kind": "file"})
                if len(matches) >= limit:
                    return matches, True

    return matches, truncated


def head_text(command: str, path_str: str, info: FsInfo, lines: int) -> dict[str, Any]:
    mime = detect_mime(info.path)
    if not looks_like_text(info.path, mime):
        return error_payload(command, path_str, "file", "BINARY_FILE", "refusing to return raw binary content", ["fs_stat"])

    collected: list[str] = []
    truncated = False
    try:
        with info.path.open("r", encoding="utf-8", errors="replace") as handle:
            for idx, line in enumerate(handle):
                if idx >= lines:
                    truncated = True
                    break
                collected.append(line)
    except OSError as exc:
        raise CliError("READ_ERROR", str(exc), "file") from exc

    content = "".join(collected)
    data = base_metadata(info)
    data.update(
        {
            "mime": mime,
            "binary": False,
            "encoding": "utf-8",
            "content": content,
            "content_preview": content,
            "truncated": truncated,
            "line_count": count_lines(info.path),
            "limit": {"max_lines": lines},
        }
    )
    return ok_payload(command, path_str, "file", data, ["fs_cat", "fs_stat"])


def cat_text(command: str, path_str: str, info: FsInfo, max_bytes: int) -> dict[str, Any]:
    mime = detect_mime(info.path)
    if not looks_like_text(info.path, mime):
        return error_payload(command, path_str, "file", "BINARY_FILE", "refusing to return raw binary content", ["fs_stat"])

    size = stat_size(info.stat_result) or 0
    if size > max_bytes:
        return error_payload(command, path_str, "file", "FILE_TOO_LARGE", "file exceeds max read size", ["fs_head", "fs_stat"])

    try:
        content = info.path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise CliError("READ_ERROR", str(exc), "file") from exc

    data = base_metadata(info)
    data.update(
        {
            "mime": mime,
            "binary": False,
            "encoding": "utf-8",
            "content": content,
            "content_preview": content,
            "truncated": False,
            "line_count": count_lines(info.path),
            "limit": {"max_bytes": max_bytes},
        }
    )
    return ok_payload(command, path_str, "file", data, ["fs_stat"])


def positive_int(value: int, option_name: str) -> int:
    if value <= 0:
        raise CliError("INVALID_ARGUMENT", f"{option_name} must be a positive integer")
    return value


def ok_payload(command: str, path: str, kind: str, data: dict[str, Any], next_actions: list[str]) -> dict[str, Any]:
    return {
        "ok": True,
        "cmd": command,
        "path": path,
        "kind": kind,
        "data": data,
        "error": None,
        "next_actions": next_actions,
    }


def error_payload(command: str, path: str, kind: str, code: str, message: str, next_actions: list[str]) -> dict[str, Any]:
    return {
        "ok": False,
        "cmd": command,
        "path": path,
        "kind": kind,
        "data": None,
        "error": {
            "code": code,
            "message": message,
        },
        "next_actions": next_actions,
    }


def emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))


def emit_error(command: str, path: str, kind: str, code: str, message: str, next_actions: list[str]) -> None:
    emit(error_payload(command, path, kind, code, message, next_actions))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
