#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

assert_json_expr() {
  local json="$1"
  local expr="$2"

  JSON_INPUT="$json" python3 - "$expr" <<'PY'
import json
import os
import sys

expr = sys.argv[1]
data = json.loads(os.environ["JSON_INPUT"])
safe_builtins = {"any": any, "all": all, "len": len}
if not eval(expr, {"__builtins__": {}}, {"data": data, **safe_builtins}):
    raise SystemExit(1)
PY
}

run_cmd() {
  local script_name="$1"
  shift
  local output
  set +e
  output="$("${ROOT_DIR}/scripts/${script_name}" "$@")"
  set -e
  printf '%s' "$output"
}

mkdir -p "${TMP_DIR}/subdir"
printf 'hello\nworld\n' > "${TMP_DIR}/hello.txt"
printf 'lonely line' > "${TMP_DIR}/single-line.txt"
printf 'secret\n' > "${TMP_DIR}/.hidden.txt"
printf '\x89PNG\r\n\x1a\n' > "${TMP_DIR}/image.bin"
TMP_DIR="$TMP_DIR" python3 - <<'PY'
from pathlib import Path
import os

Path(os.environ["TMP_DIR"], "large.txt").write_text("x" * 70000, encoding="utf-8")
PY

missing_json="$(run_cmd fs_read "${TMP_DIR}/missing.txt")"
assert_json_expr "$missing_json" 'data["ok"] is False and data["error"]["code"] == "NOT_FOUND"'

dir_json="$(run_cmd fs_read "${TMP_DIR}")"
assert_json_expr "$dir_json" 'data["ok"] is True and data["kind"] == "directory" and data["data"]["entry_count"] >= 2'

file_json="$(run_cmd fs_read "${TMP_DIR}/hello.txt")"
assert_json_expr "$file_json" 'data["ok"] is True and data["kind"] == "file" and data["data"]["content_preview"].startswith("hello")'

single_line_json="$(run_cmd fs_read "${TMP_DIR}/single-line.txt")"
assert_json_expr "$single_line_json" 'data["ok"] is True and data["data"]["line_count"] == 1'

binary_json="$(run_cmd fs_read "${TMP_DIR}/image.bin")"
assert_json_expr "$binary_json" 'data["ok"] is True and data["data"]["binary"] is True'

ls_error_json="$(run_cmd fs_ls "${TMP_DIR}/hello.txt")"
assert_json_expr "$ls_error_json" 'data["ok"] is False and data["error"]["code"] == "NOT_DIRECTORY"'

hidden_ls_json="$(run_cmd fs_ls "${TMP_DIR}" --hidden)"
assert_json_expr "$hidden_ls_json" 'data["ok"] is True and any(entry["name"] == ".hidden.txt" for entry in data["data"]["entries"])'

head_json="$(run_cmd fs_head "${TMP_DIR}/hello.txt" --lines 1)"
assert_json_expr "$head_json" 'data["ok"] is True and data["data"]["content"] == "hello\n"'

cat_json="$(run_cmd fs_cat "${TMP_DIR}/hello.txt")"
assert_json_expr "$cat_json" 'data["ok"] is True and data["data"]["content"] == "hello\nworld\n"'

large_read_json="$(run_cmd fs_read "${TMP_DIR}/large.txt")"
assert_json_expr "$large_read_json" 'data["ok"] is True and data["data"]["truncated"] is True'

large_cat_json="$(run_cmd fs_cat "${TMP_DIR}/large.txt" --max-bytes 1024)"
assert_json_expr "$large_cat_json" 'data["ok"] is False and data["error"]["code"] == "FILE_TOO_LARGE"'

find_json="$(run_cmd fs_find "${TMP_DIR}" --name "*.txt" --type f)"
assert_json_expr "$find_json" 'data["ok"] is True and data["data"]["count"] >= 4 and any(match["path"].endswith("/hello.txt") for match in data["data"]["matches"])'

stat_json="$(run_cmd fs_stat "${TMP_DIR}/hello.txt")"
assert_json_expr "$stat_json" 'data["ok"] is True and data["kind"] == "file" and data["data"]["mime"] in ("text/plain", "text/plain; charset=us-ascii", "text/plain; charset=utf-8")'

echo "All FS API tests passed"
