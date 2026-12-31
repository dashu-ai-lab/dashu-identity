#!/usr/bin/env python3
"""Identity 开发线 Go 质量静态门禁（04 规范 §5、设计 D13、IDHA-04）。

只检查本变更新增／修改的手写 Go 文件，存量清单见 docs/style-baseline.txt；
逐项核对 gofmt、行宽、函数长度、简体中文有效注释、具名常量、表驱动 t.Run
与禁用 gomonkey，任一违规非零退出。静态核对不作联签、真实联验或放行证据。
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_COLUMNS = 120
MAX_FUNCTION_LINES = 80
MIN_COMMENT_RATIO = 0.30
CJK = re.compile(r"[\u4e00-\u9fff]")
BANNED = re.compile(r"gomonkey|github\.com/agiledragon")
UNNAMED_CONSTANT = re.compile(r"(?<![\w.])\d{3,}(?![\w.])")


def baseline_files() -> set[str]:
    """读取开工前存量 Go 文件清单，只让本变更的手写代码进入门禁。"""
    path = ROOT / "docs" / "style-baseline.txt"
    if not path.is_file():
        return set()
    return {
        line.strip() for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    }


def changed_go_files() -> list[Path]:
    """以 git 差异与未跟踪文件界定范围，再剔除存量清单。"""
    tracked = subprocess.run(
        ["git", "diff", "--name-only", "HEAD", "--", "*.go"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    ).stdout.splitlines()
    untracked = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "--", "*.go"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    ).stdout.splitlines()
    baseline = baseline_files()
    names = sorted(set(tracked) | set(untracked))
    return [
        path for name in names
        if name not in baseline and (path := ROOT / name).is_file() and path.suffix == ".go"
    ]


def strip_line_comment(line: str) -> str:
    """剥离字符串字面量之外的行注释，避免把网址误判为代码。"""
    quote: str | None = None
    for index, char in enumerate(line):
        if quote:
            if char == quote and (quote == "`" or line[index - 1] != "\\"):
                quote = None
        elif char in ('"', "'", "`"):
            quote = char
        elif line[index:index + 2] == "//":
            return line[:index]
    return line


def function_lengths(lines: list[str]) -> list[tuple[int, int]]:
    """按花括号配平统计函数物理行，含空行与注释。"""
    result: list[tuple[int, int]] = []
    start: int | None = None
    depth = 0
    for number, line in enumerate(lines, 1):
        if start is None and re.match(r"^\s*func\s", line):
            start, depth = number, 0
        if start is not None:
            depth += line.count("{") - line.count("}")
            if depth <= 0 and "{" in "".join(lines[start - 1:number]):
                result.append((start, number - start + 1))
                start = None
    return result


def check_file(path: Path) -> list[str]:
    """汇总单个文件的行宽、函数长度、中文注释、常量与表驱动违规。"""
    name = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)
    issues: list[str] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, 1):
        columns = len(line.expandtabs(8))
        if columns > MAX_COLUMNS:
            issues.append(f"{name}:{number} 行宽 {columns} 超过 {MAX_COLUMNS} 列")
        if BANNED.search(line):
            issues.append(f"{name}:{number} 禁用运行时打桩依赖")
    for number, length in function_lengths(lines):
        if length > MAX_FUNCTION_LINES:
            issues.append(f"{name}:{number} 函数 {length} 行超过 {MAX_FUNCTION_LINES} 行")
    # 业务常值须在 const/var 块具名声明，测试文件中的期望值不作此要求。
    if not name.endswith("_test.go"):
        in_block = False
        for number, line in enumerate(lines, 1):
            stripped = strip_line_comment(line).strip()
            if stripped.startswith(("const (", "const\t(", "var (", "var\t(")):
                in_block = True
            elif in_block and stripped == ")":
                in_block = False
            if in_block or not stripped or stripped.startswith("//"):
                continue
            if UNNAMED_CONSTANT.search(stripped):
                issues.append(f"{name}:{number} 未具名的业务数字常量")
    # 新增测试须采用表驱动 t.Run，便于逐项定位失败用例。
    if name.endswith("_test.go") and "t.Run(" not in "\n".join(lines):
        issues.append(f"{name} 缺少表驱动 t.Run 子测试")
    return issues


def comment_ratio(files: list[Path]) -> list[str]:
    """按模块（目录）汇总手写生产 Go 代码的简体中文有效注释比例。"""
    # 04 §5 的口径是「手写生产 Go 代码按模块评审」，测试与日志不计入。
    modules: dict[Path, tuple[int, int]] = {}
    for path in files:
        if path.name.endswith("_test.go"):
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        nonempty = [line for line in lines if line.strip()]
        comments = [
            line for line in nonempty
            if line.strip().startswith("//") and CJK.search(line) and not line.strip().startswith("//go:")
        ]
        total, chinese = modules.get(path.parent, (0, 0))
        modules[path.parent] = (total + len(nonempty), chinese + len(comments))
    issues: list[str] = []
    for directory, (total, chinese) in sorted(modules.items()):
        if not total:
            continue
        ratio = chinese / total
        if ratio < MIN_COMMENT_RATIO:
            label = directory.relative_to(ROOT) if directory.is_relative_to(ROOT) else directory
            issues.append(f"{label} 模块简体中文有效注释 {ratio:.1%} 低于 30%")
    return issues


def main() -> int:
    """执行 gofmt 与逐文件检查，存在违规即以非零码退出。"""
    parser = argparse.ArgumentParser(description="检查本变更新增／修改的手写 Go 代码")
    parser.add_argument("--files", nargs="*", help="显式指定待检查文件，用于注入反例验证")
    args = parser.parse_args()
    files = [Path(f).resolve() for f in args.files] if args.files is not None else changed_go_files()
    files = [f for f in files if f.suffix == ".go" and f.is_file()]
    issues: list[str] = []
    if files:
        result = subprocess.run(
            ["gofmt", "-l", *map(str, files)], capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            issues.append(f"gofmt 解析失败：{result.stderr.strip()}")
        elif result.stdout.strip():
            issues.append(f"gofmt 未格式化：{result.stdout.strip()}")
    for path in files:
        issues.extend(check_file(path))
    issues.extend(comment_ratio(files))
    for issue in issues:
        print(issue, file=sys.stderr)
    print(f"检查 {len(files)} 个 Go 文件，违规 {len(issues)} 项")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
