#!/usr/bin/env python3
"""测试夹具边界与 SQL 命名静态核对（IDHA-03、IDHA-08、D10、用户 SQL 命名裁决）。

只做静态断言：每逻辑库恰一份 schema.sql、无别名、SQL 与评审稿无本变更改写、
02 规范与归档正文无本变更改写，且所有缺夹具引用都已在登记台账精确到行。
静态核对不作联签、真实联验或放行证据。
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC_ROOT = ROOT.parent / "dashu-document"
REFERENCE = re.compile(
    r"\.\./\.\./schema/[A-Za-z0-9_./-]*|candidate/[A-Za-z0-9_./-]*\.sql|"
    r"[A-Za-z0-9_./-]*internal/task-coordinator[A-Za-z0-9_./-]*"
)
# 基线时已存在的、与本变更无关的评审稿差异；新增任何评审稿 diff 都判为违规。
BASELINE_YAML_DIFF = {"openapi.platform-verification-pilot.yaml"}
# `dashu-document` 基线时已存在、与本变更无关的两处未提交差异。
BASELINE_DOC_DIFF = {
    "01-技术方案/大树总体技术方案-正式版-V3.5.md",
    "02-约束规范/04 - 代码组织与分层规范 V1.0（评审稿）.md",
}
SQL_FILES = (
    "database/identity_auth/schema.sql",
    "database/employee_org_sync/schema.sql",
)


def git(*args: str, cwd: Path = ROOT) -> str:
    """读取 git 输出；失败时返回空串，由调用方按违规处理。"""
    result = subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=cwd, capture_output=True, text=True, check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def changed(*args: str, cwd: Path = ROOT) -> set[str]:
    """返回相对 HEAD 的已跟踪差异文件名集合。"""
    return set(git("diff", "--name-only", "HEAD", "--", *args, cwd=cwd).splitlines())


def references() -> dict[str, set[str]]:
    """枚举 Go 代码中对已删除夹具与外部目录的引用，精确到文件行号。"""
    result: dict[str, set[str]] = {}
    for path in sorted(ROOT.rglob("*.go")):
        if ".git" in path.parts:
            continue
        name = path.relative_to(ROOT).as_posix()
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for match in REFERENCE.findall(line):
                result.setdefault(f"{name}:{number}", set()).add(match)
    return result


def check_database_names() -> list[str]:
    """每逻辑库恰一份 schema.sql，且不存在 <库名>.sql 等并行入口。"""
    issues: list[str] = []
    for directory in sorted((ROOT / "database").iterdir()):
        if not directory.is_dir():
            continue
        sql = sorted(p.name for p in directory.glob("*.sql"))
        if sql != ["schema.sql"]:
            issues.append(f"{directory.name} 库 SQL 清单不是恰一份 schema.sql：{sql}")
        if (directory / f"{directory.name}.sql").exists():
            issues.append(f"{directory.name} 库出现 <库名>.sql 别名")
    for alias in ("identity_auth.sql", "employee_org_sync.sql"):
        if list((ROOT / "database").rglob(alias)):
            issues.append(f"database 下出现归档别名 {alias}")
    return issues


def check_untouched() -> list[str]:
    """核对 SQL、评审稿与正式文档正文未被本变更改写。"""
    issues: list[str] = []
    if changed(*SQL_FILES):
        issues.append(f"两份基线 SQL 出现改写：{sorted(changed(*SQL_FILES))}")
    yaml_files = sorted(p.name for p in ROOT.glob("openapi.*.yaml"))
    if len(yaml_files) != 10:
        issues.append(f"评审稿数量 {len(yaml_files)} 与登记的 10 份不一致")
    extra = changed("openapi.*.yaml") - BASELINE_YAML_DIFF
    if extra:
        issues.append(f"评审稿出现本变更改写：{sorted(extra)}")
    doc_diff = changed(cwd=DOC_ROOT)
    if doc_diff - BASELINE_DOC_DIFF:
        issues.append(f"正式文档出现本变更改写：{sorted(doc_diff - BASELINE_DOC_DIFF)}")
    return issues


def check_register() -> tuple[list[str], int]:
    """所有引用都必须在台账中精确到文件行号登记。"""
    path = ROOT / "docs" / "fixture-blockers.md"
    if not path.is_file():
        return ["缺少夹具阻塞登记台账 docs/fixture-blockers.md"], 0
    text = path.read_text(encoding="utf-8")
    all_refs = references()
    issues = [f"未精确登记引用 {key}（{sorted(value)}）"
              for key, value in sorted(all_refs.items()) if key not in text]
    return issues, len(all_refs)


def main() -> int:
    """汇总违规并打印可复验摘要。"""
    issues = check_database_names() + check_untouched()
    register_issues, count = check_register()
    issues += register_issues
    for issue in issues:
        print(issue, file=sys.stderr)
    print(f"夹具引用 {count} 处，SQL 库 {len(list((ROOT / 'database').iterdir()))} 个，"
          f"评审稿 {len(list(ROOT.glob('openapi.*.yaml')))} 份，违规 {len(issues)} 项")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
