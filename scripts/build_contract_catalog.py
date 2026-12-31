#!/usr/bin/env python3
"""逐操作契约目录（IDCA-01、设计 D3）：从正式协议与 10 份评审稿生成可复验目录。

目录只做静态标注，不注册路由、不生成客户端、不改正式文档；`--check` 模式
重新解析来源并核对目录完整性、四类状态、6 项 P0-BG 与同路径分支结论隔离。
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DOC_ROOT = ROOT.parent / "dashu-document"
PROTOCOL = DOC_ROOT / "03-接口协议/01-平台权威契约/身份认证服务 API 协议-正式版-V1.md"
CATALOG = ROOT / "docs" / "contract-catalog.md"
YAML_FILES = sorted(ROOT.glob("openapi.*.yaml"))
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
P0_BG_STATUS = "P0-BG 已通过设计审核"
PILOT_STATUS = "仅试点基线"
REVIEW_STATUS = "待独立审核"
CANDIDATE_STATUS = "候选默认关闭"
FOUR_STATUSES = (P0_BG_STATUS, PILOT_STATUS, REVIEW_STATUS, CANDIDATE_STATUS)
# IDCA-01 场景点名必须保持候选默认关闭的路径前缀。
CANDIDATE_PREFIXES = ("/api/v1/identity/web/", "/internal/v1/identity/web/",
                      "/worker-claim-admissions", "/worker-execution-read-credentials")
# 同路径 WORKER/TASK 与 WORKFLOW／通用草案分支不得共享审核结论。
BRANCH_PATHS = ("/internal/v1/identity/runtime-delegations",
                "/internal/v1/identity/gateway-token-exchanges",
                "/internal/v1/identity/gateway-token-verifications")


def yaml_operations() -> dict[tuple[str, str], list[str]]:
    """按 (方法, 路径) 汇总 10 份评审稿的 operationId。"""
    result: dict[tuple[str, str], list[str]] = {}
    for path in YAML_FILES:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        for url, item in (data.get("paths") or {}).items():
            for method, spec in item.items():
                if method.lower() not in HTTP_METHODS or not isinstance(spec, dict):
                    continue
                key = (method.upper(), url)
                operation = spec.get("operationId")
                if operation and operation not in result.setdefault(key, []):
                    result[key].append(operation)
    return result


def protocol_headings() -> dict[tuple[str, str], list[str]]:
    """解析 API 协议 V1 的逐接口定义标题，取 operationId 与方法／路径。"""
    result: dict[tuple[str, str], list[str]] = {}
    pattern = re.compile(r"^### [\dA-Za-z.]+\s+([A-Za-z][\w]*)\s+·\s+(.+)$")
    for line in PROTOCOL.read_text(encoding="utf-8").splitlines():
        match = pattern.match(line)
        if not match:
            continue
        operation, rest = match.group(1), match.group(2).strip()
        methods = re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\b", rest)
        paths = re.findall(r"(/[A-Za-z0-9_{}/.-]+)", rest)
        if not methods or not paths:
            continue
        for method in methods:
            key = (method, paths[0])
            if operation not in result.setdefault(key, []):
                result[key].append(operation)
    return result


def split_table_row(line: str) -> list[str] | None:
    """把 Markdown 表格行拆成去除反引号的单元格。"""
    if not line.startswith("|") or line.startswith("|---"):
        return None
    return [cell.strip().replace("`", "") for cell in line.strip().strip("|").split("|")]


def status_tables() -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str]]]:
    """读取协议 V1 的两张接口级审核状态表，返回 (方法, 路径, 状态, 分支/范围)。"""
    text = PROTOCOL.read_text(encoding="utf-8")
    p0, others = [], []
    section = ""
    for line in text.splitlines():
        if line.startswith("### 已通过设计审核"):
            section = "p0"
        elif line.startswith("### 其他接口"):
            section = "other"
        elif line.startswith("## ") and section:
            section = ""
        cells = split_table_row(line)
        if not section or not cells or len(cells) < 2:
            continue
        target = cells[0]
        methods = re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\b", target)
        paths = re.findall(r"(/[A-Za-z0-9_{}/.-]+)", target)
        if not methods or not paths:
            continue
        ref = cells[2] if len(cells) > 2 else ""
        branch = cells[1] + (f"（{ref}）" if section == "p0" and ref else "") if section == "p0" else ref
        status = P0_BG_STATUS if section == "p0" else cells[1]
        for method in methods:
            row = (method, paths[0], status, branch)
            (p0 if section == "p0" else others).append(row)
    return p0, others


def candidate_switch(method: str, path: str, branch: str) -> str:
    """按 gate-pending.md 的候选 ID 标注隔离装配点，非候选固定为 —。"""
    switches: list[str] = []
    if path.startswith(("/api/v1/identity/web/", "/internal/v1/identity/web/")):
        switches.append("WEB_ADMIN_1A")
        if "session" in path or "X-Web-Context" in branch:
            switches.append("WEB_CONTEXT_409003")
    if "worker-claim-admissions" in path or "worker-execution-read-credentials" in path:
        switches += ["P0_BG_TARGET_V1", "WORKER_CLAIM_ADMISSIONS"]
    if path == "/internal/v1/identity/workflow-input-verifications":
        switches.append("W1_AUDIENCE_MIGRATION")
    if "/directory/" in path:
        switches.append("DIRECTORY_CANDIDATES")
    if path == "/api/v1/identity/login-providers" and "tenant_kind" in branch:
        switches.append("TENANT_KIND")
    return "/".join(dict.fromkeys(switches)) or "—"


def build_rows() -> list[dict[str, str]]:
    """按 (方法, 路径, 契约分支) 去重合并来源，生成目录行。"""
    operations = yaml_operations()
    headings = protocol_headings()
    p0, others = status_tables()
    rows: dict[tuple[str, str, str], dict[str, str]] = {}

    def add(method: str, path: str, status: str, branch: str, source: str) -> dict[str, str]:
        """插入或合并一行，operationId 与来源按并集累积。"""
        key = (method, path, branch)
        row = rows.setdefault(key, {"method": method, "path": path, "status": status,
                                    "branch": branch, "operations": [], "sources": []})
        for operation in operations.get((method, path), []) + headings.get((method, path), []):
            if operation not in row["operations"]:
                row["operations"].append(operation)
        if source not in row["sources"]:
            row["sources"].append(source)
        if status == CANDIDATE_STATUS:
            row["status"] = status
        return row

    for method, path, status, branch in p0:
        add(method, path, status, branch, "API 协议 V1 接口级审核状态（P0-BG）")
    for method, path, status, branch in others:
        candidate = path.startswith(CANDIDATE_PREFIXES)
        add(method, path, CANDIDATE_STATUS if candidate else status, branch,
            "API 协议 V1 接口级审核状态")
    for (method, path), names in operations.items():
        source = next((p.name for p in YAML_FILES
                       if any(name in yaml.safe_load(p.read_text(encoding="utf-8")).get("paths", {}).get(path, {}).get(method.lower(), {}).get("operationId", "")
                              for name in names)), "openapi.*.yaml")
        candidate = path.startswith(CANDIDATE_PREFIXES)
        branch = "评审稿目标／候选线规" if candidate else "评审稿线规，状态以协议 V1 接口级审核状态为准"
        add(method, path, CANDIDATE_STATUS if candidate else REVIEW_STATUS, branch, source)
    for method, path in headings:
        add(method, path, REVIEW_STATUS, "逐接口定义，状态以协议 V1 接口级审核状态为准",
            "API 协议 V1 逐接口定义")
    # IDCA-01 场景点名的候选入口显式登记，即使评审稿尚未给出 operationId。
    add("POST", "/internal/v1/identity/worker-claim-admissions", CANDIDATE_STATUS,
        "Worker 领取准入候选受众，不注册、不生成生产客户端", "IDCA-01 候选路径上架场景")
    add("GET", "/api/v1/identity/web/*", CANDIDATE_STATUS,
        "Web §1A 十项候选路由族，不注册、不生成生产客户端", "IDCA-01 候选路径上架场景")
    result = []
    for row in rows.values():
        result.append({**row,
                       "operations": "/".join(row["operations"]) or "—（逐接口定义与评审稿均未登记）",
                       "sources": "/".join(sorted(row["sources"])),
                       "switch": candidate_switch(row["method"], row["path"], row["branch"])})
    return sorted(result, key=lambda r: (r["path"], r["method"], r["status"], r["branch"]))


def render(rows: list[dict[str, str]]) -> str:
    """渲染目录文档，含口径说明与统计摘要。"""
    counts = {status: sum(1 for row in rows if row["status"] == status) for status in FOUR_STATUSES}
    lines = [
        "# 逐操作契约目录（IDCA-01／D3）", "",
        "本目录由 `scripts/build_contract_catalog.py` 从 [身份认证服务 API 协议 V1](<../../../dashu-document/03-接口协议/01-平台权威契约/身份认证服务 API 协议-正式版-V1.md>) "
        "§接口级审核状态、逐接口定义标题与 10 个 `openapi.*.yaml` 评审稿生成，未改写任何正式文档或评审稿。"
        "审核状态以正式协议为权威口径；目录只作静态标注，不注册路由、不生成生产客户端，不作联签、真实联验或放行证据。", "",
        f"- 目录行 {len(rows)} 条；四类状态：" + "、".join(f"{k} {v} 条" for k, v in counts.items()) + "。",
        "- 6 项 P0-BG 分支仅为设计审核通过的开发基线，均未通过上线验收；范围限隔离受管环境、单模型、"
        "`BACKGROUND`、`runtime_resources=[]`。",
        "- 同路径 WORKER/TASK 与 WORKFLOW／通用草案分支分行登记，不共享审核结论；"
        "候选开关 ID 与 `docs/gate-pending.md`／`internal/identity/gates.go` 一致，状态恒为 `GATE_PENDING`。",
        "- 复验：`python3 scripts/build_contract_catalog.py --check`。", "",
        "| 方法 | 路径 | operationId | 契约分支 | 审核状态 | 候选开关 | 来源 |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        cells = (row["method"], row["path"], row["operations"], row["branch"],
                 row["status"], row["switch"], row["sources"])
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    lines.append("")
    return "\n".join(lines)


def check(rows: list[dict[str, str]], text: str) -> list[str]:
    """核对目录完整性、四类状态、6 项 P0-BG 与同路径分支结论隔离。"""
    issues: list[str] = []
    if render(rows) != text:
        issues.append("目录内容与来源解析结果不一致，请重新生成")
    for status in FOUR_STATUSES:
        if not any(row["status"] == status for row in rows):
            issues.append(f"缺少审核状态类别 {status}")
    p0 = [row for row in rows if row["status"] == P0_BG_STATUS]
    if len(p0) != 6:
        issues.append(f"P0-BG 分支 {len(p0)} 条，应为 6 条")
    expected_operations = set()
    for names in yaml_operations().values():
        expected_operations.update(names)
    for names in protocol_headings().values():
        expected_operations.update(names)
    listed = {name for row in rows for name in row["operations"].split("/")}
    missing = expected_operations - listed
    if missing:
        issues.append(f"operationId 未覆盖：{sorted(missing)}")
    for path in BRANCH_PATHS:
        statuses = {row["status"] for row in rows if row["path"] == path}
        if P0_BG_STATUS not in statuses or REVIEW_STATUS not in statuses:
            issues.append(f"{path} 缺少 WORKER/TASK 与 WORKFLOW 分支结论隔离")
    for row in rows:
        if row["status"] == CANDIDATE_STATUS and row["switch"] == "—":
            issues.append(f"候选默认关闭行缺少候选开关：{row['path']}")
    return issues


def main() -> int:
    """生成目录或在 --check 模式下只做核对。"""
    parser = argparse.ArgumentParser(description="生成／核对逐操作契约目录")
    parser.add_argument("--check", action="store_true", help="只核对现有目录")
    args = parser.parse_args()
    rows = build_rows()
    if args.check:
        if not CATALOG.is_file():
            print("缺少 docs/contract-catalog.md", file=sys.stderr)
            return 1
        issues = check(rows, CATALOG.read_text(encoding="utf-8"))
        for issue in issues:
            print(issue, file=sys.stderr)
        print(f"目录 {len(rows)} 行，评审稿 {len(YAML_FILES)} 份，违规 {len(issues)} 项")
        return 1 if issues else 0
    CATALOG.write_text(render(rows), encoding="utf-8")
    print(f"已生成 {CATALOG.relative_to(ROOT)}，{len(rows)} 行")
    return 0


if __name__ == "__main__":
    sys.exit(main())
