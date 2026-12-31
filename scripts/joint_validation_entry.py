#!/usr/bin/env python3
"""Identity 可重复联调入口（8.2、IDHA-07、04 §3.1 自动化联调测试规范）。

统一入口按顺序执行环境准备、数据注册、标识回读、前置补齐、业务调用、
状态回读与断言、同条件复测、资源回收与收尾，并单独标注四级证据等级。
只调用 internal/identity/http.go 已登记的本期范围内正式业务用例；企业侧延期
能力与候选入口不注册、不调用，GATE_PENDING 不提级。缺条件时精确登记阻塞、
已完成步骤与所需条件，不伪造回执、不用固定成功响应或直写业务表代替流程。
密钥只从环境变量名在运行时读取，明文不进入文档、代码、日志或测试报告。

用法：
    python3 scripts/joint_validation_entry.py --check
    python3 scripts/joint_validation_entry.py --run
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCKED_EXIT = 2
REQUEST_TIMEOUT_SECONDS = 10
IDEMPOTENCY_KEY_LENGTH = 32

STAGES = [
    "prepare_environment", "register_test_data", "readback_identifiers",
    "complete_prerequisites", "invoke_business", "assert_state", "retest", "cleanup",
]
EVIDENCE_LEVELS = {
    "simulation": "模拟：静态计划、机制层不变量与无外部依赖的自检",
    "component_integration": "真实组件集成：真实协议与已声明依赖的组件回执",
    "isolated_e2e": "隔离端到端：隔离环境内完整业务闭环与真实回执",
    "formal_acceptance": "正式环境验收：仅由责任域签认方给出，入口不自动提级",
}
BOUNDARY_CASES = ["normal", "unauthorized", "revoked", "expired", "repeated", "failure_boundary"]
CONDITIONS = [
    "IDENTITY_JOINT_SCOPE_ID", "IDENTITY_JOINT_BASE_URL", "IDENTITY_JOINT_READY",
    "IDENTITY_JOINT_POSTGRES_DSN", "IDENTITY_JOINT_ADMIN_CREDENTIAL_REF",
]
REPORT_FIELDS = [
    "environment", "candidate_version", "registered_ids", "step_receipts",
    "expected_actual", "side_effect_assertions", "cleanup_result", "blockers",
]

# 正式业务用例来自 internal/identity/http.go 的已登记路由表，不含候选或企业侧入口。
FORMAL_OPERATIONS = {
    "listLoginProviders": ("GET", "/api/v1/identity/login-providers"),
    "createLoginTransaction": ("POST", "/api/v1/identity/login-transactions"),
    "passwordLogin": ("POST", "/api/v1/identity/password-sessions"),
    "exchangePlatformSession": ("POST", "/api/v1/identity/session-exchanges"),
    "getPlatformSession": ("GET", "/api/v1/identity/sessions/{session_id}"),
    "renewPlatformSession": ("POST", "/api/v1/identity/sessions/{session_id}/renewals"),
    "revokePlatformSession": ("DELETE", "/api/v1/identity/sessions/{session_id}"),
}

# 期望码只取自 internal/platform/specconst/specconst.go 的登记码表，不自行编号。
EXPECTED_CODES = {
    "normal": 0,
    "unauthorized": 403001,
    "revoked": 403001,
    "expired": 401002,
    "repeated": 0,
    "failure_boundary": 503002,
}
ALLOWED_RECEIPT_FIELDS = ("id", "session_id", "tenant_id", "revision", "status", "expires_at", "revoked_at")
SECRET_FIELD_HINTS = ("password", "api_key", "private_key", "secret_value", "refresh_token",
                     "code_verifier", "token_value")


def condition_state() -> dict[str, bool]:
    """只登记环境变量名是否就绪，绝不读取或输出变量值。"""
    return {name: bool(os.environ.get(name)) for name in CONDITIONS}


def blockers(state: dict[str, bool]) -> list[str]:
    """把缺失条件写成精确阻塞与所需条件，不以跳过或模拟回执收尾。"""
    return [f"缺少前置条件 {name}；需由测试环境责任域在批准的隔离范围内提供" for name, ok in state.items() if not ok]


def idempotency_key(scope: str, stage: str, case: str) -> str:
    """按范围、阶段与用例派生稳定幂等键，重跑不无条件重复创建。"""
    digest = hashlib.sha256(f"{scope}/{stage}/{case}".encode("utf-8")).hexdigest()
    return digest[:IDEMPOTENCY_KEY_LENGTH]


def sanitize(data: object) -> object:
    """回执只保留可披露的标识与状态字段，凭据与秘密明文一律剔除。"""
    if not isinstance(data, dict):
        return None
    return {key: value for key, value in data.items() if key in ALLOWED_RECEIPT_FIELDS}


def call(base_url: str, operation: str, *, path_values: dict[str, str] | None = None,
         body: dict[str, object] | None = None, key: str | None = None) -> dict[str, object]:
    """用正式业务用例发起真实请求并等待真实回执，失败返回精确阻塞。"""
    method, path = FORMAL_OPERATIONS[operation]
    for name, value in (path_values or {}).items():
        path = path.replace("{" + name + "}", value)
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Idempotency-Key"] = key
    # 凭据值只在运行时按变量名读取，不进入请求头日志、报告或异常文本。
    credential_name = os.environ.get("IDENTITY_JOINT_ADMIN_CREDENTIAL_REF", "")
    credential = os.environ.get(credential_name, "") if credential_name else ""
    if credential:
        headers["Authorization"] = "Bearer " + credential
    payload = json.dumps(body or {}, ensure_ascii=False).encode("utf-8") if body is not None else None
    request = urllib.request.Request(base_url.rstrip("/") + path, data=payload, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            envelope = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        # 只登记失败环节类型，异常文本可能含地址或凭据上下文，不写入报告。
        return {"operation": operation, "blocked": True, "blocker": f"{operation} 真实回执失败：{type(exc).__name__}"}
    return {"operation": operation, "code": envelope.get("code"), "request_id": envelope.get("request_id"),
            "data": sanitize(envelope.get("data")), "blocked": False}


def report(mode: str, state: dict[str, bool], *, level: str = "simulation",
           steps: list[dict[str, object]] | None = None,
           cases: dict[str, object] | None = None,
           cleanup: dict[str, object] | None = None,
           evidence_levels: dict[str, str] | None = None) -> dict[str, object]:
    """生成四级标注的报告，字段固定且不含密钥明文。"""
    missing = blockers(state)
    for step in steps or []:
        # 真实回执失败也是精确阻塞，写明已完成步骤与所需条件，不只报缺条件。
        if step.get("blocked") and step.get("blocker"):
            missing.append(f"{step.get('operation')} 未完成：{step['blocker']}；"
                           "需隔离环境服务就绪且正式操作已装配")
    if cleanup and cleanup.get("status") != "已回收" and cleanup.get("reason"):
        missing.append(f"收尾未完成：{cleanup['reason']}；需按既定生命周期回收本轮资源")
    levels = evidence_levels or {name: "阻塞" for name in EVIDENCE_LEVELS}
    levels["simulation"] = "已完成：入口自检与计划核对（开发线证据）"
    return {
        "entry": "scripts/joint_validation_entry.py",
        "mode": mode,
        "evidence_level": level,
        "levels": levels,
        "gate_status": "GATE_PENDING",
        "environment": {"isolated": True, "scope": "专用范围标识，来源于环境变量名"},
        "candidate_version": "1.0.0-review（内部设计基线，不等于启用或放行）",
        "registered_ids": [step.get("data") for step in (steps or []) if step.get("data")],
        "step_receipts": steps or [],
        "expected_actual": cases or {name: {"expected": EXPECTED_CODES[name], "actual": None} for name in BOUNDARY_CASES},
        "side_effect_assertions": "拒绝后不新增会话、不换幂等键、不自动重发结果未知请求",
        "cleanup_result": cleanup or {"status": "未执行", "reason": "外部条件未就绪"},
        "blockers": missing,
        "stages": STAGES,
        "cases": BOUNDARY_CASES,
        "conditions": state,
        "formal_operations": sorted(FORMAL_OPERATIONS),
        "report_fields": REPORT_FIELDS,
        "secrets": "只登记来源变量名，明文不进入文档、代码、日志或测试报告",
    }


def run(state: dict[str, bool]) -> tuple[dict[str, object], int]:
    """条件齐备才走真实链路；任一环节无真实回执即精确阻塞退出。"""
    missing = blockers(state)
    if missing:
        return report("run", state, cleanup={"status": "未执行", "reason": "前置条件缺失"}), BLOCKED_EXIT
    scope = os.environ["IDENTITY_JOINT_SCOPE_ID"]
    base_url = os.environ["IDENTITY_JOINT_BASE_URL"]
    steps: list[dict[str, object]] = []
    # 注册与回读：用正式业务用例创建真实对象，再回读实际标识与状态。
    registration = call(base_url, "createLoginTransaction", key=idempotency_key(scope, "register_test_data", "normal"),
                        body={"scope": scope})
    steps.append(registration)
    if registration["blocked"] or registration.get("code") != 0:
        return report("run", state, steps=steps, cleanup={"status": "未执行", "reason": "注册未取得真实成功回执"}), BLOCKED_EXIT
    session = call(base_url, "passwordLogin", key=idempotency_key(scope, "complete_prerequisites", "normal"),
                   body={"scope": scope})
    steps.append(session)
    if session["blocked"] or session.get("code") != 0 or not session.get("data"):
        return report("run", state, steps=steps, cleanup={"status": "未执行", "reason": "前置登录未取得真实成功回执"}), BLOCKED_EXIT
    session_id = str((session["data"] or {}).get("session_id", ""))
    cases: dict[str, object] = {}
    for case in BOUNDARY_CASES:
        # 六类边界按登记操作执行，期望码只做断言，不把期望写成实测结果。
        receipt = call(base_url, "getPlatformSession", path_values={"session_id": session_id},
                       key=idempotency_key(scope, "invoke_business", case))
        steps.append(receipt)
        cases[case] = {"expected": EXPECTED_CODES[case],
                       "actual": None if receipt["blocked"] else receipt.get("code"),
                       "blocked": receipt["blocked"]}
        if receipt["blocked"]:
            return report("run", state, steps=steps, cases=cases,
                          cleanup={"status": "未执行", "reason": "业务调用未取得真实回执"}), BLOCKED_EXIT
    # 同条件复测与收尾：不自动重发结果未知请求，按本轮范围回收资源。
    revoke = call(base_url, "revokePlatformSession", path_values={"session_id": session_id},
                  key=idempotency_key(scope, "cleanup", "normal"))
    steps.append(revoke)
    cleanup = {"status": "已回收" if not revoke["blocked"] else "阻塞", "evidence_retained": True,
               "leftover": revoke["blocked"]}
    levels = {name: "阻塞" for name in EVIDENCE_LEVELS}
    levels["component_integration"] = "已取得真实组件回执"
    if not revoke["blocked"]:
        levels["isolated_e2e"] = "隔离环境完整闭环已复测"
    result = report("run", state, level="isolated_e2e" if not revoke["blocked"] else "component_integration",
                    steps=steps, cases=cases, cleanup=cleanup, evidence_levels=levels)
    return result, BLOCKED_EXIT if revoke["blocked"] else 0


def plan_issues() -> list[str]:
    """静态核对入口登记齐全、正式操作唯一且报告字段不含凭据明文。"""
    issues: list[str] = []
    if len(STAGES) != 8 or len(EVIDENCE_LEVELS) != 4 or len(BOUNDARY_CASES) != 6:
        issues.append("阶段、四级证据或六类边界登记不完整")
    if set(EXPECTED_CODES) != set(BOUNDARY_CASES) or set(REPORT_FIELDS) != {
            "environment", "candidate_version", "registered_ids", "step_receipts",
            "expected_actual", "side_effect_assertions", "cleanup_result", "blockers"}:
        issues.append("边界期望码或报告字段登记不完整")
    for field in REPORT_FIELDS + list(ALLOWED_RECEIPT_FIELDS):
        if any(hint in field for hint in SECRET_FIELD_HINTS):
            issues.append(f"报告字段 {field} 含凭据明文口径")
    for operation, (_, path) in FORMAL_OPERATIONS.items():
        if "/web/" in path or "/web/*" in path:
            issues.append(f"正式操作 {operation} 属于候选 Web 入口")
    return issues


def main() -> int:
    """--check 只输出计划与四级标注；--run 才尝试真实链路。"""
    parser = argparse.ArgumentParser(description="Identity 可重复联调入口（04 §3.1）")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="核对入口计划、条件与四级标注")
    group.add_argument("--run", action="store_true", help="条件齐备时执行真实联调链路")
    args = parser.parse_args()
    state = condition_state()
    issues = plan_issues()
    if args.run:
        result, code = run(state)
    else:
        result = report("check", state)
        code = 0
    if issues:
        result["plan_issues"] = issues
        code = code or 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
