#!/usr/bin/env python3
"""层间带码错误静态门禁（IDCA-08、D9、04 §5、用户「内部 error 必须带码」裁决）。

新增／修改的手写 Go 代码不得裸上抛 errors.New／fmt.Errorf，不得使用未登记六位码，
不得跨 module 导入其他服务 specconst 或引入第二套错误框架；存量裸错误按行登记为阻塞。
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "docs" / "coded-error-baseline.md"
BARE_ERROR = re.compile(r"return\s+(?:errors\.New|fmt\.Errorf)\(")
SIX_DIGIT = re.compile(r"(?<![\w.])\d{6}(?![\w.])")
CROSS_MODULE = re.compile(r'"[^"\s]*internal/platform/specconst"')
SECOND_FRAMEWORK = re.compile(r'"[^"\s]*/(errcode|apierror|errorx)(/[^"\s]*)?"')
REGISTERED = re.compile(r"^\s*Code\w+\s*=\s*(\d{6})\s*$", re.MULTILINE)


def registered_codes() -> set[int]:
    """从本 module 的登记码表读取已登记六位码，静态判定不猜码。"""
    source = (ROOT / "internal/platform/specconst/specconst.go").read_text(encoding="utf-8")
    return {int(code) for code in REGISTERED.findall(source)}


def go_files() -> list[Path]:
    """收集 module 内全部 Go 文件，排除基线清单以外的隐藏目录。"""
    return sorted(p for p in ROOT.rglob("*.go") if ".git" not in p.parts)


def scoped_files(explicit: list[str] | None) -> list[Path]:
    """按 --files 或本变更新增／修改范围界定严格检查对象。"""
    if explicit is not None:
        return [Path(name).resolve() for name in explicit]
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import check_go_quality
    return check_go_quality.changed_go_files()


def bare_sites(files: list[Path]) -> list[str]:
    """列出生产代码中的裸错误上抛位置，精确到 文件:行号。"""
    sites: list[str] = []
    for path in files:
        if path.name.endswith("_test.go") or ROOT not in path.parents:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if BARE_ERROR.search(line):
                sites.append(f"{path.relative_to(ROOT).as_posix()}:{number}")
    return sorted(sites)


def check_framework(files: list[Path]) -> list[str]:
    """断言无跨 module 导入与第二套错误框架。"""
    issues: list[str] = []
    for path in files:
        if path.name.endswith("_test.go"):
            continue
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(ROOT).as_posix() if ROOT in path.parents else str(path)
        for match in CROSS_MODULE.findall(text):
            if "github.com/dashu-ai-lab/dashu-identity/internal/platform/specconst" not in match:
                issues.append(f"{name} 跨 module 导入 {match}")
        if SECOND_FRAMEWORK.search(text):
            issues.append(f"{name} 出现第二套错误框架")
    return issues


def check_scoped(files: list[Path], codes: set[int]) -> list[str]:
    """严格检查新增／修改代码：裸上抛与未登记编号均判违规。"""
    issues: list[str] = []
    for path in files:
        if not path.is_file():
            continue
        name = path.relative_to(ROOT).as_posix() if ROOT in path.parents else str(path)
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if BARE_ERROR.search(line):
                issues.append(f"{name}:{number} 裸 error 上抛，须用 specconst.Fail／Wrap")
            if path.name.endswith("_test.go"):
                continue
            for literal in SIX_DIGIT.findall(line):
                # 号段边界是登记范围的具名常量，不是可对外使用的错误码。
                if int(literal) not in codes and int(literal) not in (100000, 999999):
                    issues.append(f"{name}:{number} 未登记六位码 {literal}")
    return issues


def check_baseline(sites: list[str]) -> list[str]:
    """存量裸错误必须逐行登记，且数量与证据文件一致。"""
    if not BASELINE.is_file():
        return ["缺少 docs/coded-error-baseline.md 存量登记"]
    text = BASELINE.read_text(encoding="utf-8")
    missing = [site for site in sites if site not in text]
    claimed = len(re.findall(r"^- `[\w./_-]+:\d+`", text, re.MULTILINE))
    issues = [f"存量裸错误未精确登记：{site}" for site in missing]
    if claimed != len(sites):
        issues.append(f"登记条数 {claimed} 与实际 {len(sites)} 不一致")
    return issues


def main() -> int:
    """汇总违规，或按 --write-baseline 生成存量证据。"""
    parser = argparse.ArgumentParser(description="层间带码错误静态门禁")
    parser.add_argument("--files", nargs="*", help="显式指定待严格检查的文件，用于注入反例")
    parser.add_argument("--write-baseline", action="store_true", help="重新生成存量裸错误登记")
    args = parser.parse_args()
    files = go_files()
    sites = bare_sites(files)
    if args.write_baseline:
        codes = registered_codes()
        lines = [
            "# 存量裸 error 上抛登记（IDCA-08／D9）", "",
            "本文件只登记开发线基线中 `return errors.New(...)`／`return fmt.Errorf(...)` 的裸上抛位置，",
            "按用户「内部处理过程返回错误必须带已登记错误码与可安全展示描述」的口径属于**阻塞项**，",
            "不是通过、联签或放行证据；本变更新增／修改代码由 `scripts/check_coded_errors.py` 严格禁止裸上抛。", "",
            f"- 已登记六位码 {len(codes)} 个；存量裸上抛 {len(sites)} 处；收敛责任域：Identity／契约联签方。",
            "- 收敛方式：按登记码用 `specconst.Fail`／`Wrap` 构造层间错误并保留原因链，传输层只做取码映射。",
            "- 复验：`python3 scripts/check_coded_errors.py`。", "",
            "## 逐行登记", "",
        ]
        lines += [f"- `{site}`" for site in sites]
        BASELINE.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"已生成 {BASELINE.relative_to(ROOT)}，存量裸上抛 {len(sites)} 处")
        return 0
    issues = check_scoped(scoped_files(args.files), registered_codes())
    issues += check_framework(files)
    issues += check_baseline(sites)
    for issue in issues:
        print(issue, file=sys.stderr)
    print(f"登记码 {len(registered_codes())} 个，存量裸上抛 {len(sites)} 处，违规 {len(issues)} 项")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
