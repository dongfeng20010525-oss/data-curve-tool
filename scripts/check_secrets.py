#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
API 密钥与敏感凭据上传前检查工具（零第三方依赖，仅 Python 标准库 + git）。

用法示例：
  python scripts/check_secrets.py --staged                 # 仅检查本次 git add 后的暂存区（提交前推荐）
  python scripts/check_secrets.py --all                    # 全面检查：暂存区 + 工作区待上传文件 + Git 全历史
  python scripts/check_secrets.py --all --md 上传安全检查记录.md --target "GitHub data-curve-tool"
                                                            # 执行全量检查并自动把结果写入/追加到 MD 文件

退出码：0 = 未发现高危密钥（可上传）；1 = 发现高危密钥（禁止上传）；2 = 脚本运行环境异常。
安全说明：
  1. 输出与写入 MD 的密钥片段一律脱敏（只保留前 4 后 3 字符），防止报告二次泄露密钥。
  2. 正则特征串均拆段拼接，避免扫描器源码本身被误判为包含密钥。
"""

import argparse
import datetime
import fnmatch
import json
import os
import re
import subprocess
import sys

# ---------------- 高危密钥模式（确定性极高，命中即阻断上传） ----------------
HIGH_PATTERNS = [
    ("GitHub 令牌 (ghp/gho/ghu/ghs/ghr)", re.compile(b"gh[pousr]_" + b"[A-Za-z0-9]{32,255}")),
    ("GitHub 细粒度令牌 (github_pat_)", re.compile(b"github_" + b"pat_[A-Za-z0-9_]{22,255}")),
    ("OpenAI / 通用 sk 密钥", re.compile(b"\\bsk-(?:proj-|svcacct-)?" + b"[A-Za-z0-9_-]{20,}")),
    ("AWS Access Key ID", re.compile(b"\\b(?:AKIA|ASIA)" + b"[0-9A-Z]{16}\\b")),
    ("Google API Key", re.compile(b"\\bAIza" + b"[0-9A-Za-z_-]{35}\\b")),
    ("Slack Token", re.compile(b"\\bxox[baprs]-" + b"[A-Za-z0-9-]{10,}\\b")),
    ("Stripe 密钥 (sk_live/rk_live)", re.compile(b"\\b(?:sk|rk)_live_" + b"[0-9a-zA-Z]{16,}\\b")),
    ("私钥文件内容 (PEM)", re.compile(b"-----BEGIN " + b"(?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY")),
]

# ---------------- 通用赋值模式（疑似硬编码密钥，列为中风险供复核） ----------------
ASSIGN_RE = re.compile(
    b"(?:api[_-]?key|apikey|app[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token"
    b"|refresh[_-]?token|private[_-]?key|secret[_-]?key|password|passwd)"
    b"\\s*[\"']?\\s*[:=]\\s*[\"']([^\"'\\r\\n]{12,})[\"']",
    re.IGNORECASE,
)

PLACEHOLDER_KEYWORDS = (
    "your", "example", "sample", "dummy", "placeholder", "changeme", "change_me",
    "replace", "insert", "here", "xxxx", "****", "mock", "fake", "test_only",
)
NON_SECRET_WORDS = {
    "undefined", "null", "password", "passwordpassword", "authentication", "authorization",
    "contenttype", "application", "environment", "configparser", "getparameter",
}

# ---------------- 高风险文件名（即便内容未匹配正则也不应上传） ----------------
SENSITIVE_NAME_PATTERNS = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx",
    "id_rsa", "id_rsa.*", "id_ed25519", "id_ed25519.*",
    "credentials.json", "secrets.json", "secret.json", "service-account*.json",
]
SAFE_NAME_WHITELIST = {".env.example", ".env.sample", "credentials.example.json"}


def mask_secret(raw_bytes: bytes) -> str:
    s = raw_bytes.decode("utf-8", errors="replace").strip()
    if len(s) <= 10:
        return s[:2] + "***" + f"(长度{len(s)})"
    return s[:4] + "..." + s[-3:] + f"(长度{len(s)})"


def is_placeholder_value(val: bytes) -> bool:
    v = val.decode("utf-8", errors="replace").strip()
    low = v.lower()
    if "${" in v or "{{" in v or "process.env" in v or "os.environ" in v or "getenv(" in v:
        return True
    if any(k in low for k in PLACEHOLDER_KEYWORDS):
        return True
    if low in NON_SECRET_WORDS:
        return True
    if "<" in v and ">" in v:
        return True
    if low.isalpha() and low.islower() and len(set(v)) <= 6:
        # 如 aaaaaaaaaaaa 这类重复占位字符串
        return True
    if len(set(v)) == 1:
        return True
    return False


def is_sensitive_filename(rel_path: str) -> bool:
    base = os.path.basename(rel_path).lower()
    if base in SAFE_NAME_WHITELIST:
        return False
    return any(fnmatch.fnmatch(base, pat.lower()) for pat in SENSITIVE_NAME_PATTERNS)


def is_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def scan_text(label: str, rel_path: str, data: bytes, hits_high: list, hits_mid: list, stats: dict):
    if len(data) > 30 * 1024 * 1024:
        stats["skipped_large_files"] += 1
        return
    if is_binary(data):
        stats["skipped_binary_files"] += 1
        return
    stats["scanned_text_files"] += 1
    # 高危确定性模式
    for rule_name, pattern in HIGH_PATTERNS:
        for m in pattern.finditer(data):
            line_no = data.count(b"\n", 0, m.start()) + 1
            hits_high.append({
                "scope": label, "file": rel_path, "line": line_no,
                "type": rule_name, "preview": mask_secret(m.group(0)),
            })
    # 通用赋值疑似模式
    for m in ASSIGN_RE.finditer(data):
        val = m.group(1)
        if is_placeholder_value(val):
            continue
        line_no = data.count(b"\n", 0, m.start(1)) + 1
        hits_mid.append({
            "scope": label, "file": rel_path, "line": line_no,
            "type": "通用密钥字段赋值(需人工确认是否为真实密钥)", "preview": mask_secret(val),
        })


def run_git(repo: str, args: list, input_bytes: bytes = None) -> bytes:
    p = subprocess.run(["git", "-C", repo] + args, input=input_bytes, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} 执行失败: {p.stderr.decode('utf-8', errors='replace')[:200]}")
    return p.stdout


def scan_filename_list(scope: str, paths: list, hits_high: list, stats: dict):
    stats["name_checked_files"] += len(paths)
    for p in paths:
        if is_sensitive_filename(p):
            hits_high.append({
                "scope": scope, "file": p, "line": 0,
                "type": "高风险密钥/凭据文件名", "preview": "(文件名命中黑名单)",
            })


def load_blobs_batch(repo: str, shas: list) -> dict:
    """用 git cat-file --batch 一次批量读取多个 blob 内容，避免逐进程调用开销。"""
    unique_shas = list(dict.fromkeys(shas))
    if not unique_shas:
        return {}
    out = {}
    p = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    req = ("\n".join(unique_shas) + "\n").encode("utf-8")
    stdout, _ = p.communicate(input=req)
    pos = 0
    for _ in range(len(unique_shas)):
        nl = stdout.find(b"\n", pos)
        if nl < 0:
            break
        header = stdout[pos:nl].decode("utf-8", errors="replace").split()
        pos = nl + 1
        if len(header) < 3 or header[1] != "blob":
            continue
        size = int(header[2])
        content = stdout[pos:pos + size]
        pos += size + 1  # 跳过内容末尾换行
        out[header[0]] = content
    return out


def collect_shas_for_paths(repo: str, paths: list, rev: str = None) -> dict:
    """获取路径 -> blob sha 映射。"""
    mapping = {}
    for p in paths:
        try:
            spec = f"{rev}:{p}" if rev else f":0:{p}"  # 默认取暂存区 :0:path
            sha = run_git(repo, ["rev-parse", spec]).decode("utf-8").strip()
            mapping[p] = sha
        except Exception:
            continue
    return mapping


def main():
    parser = argparse.ArgumentParser(description="上传前 API 密钥与敏感凭据扫描器")
    parser.add_argument("--staged", action="store_true", help="仅扫描 Git 暂存区（git add 后待提交内容）")
    parser.add_argument("--worktree", action="store_true", help="仅扫描工作区所有 Git 跟踪及未忽略文件")
    parser.add_argument("--history", action="store_true", help="仅扫描 Git 全部历史提交中的 blob")
    parser.add_argument("--all", action="store_true", help="同时扫描暂存区 + 工作区 + Git 全历史")
    parser.add_argument("--strict", action="store_true", help="严格模式：中风险疑似项也返回非零退出码阻断")
    parser.add_argument("--repo", default=None, help="指定 Git 仓库目录（默认当前目录向上查找）")
    parser.add_argument("--target", default="", help="本次上传目标说明（写入 MD 记录用）")
    parser.add_argument("--md", default=None, help="自动将本次检查记录写入/追加到指定 Markdown 文件")
    parser.add_argument("--json", dest="json_out", default=None, help="同时输出机器可读 JSON 结果到指定路径")
    args = parser.parse_args()

    try:
        top = run_git(args.repo or os.getcwd(), ["rev-parse", "--show-toplevel"]).decode("utf-8").strip()
    except Exception as e:
        print(f"[环境异常] 当前目录不在 Git 仓库内：{e}")
        sys.exit(2)

    scopes = []
    if args.all or not (args.staged or args.worktree or args.history):
        scopes = ["staged", "worktree", "history"]
    else:
        if args.staged: scopes.append("staged")
        if args.worktree: scopes.append("worktree")
        if args.history: scopes.append("history")

    hits_high, hits_mid = [], []
    stats = {
        "scanned_text_files": 0, "skipped_binary_files": 0, "skipped_large_files": 0,
        "name_checked_files": 0, "history_commits": 0, "history_unique_blobs": 0,
    }

    # 1) 暂存区
    if "staged" in scopes:
        raw = run_git(top, ["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]).decode("utf-8")
        paths = [p for p in raw.split("\x00") if p]
        scan_filename_list("Git暂存区", paths, hits_high, stats)
        path_sha = collect_shas_for_paths(top, paths, rev=None)
        blobs = load_blobs_batch(top, list(path_sha.values()))
        sha_to_data = blobs
        for p, sha in path_sha.items():
            if sha in sha_to_data:
                scan_text("Git暂存区", p, sha_to_data[sha], hits_high, hits_mid, stats)

    # 2) 工作区（所有已跟踪 + 未忽略的新文件）
    if "worktree" in scopes:
        raw = run_git(top, ["ls-files", "--cached", "--others", "--exclude-standard", "-z"]).decode("utf-8")
        paths = [p for p in raw.split("\x00") if p]
        scan_filename_list("工作区待上传文件", paths, hits_high, stats)
        for p in paths:
            full = os.path.join(top, p)
            if os.path.isfile(full):
                with open(full, "rb") as f:
                    data = f.read()
                scan_text("工作区待上传文件", p, data, hits_high, hits_mid, stats)

    # 3) Git 全历史
    if "history" in scopes:
        commits = [c for c in run_git(top, ["rev-list", "--all"]).decode("utf-8").splitlines() if c.strip()]
        stats["history_commits"] = len(commits)
        rev_raw = run_git(top, ["rev-list", "--objects", "--all"]).decode("utf-8", errors="replace").splitlines()
        sha_paths = {}
        candidate_shas = []
        for line in rev_raw:
            parts = line.split(" ", 1)
            if len(parts) == 2 and len(parts[0]) == 40:
                sha_paths.setdefault(parts[0], []).append(parts[1])
                candidate_shas.append(parts[0])
        blobs = load_blobs_batch(top, candidate_shas)
        stats["history_unique_blobs"] = len(blobs)
        for sha, content in blobs.items():
            paths = sha_paths.get(sha, ["(未知路径)"])
            display_path = paths[0] + (f" 等{len(paths)}处" if len(paths) > 1 else "")
            scan_text("Git历史提交", display_path, content, hits_high, hits_mid, stats)

    # 去重（同一 scope/file/line/type 只保留一条）
    def dedup(items):
        seen, out = set(), []
        for it in items:
            key = (it["scope"], it["file"], it["line"], it["type"])
            if key not in seen:
                seen.add(key)
                out.append(it)
        return out

    hits_high = dedup(hits_high)
    hits_mid = dedup(hits_mid)

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    verdict_pass = len(hits_high) == 0 and (not args.strict or len(hits_mid) == 0)
    result = {
        "time": now, "repo": top, "target": args.target, "scopes": scopes,
        "strict": args.strict, "passed": verdict_pass,
        "high_count": len(hits_high), "mid_count": len(hits_mid),
        "high_hits": hits_high, "mid_hits": hits_mid, "stats": stats,
    }

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

    # 终端输出（已脱敏）
    print("=" * 68)
    print(f"API 密钥上传前检查  |  时间：{now}  |  范围：{', '.join(scopes)}")
    print(f"文本文件扫描次数：{stats['scanned_text_files']}，历史提交数：{stats['history_commits']}，历史唯一 blob 数：{stats['history_unique_blobs']}")
    print(f"跳过二进制文件：{stats['skipped_binary_files']}，跳过超大文件：{stats['skipped_large_files']}")
    print(f"高风险命中（必须阻断）：{len(hits_high)} 条；中风险疑似（需人工确认）：{len(hits_mid)} 条")
    for h in hits_high[:30]:
        print(f"  [高危] [{h['scope']}] {h['file']}:{h['line']} | {h['type']} | {h['preview']}")
    for m in hits_mid[:30]:
        print(f"  [疑似] [{m['scope']}] {m['file']}:{m['line']} | {m['type']} | {m['preview']}")
    print("最终结论：" + ("PASS（未发现高危密钥泄露，允许上传）" if verdict_pass else "BLOCKED（检出密钥风险，禁止上传，请先清理并轮换密钥）"))
    print("=" * 68)

    # 自动写入/追加到 MD 文件
    if args.md:
        md_path = args.md if os.path.isabs(args.md) else os.path.join(os.getcwd(), args.md)
        is_new = not os.path.exists(md_path)
        scope_cn = {"staged": "Git 暂存区", "worktree": "工作区待上传文件", "history": "Git 全历史提交"}
        scopes_text = "、".join(scope_cn.get(s, s) for s in scopes)
        row = (
            f"| {now} | {args.target or '未注明'} | {scopes_text} | "
            f"{stats['scanned_text_files']}（历史 blob {stats['history_unique_blobs']} / 提交 {stats['history_commits']}） | "
            f"{len(hits_high)} | {len(hits_mid)} | {'✅ 通过，允许上传' if verdict_pass else '❌ 阻断，禁止上传'} |"
        )
        detail_lines = [f"\n### 检查详情（{now}）\n",
                        f"- 上传目标：{args.target or '未注明'}",
                        f"- 仓库目录名：`{os.path.basename(top)}`",
                        f"- 扫描范围：{scopes_text}",
                        f"- 扫描统计：文本内容扫描 {stats['scanned_text_files']} 次、文件名检查 {stats['name_checked_files']} 个；Git 历史提交 {stats['history_commits']} 个、历史唯一文件对象 {stats['history_unique_blobs']} 个；跳过二进制 {stats['skipped_binary_files']} 个、超大文件 {stats['skipped_large_files']} 个。",
                        f"- 结果汇总：**高危命中 {len(hits_high)} 条，中风险疑似 {len(hits_mid)} 条**，结论：{'通过，允许上传' if verdict_pass else '阻断上传'}。"]
        if hits_high:
            detail_lines.append("- 高危命中明细（密钥已脱敏，切勿将完整密钥写入报告）：")
            for h in hits_high:
                detail_lines.append(f"  - `[{h['scope']}]` `{h['file']}` 第 {h['line']} 行：`{h['type']}`，片段 `{h['preview']}`")
        if hits_mid:
            detail_lines.append("- 中风险疑似明细（供人工复核是否为硬编码密钥）：")
            for m in hits_mid[:50]:
                detail_lines.append(f"  - `[{m['scope']}]` `{m['file']}` 第 {m['line']} 行：片段 `{m['preview']}`")
        if not hits_high and not hits_mid:
            detail_lines.append("- 明细：全部受检文件中均未检出 API Key、Token、私钥、硬编码密码或高风险凭据文件。")

        with open(md_path, "a", encoding="utf-8", newline="\n") as f:
            if is_new:
                f.write("# 上传安全检查记录\n\n")
                f.write("> 本文件记录每次向外部平台（GitHub、在线网页发布、云盘等）上传前的 API 密钥与敏感凭据检查结果。\n")
                f.write("> 检查规则与执行流程见《上传安全与密钥检查规范.md》；所有密钥片段均已脱敏，本文件不含完整密钥。\n\n")
                f.write("## 检查记录汇总表\n\n")
                f.write("| 检查时间 | 上传目标 | 检查范围 | 文本扫描次数 | 高危命中 | 疑似项 | 结论 |\n")
                f.write("| --- | --- | --- | --- | --- | --- | --- |\n")
            f.write(row + "\n")
            f.write("\n".join(detail_lines) + "\n")

    sys.exit(0 if verdict_pass else 1)


if __name__ == "__main__":
    main()
