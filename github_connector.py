# -*- coding: utf-8 -*-
"""CORE-004 第1実証リハーサル用「接続部」(本実証 Ver1.0 からの差分は、ラベル表示と、リポジトリ名の取り違え防止のみ)。GitHub に固有の処理(git の commit / push、ジョブ要約)だけを持つ薄い層。

- 判断(分類・3 回で終了・連鎖・後埋めなし)は heartbeat_core.py が行う。ここでは判断しない。
- 将来、専用 PC などの別の起動手段に移すときは、この接続部と起動の仕組み(ワークフロー)だけを差し替える。
- 標準ライブラリのみ。外部サービスへ直接は接続しない(push は git が行う)。force push は一切しない。
- 資格情報はコードに書かない。ワークフローが渡す、その実行限りの GITHUB_TOKEN だけが clone 先の URL に入る。

使い方:
  python3 github_connector.py            # 定時実行用。1 回分の判断 → 追記 → commit → push
  python3 github_connector.py --check    # 読み取り専用の確認(追記しない)
  --no-push                              # commit までで push しない(ローカル試験用)
  --root DIR                             # 対象ディレクトリ(既定: このファイルのあるディレクトリ)

終了コード: 0 正常(追記した/追記不要)/ 2 計画 / 3 記録の連鎖 / 4 プログラム指紋 / 5 重複拒否 / 6 push 失敗 / 7 時計異常
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence

import heartbeat_core as core
import verify_chain as vc

GIT_USER_NAME = "yuu-core-heartbeat"
GIT_USER_EMAIL = "yuu-core-heartbeat@users.noreply.github.com"
ENV_JOB_START = "HB_JOB_START"  # ワークフローの最初の工程が書く、ジョブ開始時刻(ランナーの時計、UTC)


class PushError(Exception):
    pass


def plan_meta(root):
    """plan.json のラベルと、期待するリポジトリ名(どちらも無ければ None)。判断には使わず、表示と取り違え防止だけに使う。"""
    try:
        obj = json.loads((Path(root) / core.PLAN_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    if not isinstance(obj, dict):
        return None, None
    label = obj.get("label")
    expected = obj.get("expected_repo")
    return (label if isinstance(label, str) and label else None), (expected if isinstance(expected, str) and expected else None)


def repo_guard(root):
    """実行場所のリポジトリ名が、計画の期待と違えば理由の文を返す(追記しない)。GITHUB_REPOSITORY が無い(ローカル)ときは検査しない。"""
    _, expected = plan_meta(root)
    repo = os.environ.get("GITHUB_REPOSITORY")
    if expected and repo and repo.split("/")[-1] != expected:
        return "このキットは『%s』用。実行場所は『%s』なので、何もせず止める(取り違え防止)。" % (expected, repo)
    return None


def scrub(text: str) -> str:
    """出力に資格情報が混ざらないよう、URL 内の認証部分と環境変数のトークンを伏せる。"""
    text = re.sub(r"(://)[^/@\s]+@", r"\1***@", text)
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        text = text.replace(tok, "***")
    return text


def _git(root, *args, check: bool = True) -> str:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    p = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        encoding="utf-8",
        env=env,
    )
    if check and p.returncode != 0:
        raise PushError("git %s 失敗: %s" % (args[0], scrub(p.stderr.strip() or p.stdout.strip())))
    return p.stdout.strip()


def commit_and_push(root, new_text: str, message: str, *, push: bool = True, remote: str = "origin") -> str:
    """heartbeat.log を新しい内容にして commit し、(push=True なら)push する。コミットIDを返す。

    force push はしない。push が拒否されたら PushError(自動修復・再試行はしない)。
    """
    root = Path(root)
    (root / core.LOG_NAME).write_bytes(new_text.encode("utf-8"))
    _git(root, "add", "--", core.LOG_NAME)
    _git(
        root,
        "-c", "user.name=%s" % GIT_USER_NAME,
        "-c", "user.email=%s" % GIT_USER_EMAIL,
        "-c", "commit.gpgsign=false",
        "commit", "--quiet", "-m", message,
    )
    commit_id = _git(root, "rev-parse", "HEAD")
    if push:
        branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
        _git(root, "push", "--quiet", remote, "HEAD:refs/heads/%s" % branch)
    return commit_id


def render_summary(*, label: Optional[str] = None, title: str, decision: core.Decision, result: core.StepResult, commit_id: Optional[str], run_note: str, platform_start: Optional[datetime], now_self: datetime, pushed: Optional[bool]) -> str:
    rec = result.record
    h = rec if rec is not None else result.old_head
    lines = ["## %s%s" % ("[%s] " % label if label else "", title), ""]
    if label:
        lines += ["- ラベル: **%s**(本番ではない)" % label]
    lines += ["- 判定: **%s** — %s" % (decision.status, decision.message)]
    lines.append("- 実行情報: %s" % run_note)
    lines.append("- ジョブ開始(ランナーの時計): %s / 自己申告: %s" % (core.fmt_jst(platform_start) if platform_start else "(なし)", core.fmt_jst(now_self)))
    if result.program_sha:
        lines.append("- プログラム指紋: `%s`" % result.program_sha)
    if h is not None:
        lines.append("- 記録の先頭ハッシュ(最新行): `%s`" % h.line_sha)
        lines.append("- 最新世代: %d" % h.gen)
    if commit_id:
        lines.append("- コミットID: `%s`%s" % (commit_id, "" if pushed else "(push していない)"))
        lines.append("")
        lines.append("### ハッシュ控え(父さんが GitHub の画面で値を確かめて写す。ここの値は参考)")
        lines.append("")
        lines.append("```")
        if label:
            lines.append("# %s(本番の控えと混ぜない)" % label)
        lines.append("%d|%s|%s|%s" % (h.gen, core.fmt_jst(now_self), h.line_sha, commit_id))
        lines.append("最新世代=%d" % h.gen)
        lines.append("```")
    return "\n".join(lines) + "\n"


def write_summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(text)


def _run_note() -> str:
    keys = ("GITHUB_EVENT_NAME", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_REF_NAME")
    vals = ["%s=%s" % (k, os.environ.get(k, "-")) for k in keys]
    return " ".join(vals)


def read_platform_start() -> Optional[datetime]:
    v = os.environ.get(ENV_JOB_START)
    if not v:
        return None
    try:
        return core.parse_ts(v)
    except ValueError:
        return None


def run(root, now_self: datetime, platform_start: Optional[datetime], *, push: bool = True, summary: bool = True) -> int:
    reason = repo_guard(root)
    if reason:
        print("リポジトリ名の不一致: %s" % reason)
        return core.EXIT_PLAN
    try:
        result = core.heartbeat_step(root, now_self, platform_start)
    except core.PlanError as e:
        print("計画エラー: %s" % e)
        return core.EXIT_PLAN
    except core.ChainError as e:
        print("記録エラー(連鎖/形式): %s" % e)
        return core.EXIT_CHAIN
    except core.ManifestError as e:
        print("プログラム指紋エラー: %s" % e)
        return core.EXIT_PROGRAM
    d = result.decision
    print("判定: %s / %s" % (d.status, d.message))
    commit_id: Optional[str] = None
    pushed: Optional[bool] = None
    code = d.exit_code
    if d.action == core.ACTION_APPEND:
        assert result.record is not None and result.new_log_text is not None
        label, _ = plan_meta(root)
        msg = "%sheartbeat gen %d %s" % ("[%s] " % label if label else "", result.record.gen, result.record.status)
        try:
            commit_id = commit_and_push(root, result.new_log_text, msg, push=push)
            pushed = push
        except PushError as e:
            print("push 失敗: %s" % e)
            code = core.EXIT_PUSH
            pushed = False
    if summary:
        title = "heartbeat: %s" % d.status
        write_summary(render_summary(label=plan_meta(root)[0], title=title, decision=d, result=result, commit_id=commit_id, run_note=_run_note(), platform_start=platform_start, now_self=now_self, pushed=pushed))
    return code


def check(root, now: datetime) -> int:
    """読み取り専用の確認。追記しない。"""
    reason = repo_guard(root)
    if reason:
        print("[FAIL] C00: %s" % reason)
        print("RESULT: FAIL")
        return 1
    rep = vc.verify(root, use_git=False, scheduler="unknown", now=now)
    print(rep.render())
    try:
        res = core.heartbeat_step(root, now, None)
        print("今この瞬間に実行した場合の判定(追記はしない): %s / %s" % (res.decision.status, res.decision.message))
    except core.HeartbeatError:
        pass
    plan = core.load_plan(root) if rep.ok else None
    if plan is not None:
        _, recs = core.load_log(root)
        if len(recs) == 1 and now > plan.planned[0] + plan.tolerance:
            print("[WARN] 計画 1 回目の枠を過ぎているのに実行行がない(欠落になる)")
    return 0 if rep.ok else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="CORE-004 第1実証: 接続部")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--check", action="store_true", help="読み取り専用の確認")
    ap.add_argument("--no-push", action="store_true", help="commit までで push しない")
    a = ap.parse_args(argv)
    now = datetime.now(timezone.utc)
    if a.check:
        return check(a.root, now)
    return run(a.root, now, read_platform_start(), push=not a.no_push)


if __name__ == "__main__":
    sys.exit(main())
