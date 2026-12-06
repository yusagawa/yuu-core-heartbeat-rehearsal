# -*- coding: utf-8 -*-
"""CORE-004 第1実証リハーサル用「記録全体の検算ツール」(本実証 Ver1.0 からの差分は、ラベル表示・--expect-label・手動起動のみのワークフローの許容)。標準ライブラリのみ。ネットワークに接続しない。

用途: heartbeat.log 全体の連鎖を検算し、(任意で)父さんが控えたハッシュ控え行・git 履歴と突き合わせる。
読み取り専用。何も書き換えない。自動修復しない。

使い方(例):
  python3 verify_chain.py --root . --scheduler unknown
  python3 verify_chain.py --root . --anchors anchors.txt --git --scheduler off
結果: 各検査を [PASS]/[FAIL]/[WARN]/[INFO] で表示し、最後に RESULT: PASS か FAIL。終了コード 0 / 1。

限界(設計調査 Ver0.2 §5.7 と同じ): 実行側が整合した行を作る場合と、旧い記録+旧い控えの組は、この検算では見抜けない。
控えの取り方(父さんが GitHub 画面から直接写す)と、AI 側にも見える場所に置かないことで補う。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

import heartbeat_core as core

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
_FINAL = re.compile(r"^最新世代=(\d+)$")
_CRON = re.compile(r"""^\s*-?\s*cron:\s*["']?\s*(\d{1,2})\s+(\d{1,2})\s+\*\s+\*\s+\*\s*["']?\s*(?:#.*)?$""")

PASS, FAIL, WARN, INFO = "PASS", "FAIL", "WARN", "INFO"


class Report:
    def __init__(self) -> None:
        self.items: List[Tuple[str, str, str]] = []

    def add(self, level: str, code: str, msg: str) -> None:
        self.items.append((level, code, msg))

    @property
    def ok(self) -> bool:
        return not any(l == FAIL for l, _, _ in self.items)

    def levels(self, level: str) -> List[Tuple[str, str]]:
        return [(c, m) for l, c, m in self.items if l == level]

    def render(self) -> str:
        out = ["[%s] %s: %s" % (l, c, m) for l, c, m in self.items]
        out.append("RESULT: %s" % ("PASS" if self.ok else "FAIL"))
        return "\n".join(out)


# ---------------------------------------------------------------- 控え行
class AnchorError(Exception):
    pass


def parse_anchors(text: str):
    """控え行を読む。戻り値: (控え行の一覧[(行番号, 世代, 時刻, ハッシュ, コミット)], 最新世代 or None)。"""
    anchors = []
    final_gen: Optional[int] = None
    last_idx = None
    lines = text.replace("\r\n", "\n").split("\n")
    prev_gen = -1
    prev_time: Optional[datetime] = None
    for no, raw in enumerate(lines, 1):
        line = raw.strip()
        if line == "" or line.startswith("#"):
            continue
        m = _FINAL.match(line)
        if m:
            n = int(m.group(1))
            if anchors and n != anchors[-1][1]:
                raise AnchorError("%d 行目: 最新世代=%d が直前の控え行の世代 %d と合わない" % (no, n, anchors[-1][1]))
            final_gen = n
            last_idx = no
            continue
        parts = line.split("|")
        if len(parts) != 4:
            raise AnchorError("%d 行目: 控え行は『世代|JST時刻|ハッシュ|コミットID』の 4 欄" % no)
        g, ts, h, c = [p.strip() for p in parts]
        if not g.isdigit() or int(g) > 3:
            raise AnchorError("%d 行目: 世代は 0〜3" % no)
        try:
            t = core.parse_ts(ts)
        except ValueError as e:
            raise AnchorError("%d 行目: %s" % (no, e))
        if not _HEX64.match(h):
            raise AnchorError("%d 行目: ハッシュが 64 桁の小文字 16 進ではない" % no)
        if not _COMMIT.match(c):
            raise AnchorError("%d 行目: コミットIDが 7〜40 桁の小文字 16 進ではない" % no)
        if int(g) < prev_gen:
            raise AnchorError("%d 行目: 世代が前の控え行より小さい(追記のみのはず)" % no)
        if prev_time is not None and t < prev_time:
            raise AnchorError("%d 行目: 時刻が前の控え行より前(追記のみのはず)" % no)
        prev_gen, prev_time = int(g), t
        anchors.append((no, int(g), t, h, c))
        final_gen = None  # 控え行の後に最新世代行がまだ無い
    if last_idx is None and anchors:
        raise AnchorError("最後の行が『最新世代=N』になっていない")
    if anchors and final_gen is None:
        raise AnchorError("最後の行が『最新世代=N』になっていない")
    return anchors, final_gen


def check_anchors(rep: Report, records: Sequence[core.Record], anchors, final_gen) -> None:
    if not anchors:
        rep.add(WARN, "C07", "控え行がまだ無い(記録の改ざん検出が内部の連鎖だけになる)")
        return
    by_gen = {r.gen: r for r in records}
    bad = 0
    for no, g, t, h, c in anchors:
        r = by_gen.get(g)
        if r is None:
            rep.add(FAIL, "C07", "控え %d 行目: 世代 %d の行が現在の記録に無い(記録が巻き戻された/切り詰められた疑い)" % (no, g))
            bad += 1
            continue
        if r.line_sha != h:
            rep.add(FAIL, "C07", "控え %d 行目: 世代 %d のハッシュが現在の記録と一致しない" % (no, g))
            bad += 1
            continue
        try:
            st = core.parse_ts(r.self_time)
            if t < st - timedelta(minutes=5):
                rep.add(FAIL, "C07", "控え %d 行目: 控えの時刻が記録の自己申告時刻より前(順序が逆)" % no)
                bad += 1
        except ValueError:
            pass
    head_gen = records[-1].gen
    if bad == 0:
        rep.add(PASS, "C07", "控え %d 行がすべて現在の記録と一致(最新の控え世代 %s)" % (len(anchors), final_gen))
        if final_gen is not None and head_gen > final_gen:
            rep.add(WARN, "C07", "記録は世代 %d まで進んでいるが、控えは世代 %d まで(未取得の控えがある)" % (head_gen, final_gen))


# ---------------------------------------------------------------- git
def _git(root, *args) -> Tuple[int, str]:
    p = subprocess.run(["git", "-C", str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, encoding="utf-8")
    return p.returncode, p.stdout


def _lines(text: str) -> List[str]:
    return text.split("\n")[:-1] if text.endswith("\n") else text.split("\n")


def check_git(rep: Report, root, records: Sequence[core.Record], current_text: str, anchors) -> None:
    rc, out = _git(root, "rev-parse", "--is-inside-work-tree")
    if rc != 0:
        rep.add(WARN, "C08", "git の作業ツリーではない。履歴の検査を省略")
        return
    rc, out = _git(root, "log", "--reverse", "--format=%H", "--", core.LOG_NAME)
    commits = out.split()
    if rc != 0 or not commits:
        rep.add(FAIL, "C08", "heartbeat.log に触れたコミットが見つからない")
        return
    prev: List[str] = []
    bad = 0
    for h in commits:
        rc, txt = _git(root, "show", "%s:%s" % (h, core.LOG_NAME))
        if rc != 0:
            rep.add(FAIL, "C08", "コミット %s で heartbeat.log が消えている/読めない" % h[:10])
            bad += 1
            continue
        cur = _lines(txt)
        if cur[: len(prev)] != prev:
            rep.add(FAIL, "C08", "コミット %s で既存の行が書き換えられた/削除された" % h[:10])
            bad += 1
        elif len(cur) - len(prev) > 1:
            rep.add(FAIL, "C08", "コミット %s で 2 行以上がまとめて追記された" % h[:10])
            bad += 1
        prev = cur
    if _lines(current_text) != prev:
        rep.add(FAIL, "C08", "作業ツリーの heartbeat.log が最新コミットの内容と違う")
        bad += 1
    if len(commits) > 4:
        rep.add(FAIL, "C08", "heartbeat.log に触れたコミットが %d 件(初期+3 回の 4 件まで)。OVERRUN の疑い" % len(commits))
        bad += 1
    if bad == 0:
        rep.add(PASS, "C08", "git 履歴 %d コミット: 追記のみ(既存行の書き換え・削除なし、1 コミット 1 行まで)" % len(commits))
    # 控えのコミットIDの検査
    for no, g, t, h, c in anchors:
        rc, full = _git(root, "rev-parse", "--verify", "--quiet", c + "^{commit}")
        if rc != 0:
            rep.add(FAIL, "C08", "控え %d 行目: コミット %s がこのリポジトリに無い" % (no, c))
            continue
        rc, txt = _git(root, "show", "%s:%s" % (full.strip(), core.LOG_NAME))
        if rc != 0:
            rep.add(FAIL, "C08", "控え %d 行目: コミット %s に heartbeat.log が無い" % (no, c))
            continue
        ls = _lines(txt)
        if not ls or ls[-1].split("|")[-1] != h or ls[-1].split("|")[0] != str(g):
            rep.add(FAIL, "C08", "控え %d 行目: コミット %s の記録の末尾が控えの世代/ハッシュと一致しない" % (no, c))
        elif not current_text.startswith(txt):
            rep.add(FAIL, "C08", "控え %d 行目: そのコミットの記録が現在の記録の前半になっていない" % no)


# ---------------------------------------------------------------- 計画・指紋・cron
def check_cron_alignment(workflow_text: str, plan: core.Plan) -> Tuple[bool, str]:
    crons = [m for m in (_CRON.match(l) for l in workflow_text.splitlines()) if m]
    body = [l for l in workflow_text.splitlines() if not l.strip().startswith("#")]
    if not crons and not any("schedule:" in l for l in body) and any("workflow_dispatch:" in l for l in body):
        return True, "定時起動(cron)なし。手動起動(workflow_dispatch)のみ。時刻の整合は計画の窓と手動実行の時刻で見る"
    if len(crons) != 1:
        return False, "ワークフローの cron が 1 件ではない(%d 件)" % len(crons)
    mi, hh = int(crons[0].group(1)), int(crons[0].group(2))
    if mi > 59 or hh > 23:
        return False, "cron の分/時が範囲外"
    jst_minutes = (hh * 60 + mi + 9 * 60) % (24 * 60)
    for p in plan.planned:
        pj = p.astimezone(core.JST)
        if pj.hour * 60 + pj.minute != jst_minutes or pj.second != 0:
            return False, "計画 %s の時刻が cron(UTC %02d:%02d = JST %02d:%02d)と合わない" % (core.fmt_jst(p), hh, mi, jst_minutes // 60, jst_minutes % 60)
    days = [p.astimezone(core.JST).date() for p in plan.planned]
    if len(set(days)) != len(days):
        return False, "同じ日に計画が複数ある(cron は 1 日 1 回)"
    return True, "cron(UTC %02d:%02d)= JST %02d:%02d で、計画 %d 件と一致" % (hh, mi, jst_minutes // 60, jst_minutes % 60, len(plan.planned))


def derive_state(records: Sequence[core.Record], scheduler: str) -> str:
    n = len([r for r in records if r.gen >= 1])
    if n > 3:
        return "OVERRUN"
    if n == 3:
        return {"off": "RUNS_COMPLETE_AND_STOPPED", "on": "RUNS_COMPLETE_SCHEDULER_ON"}.get(scheduler, "RUNS_COMPLETE_SCHEDULER_UNKNOWN")
    if scheduler == "off":
        return "STOPPED_EARLY"
    return "IN_PROGRESS"


# ---------------------------------------------------------------- 本体
def plan_label(root) -> Optional[str]:
    try:
        obj = json.loads((Path(root) / core.PLAN_NAME).read_text(encoding="utf-8"))
        v = obj.get("label") if isinstance(obj, dict) else None
        return v if isinstance(v, str) and v else None
    except (OSError, ValueError):
        return None


def verify(root, *, anchors_text: Optional[str] = None, use_git: bool = False, scheduler: str = "unknown", now: Optional[datetime] = None, expect_label: Optional[str] = None) -> Report:
    rep = Report()
    root = Path(root)
    label = plan_label(root)
    if label:
        rep.add(INFO, "C00", "ラベル: %s(本番ではない)" % label)
    else:
        rep.add(INFO, "C00", "ラベル: なし(本番の計画)")
    if expect_label is not None and label != expect_label:
        rep.add(FAIL, "C00", "ラベルが期待と違う(期待 %s、実際 %s)。別のキットの記録を見ている疑い" % (expect_label, label))
    # C02 計画
    try:
        plan = core.load_plan(root)
        rep.add(PASS, "C02", "plan.json 読込 OK(計画 %s / 許容 ±%d 分)" % (", ".join(core.fmt_jst(p) for p in plan.planned), int(plan.tolerance.total_seconds() // 60)))
    except core.HeartbeatError as e:
        rep.add(FAIL, "C02", str(e))
        return rep
    # C01 記録
    p = root / core.LOG_NAME
    if not p.is_file():
        rep.add(FAIL, "C01", "heartbeat.log が無い")
        return rep
    text = p.read_bytes().decode("utf-8", errors="replace")
    try:
        records = core.parse_log(text)
    except core.ChainError as e:
        rep.add(FAIL, "C01", str(e))
        if len(text.split("\n")) > 5:
            rep.add(FAIL, "C01", "状態: OVERRUN の疑い(行数が初期+3 回を超えている)")
        return rep
    h = records[-1]
    rep.add(PASS, "C01", "記録 %d 行の形式・行ハッシュ・連鎖・世代 OK" % len(records))
    rep.add(INFO, "C01", "記録の先頭ハッシュ(最新行)= %s / 最新世代=%d" % (h.line_sha, h.gen))
    # C03 指紋
    gen0 = records[0]
    diff = [r.gen for r in records[1:] if r.program_sha != gen0.program_sha]
    if diff:
        rep.add(FAIL, "C03", "世代 %s のプログラム指紋が初期行と違う(実行中にコードが変わった)" % diff)
    try:
        cur = core.manifest_hash(root)
        if cur != gen0.program_sha:
            rep.add(FAIL, "C03", "現在のコード/ワークフロー/計画の指紋が初期行と違う(変更されている)")
        elif not diff:
            rep.add(PASS, "C03", "プログラム指紋が初期行・全実行行・現在のファイルで一致")
    except core.ManifestError as e:
        rep.add(FAIL, "C03", str(e))
    # C04 判定の再計算
    ok4 = True
    for r in records[1:]:
        exp_planned = core.fmt_jst(plan.planned[r.gen - 1])
        if r.planned != exp_planned:
            rep.add(FAIL, "C04", "世代 %d の計画時刻 %s が plan.json(%s)と違う" % (r.gen, r.planned, exp_planned))
            ok4 = False
            continue
        t = core.parse_ts(r.platform_start if r.platform_start != "-" else r.self_time)
        st = core.status_for_gen(t, plan, r.gen)
        if st != r.status:
            rep.add(FAIL, "C04", "世代 %d の判定 %s が再計算(%s)と違う" % (r.gen, r.status, st))
            ok4 = False
        if r.platform_start != "-":
            if abs(core.parse_ts(r.self_time) - core.parse_ts(r.platform_start)) > timedelta(minutes=10):
                rep.add(WARN, "C04", "世代 %d: プラットフォーム開始時刻と自己申告時刻が 10 分超ずれている" % r.gen)
        else:
            rep.add(WARN, "C04", "世代 %d: プラットフォーム開始時刻が無く、自己申告時刻で判定されている" % r.gen)
    for a, b in zip(records[1:], records[2:]):
        if core.parse_ts(b.self_time) <= core.parse_ts(a.self_time):
            rep.add(FAIL, "C04", "世代 %d と %d の自己申告時刻が増加していない" % (a.gen, b.gen))
            ok4 = False
    if ok4 and len(records) > 1:
        rep.add(PASS, "C04", "実行 %d 回の判定・計画時刻を再計算して一致" % (len(records) - 1))
    elif len(records) == 1:
        rep.add(INFO, "C04", "実行行はまだ無い(初期行のみ)")
    # C06 欠落
    if now is not None:
        miss = core.missing_gens(records, plan, now)
        if miss:
            rep.add(WARN, "C06", "MISSING(欠落。後から埋めない): 世代 %s" % miss)
        else:
            rep.add(INFO, "C06", "確認時点(%s)で欠落した枠はない" % core.fmt_jst(now))
    # C09 cron
    wf = root / ".github" / "workflows" / "heartbeat.yml"
    if wf.is_file():
        ok, msg = check_cron_alignment(wf.read_text(encoding="utf-8"), plan)
        rep.add(PASS if ok else FAIL, "C09", msg)
    else:
        rep.add(WARN, "C09", "ワークフローファイルが無く、cron と計画の整合を検査できない")
    # C07 控え
    anchors = []
    if anchors_text is not None:
        try:
            anchors, fin = parse_anchors(anchors_text)
            check_anchors(rep, records, anchors, fin)
        except AnchorError as e:
            rep.add(FAIL, "C07", "控えファイルの形式: %s" % e)
    else:
        rep.add(INFO, "C07", "控えファイル未指定(--anchors)。突き合わせは省略")
    # C08 git
    if use_git:
        check_git(rep, root, records, text, anchors)
    # 状態
    rep.add(INFO, "STATE", "状態: %s(実行 %d/3、定時実行の停止: %s)" % (derive_state(records, scheduler), len(records) - 1, scheduler))
    if scheduler == "unknown" and len(records) == 4:
        rep.add(WARN, "STATE", "3 回完了と『定時実行の停止』は別。Actions 画面でワークフローが Disabled か確認し --scheduler off を付けて再実行")
    return rep


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="CORE-004 第1実証: 記録全体の検算(読み取り専用)")
    ap.add_argument("--root", default=".")
    ap.add_argument("--anchors", help="控えファイルのパス")
    ap.add_argument("--git", action="store_true", help="git 履歴も検査する")
    ap.add_argument("--scheduler", choices=["on", "off", "unknown"], default="unknown", help="定時実行(ワークフロー)の状態。画面で確認した値")
    ap.add_argument("--now", help="確認時刻(ISO8601、省略時は現在)")
    ap.add_argument("--expect-label", help="計画のラベルが一致することを要求する(取り違え防止。例: REHEARSAL)")
    a = ap.parse_args(argv)
    now = core.parse_ts(a.now) if a.now else datetime.now(timezone.utc)
    atext = Path(a.anchors).read_bytes().decode("utf-8") if a.anchors else None
    rep = verify(a.root, anchors_text=atext, use_git=a.git, scheduler=a.scheduler, now=now, expect_label=a.expect_label)
    print(rep.render())
    return 0 if rep.ok else 1


if __name__ == "__main__":
    sys.exit(main())
