# -*- coding: utf-8 -*-
"""CORE-004 第1実証「心拍プログラム」のコア(GitHub に依存しない)。

- Python 標準ライブラリのみ。ネットワークに接続しない。AI を呼ばない。
- 役割: (1) 状態を ON_TIME / DELAYED / DUPLICATE_REJECTED などに分類する、
        (2) 3 回で自分から終了する(4 回目以降は何も追記しない)、
        (3) 記録の行を SHA-256 で連鎖させる、
        (4) 欠落した実行枠を後から埋めない。
- git の commit / push は github_connector.py(接続部)が行う。ここでは行わない。
- 合成物のみ。秘密情報・実データを含まない。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

JST = timezone(timedelta(hours=9), "JST")  # 日本時間(UTC+9)。夏時間はない。
ZERO_HASH = "0" * 64

LOG_NAME = "heartbeat.log"
PLAN_NAME = "plan.json"
# プログラム指紋(manifest)の対象。リポジトリ内のパス。記録(heartbeat.log)は含めない。
MANIFEST_FILES: Tuple[str, ...] = (
    ".github/workflows/heartbeat.yml",
    "github_connector.py",
    "heartbeat_core.py",
    "plan.json",
    "verify_chain.py",
)

STATUS_INIT = "INIT"
STATUS_ON_TIME = "ON_TIME"
STATUS_DELAYED = "DELAYED"
STATUS_DUPLICATE = "DUPLICATE_REJECTED"
RECORDED_STATUSES = (STATUS_ON_TIME, STATUS_DELAYED)

# 追記しない状態(Decision.status)
ST_NOT_YET = "NOT_YET"
ST_COMPLETE = "RUNS_COMPLETE"
ST_EXPIRED = "PLAN_EXPIRED"
ST_PROGRAM_CHANGED = "PROGRAM_CHANGED"
ST_CLOCK = "CLOCK_ANOMALY"

# 終了コード
EXIT_OK = 0
EXIT_PLAN = 2
EXIT_CHAIN = 3
EXIT_PROGRAM = 4
EXIT_DUPLICATE = 5
EXIT_PUSH = 6
EXIT_CLOCK = 7

ACTION_APPEND = "APPEND"
ACTION_NOOP = "NOOP"
ACTION_REJECT = "REJECT"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})$")


class HeartbeatError(Exception):
    pass


class ChainError(HeartbeatError):
    """記録の形式・連鎖・世代の不整合。"""


class PlanError(HeartbeatError):
    """計画(plan.json)の不整合。"""


class ManifestError(HeartbeatError):
    """プログラム指紋の対象ファイルが無い。"""


# ---------------------------------------------------------------- 時刻・ハッシュ
def parse_ts(text: str) -> datetime:
    s = text.strip()
    if not _TS.match(s):
        raise ValueError("時刻の形式が不正: %r" % text)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s)


def fmt_jst(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("タイムゾーンのない時刻は使えない")
    return dt.astimezone(JST).isoformat(timespec="seconds")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_bytes(data: bytes) -> bytes:
    """改行コードと末尾の改行の揺れ(スマホからの貼り付けなど)を吸収する。"""
    text = data.decode("utf-8")
    if text.startswith("\ufeff"):
        text = text[1:]
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.rstrip("\n") + "\n"
    return text.encode("utf-8")


def manifest_hash(root, files: Sequence[str] = MANIFEST_FILES) -> str:
    parts = []
    for name in sorted(files):
        p = Path(root) / name
        if not p.is_file():
            raise ManifestError("プログラム指紋の対象が無い: %s" % name)
        parts.append("%s\t%s\n" % (name, sha256_hex(normalize_bytes(p.read_bytes()))))
    return sha256_hex("".join(parts).encode("utf-8"))


# ---------------------------------------------------------------- 計画
@dataclass(frozen=True)
class Plan:
    planned: Tuple[datetime, ...]
    tolerance: timedelta
    delay_upper: timedelta


def parse_plan(text: str) -> Plan:
    try:
        obj = json.loads(text)
    except ValueError as e:
        raise PlanError("plan.json が JSON として読めない: %s" % e)
    try:
        runs = int(obj["runs"])
        planned = tuple(parse_ts(x) for x in obj["planned_jst"])
        tol = timedelta(minutes=int(obj["tolerance_minutes"]))
        upper = timedelta(hours=int(obj["delay_upper_hours"]))
    except (KeyError, TypeError, ValueError) as e:
        raise PlanError("plan.json の項目が不正: %s" % e)
    if runs != 3 or len(planned) != runs:
        raise PlanError("実行回数は 3 回で、planned_jst も 3 件でなければならない")
    if not (timedelta(minutes=1) <= tol <= timedelta(minutes=60)):
        raise PlanError("許容幅は 1〜60 分")
    if not (timedelta(hours=1) <= upper <= timedelta(hours=48)):
        raise PlanError("最後の枠の遅延上限は 1〜48 時間")
    for a, b in zip(planned, planned[1:]):
        if not (b - a > 2 * tol):
            raise PlanError("計画時刻の間隔は許容幅の 2 倍より大きくなければならない")
    return Plan(planned=planned, tolerance=tol, delay_upper=upper)


def load_plan(root) -> Plan:
    p = Path(root) / PLAN_NAME
    if not p.is_file():
        raise PlanError("plan.json が無い")
    return parse_plan(p.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 記録(連鎖)
@dataclass(frozen=True)
class Record:
    gen: int
    planned: str
    platform_start: str
    self_time: str
    exit_code: str
    status: str
    program_sha: str
    prev_sha: str
    line_sha: str

    def body(self) -> str:
        return "|".join(
            [
                str(self.gen),
                self.planned,
                self.platform_start,
                self.self_time,
                self.exit_code,
                self.status,
                self.program_sha,
                self.prev_sha,
            ]
        )

    def to_line(self) -> str:
        return self.body() + "|" + self.line_sha


def compute_line_sha(body: str) -> str:
    return sha256_hex(body.encode("utf-8"))


def make_record(gen, planned, platform_start, self_time, exit_code, status, program_sha, prev_sha) -> Record:
    r = Record(gen, planned, platform_start, self_time, exit_code, status, program_sha, prev_sha, "0" * 64)
    return Record(gen, planned, platform_start, self_time, exit_code, status, program_sha, prev_sha, compute_line_sha(r.body()))


def _check_field_chars(i: int, fields: Sequence[str]) -> None:
    for f in fields:
        if f == "" or "|" in f or "\n" in f or "\r" in f:
            raise ChainError("%d 行目: 欄が空、または不正な文字を含む" % i)


def parse_log(text: str) -> List[Record]:
    """記録全体を検算して Record の列を返す。不整合なら ChainError。"""
    if text == "":
        raise ChainError("記録が空")
    if "\r" in text:
        raise ChainError("記録に CR がある(改行は LF のみ)")
    if not text.endswith("\n"):
        raise ChainError("記録の末尾に改行がない(追記すると行が壊れる)")
    lines = text.split("\n")[:-1]
    if len(lines) > 4:
        raise ChainError("記録の行数が多すぎる(世代 0 + 実行 3 回まで)")
    out: List[Record] = []
    prev_line_sha = ZERO_HASH
    prev_gen = -1
    for idx, line in enumerate(lines, 1):
        fields = line.split("|")
        if len(fields) != 9:
            raise ChainError("%d 行目: 欄の数が 9 ではない" % idx)
        _check_field_chars(idx, fields)
        gen_s, planned, plat, selft, ec, status, psha, prev, lsha = fields
        if not gen_s.isdigit() or (len(gen_s) > 1 and gen_s.startswith("0")):
            raise ChainError("%d 行目: 世代が不正" % idx)
        gen = int(gen_s)
        for name, h in (("プログラム指紋", psha), ("前行ハッシュ", prev), ("行ハッシュ", lsha)):
            if not _HEX64.match(h):
                raise ChainError("%d 行目: %s が 64 桁の小文字 16 進ではない" % (idx, name))
        rec = Record(gen, planned, plat, selft, ec, status, psha, prev, lsha)
        if compute_line_sha(rec.body()) != lsha:
            raise ChainError("%d 行目: 行ハッシュが一致しない(行が書き換えられている)" % idx)
        if prev != prev_line_sha:
            raise ChainError("%d 行目: 前行ハッシュが直前の行と一致しない(連鎖の断絶)" % idx)
        if idx == 1:
            if gen != 0 or status != STATUS_INIT or planned != "-" or plat != "-" or ec != "-" or prev != ZERO_HASH:
                raise ChainError("1 行目が初期行(世代 0・INIT)ではない")
            try:
                parse_ts(selft)
            except ValueError as e:
                raise ChainError("1 行目: %s" % e)
        else:
            if status not in RECORDED_STATUSES:
                raise ChainError("%d 行目: 判定が ON_TIME / DELAYED ではない" % idx)
            if not (1 <= gen <= 3) or gen <= prev_gen:
                raise ChainError("%d 行目: 世代が 1〜3 の増加列になっていない" % idx)
            if ec != "0":
                raise ChainError("%d 行目: 終了コードが 0 ではない" % idx)
            try:
                parse_ts(planned)
                parse_ts(selft)
                if plat != "-":
                    parse_ts(plat)
            except ValueError as e:
                raise ChainError("%d 行目: %s" % (idx, e))
        prev_gen = gen
        prev_line_sha = lsha
        out.append(rec)
    return out


def load_log(root) -> Tuple[str, List[Record]]:
    p = Path(root) / LOG_NAME
    if not p.is_file():
        raise ChainError("heartbeat.log が無い")
    text = p.read_bytes().decode("utf-8")
    return text, parse_log(text)


def head(records: Sequence[Record]) -> Record:
    return records[-1]


# ---------------------------------------------------------------- 分類と決定
def status_for_gen(t: datetime, plan: Plan, gen: int) -> Optional[str]:
    """時刻 t を、世代 gen の枠に対する ON_TIME / DELAYED として分類する。枠外なら None。"""
    n = len(plan.planned)
    p = plan.planned[gen - 1]
    if abs(t - p) <= plan.tolerance:
        return STATUS_ON_TIME
    after = p + plan.tolerance
    if gen < n:
        upper = plan.planned[gen] - plan.tolerance
        if after < t < upper:
            return STATUS_DELAYED
    else:
        upper = p + plan.delay_upper
        if after < t <= upper:
            return STATUS_DELAYED
    return None


def missing_gens(records: Sequence[Record], plan: Plan, now: datetime) -> List[int]:
    """確認時に付ける MISSING。記録に無く、確認期限を過ぎた世代。(記録は書き換えない)"""
    done = {r.gen for r in records if r.gen >= 1}
    n = len(plan.planned)
    out = []
    for i in range(1, n + 1):
        deadline = plan.planned[i] - plan.tolerance if i < n else plan.planned[-1] + plan.delay_upper
        if i not in done and now >= deadline:
            out.append(i)
    return out


@dataclass(frozen=True)
class Decision:
    action: str
    gen: Optional[int]
    status: str
    message: str
    exit_code: int


def decide(t: datetime, plan: Plan, records: Sequence[Record]) -> Decision:
    n = len(plan.planned)
    done = {r.gen for r in records if r.gen >= 1}
    if len(done) >= n:
        return Decision(ACTION_NOOP, None, ST_COMPLETE, "実行は %d 回すべて記録済み。何も追記しない。" % n, EXIT_OK)
    if t > plan.planned[-1] + plan.delay_upper:
        return Decision(ACTION_NOOP, None, ST_EXPIRED, "計画の期限を過ぎた。欠落した枠は後から埋めない。何も追記しない。", EXIT_OK)
    if t < plan.planned[0] - plan.tolerance:
        return Decision(ACTION_NOOP, None, ST_NOT_YET, "最初の計画の枠より前。何も追記しない。", EXIT_OK)
    for gen in range(1, n + 1):
        st = status_for_gen(t, plan, gen)
        if st is None:
            continue
        if gen in done:
            return Decision(ACTION_REJECT, gen, STATUS_DUPLICATE, "世代 %d は記録済み。重複として拒否し、追記しない。" % gen, EXIT_DUPLICATE)
        if any(g > gen for g in done):
            return Decision(ACTION_REJECT, gen, ST_CLOCK, "より後の世代が既にあるのに、前の世代の時刻になっている(時計の異常)。追記しない。", EXIT_CLOCK)
        return Decision(ACTION_APPEND, gen, st, "世代 %d を %s として追記する。" % (gen, st), EXIT_OK)
    return Decision(ACTION_NOOP, None, ST_EXPIRED, "どの枠にも当たらない。何も追記しない。", EXIT_OK)  # 到達しない想定


@dataclass(frozen=True)
class StepResult:
    decision: Decision
    record: Optional[Record]
    new_log_text: Optional[str]
    program_sha: Optional[str]
    old_head: Optional[Record]


def heartbeat_step(root, now_self: datetime, platform_start: Optional[datetime]) -> StepResult:
    """1 回分の判断。ファイルは書かない(書くのは接続部)。後埋めはしない。

    判定に使う時刻は、プラットフォーム側の開始時刻があればそれ、なければ自己申告時刻。
    """
    plan = load_plan(root)
    text, records = load_log(root)
    psha = manifest_hash(root)
    gen0 = records[0]
    if psha != gen0.program_sha:
        d = Decision(ACTION_REJECT, None, ST_PROGRAM_CHANGED, "プログラム指紋が初期記録と一致しない。追記しない。自動修復しない。", EXIT_PROGRAM)
        return StepResult(d, None, None, psha, head(records))
    t = platform_start if platform_start is not None else now_self
    d = decide(t, plan, records)
    if d.action != ACTION_APPEND:
        return StepResult(d, None, None, psha, head(records))
    rec = make_record(
        d.gen,
        fmt_jst(plan.planned[d.gen - 1]),
        fmt_jst(platform_start) if platform_start is not None else "-",
        fmt_jst(now_self),
        "0",
        d.status,
        psha,
        head(records).line_sha,
    )
    new_text = text + rec.to_line() + "\n"
    parse_log(new_text)  # 自己検算(失敗したら書かせない)
    return StepResult(d, rec, new_text, psha, head(records))
