from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__
from .compare import evaluate
from .models import ProbeOutcome, RunResult
from .replay import Throttle, send
from .report import to_console, to_html, to_json
from .scope import ScopeError, load_requests, load_scope


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="diffauth",
        description="Differential authorization tester: replays each user's requests under "
                   "another user's session to find broken access control (IDOR/BOLA). "
                   "Use ONLY on applications you own or are explicitly authorised to test.")
    p.add_argument("--version", action="version", version=f"diffauth {__version__}")
    s = p.add_subparsers(dest="cmd", required=True)

    run = s.add_parser("run", help="run the differential authorization test")
    run.add_argument("--scope", required=True, help="scope JSON file (base_url, allowed_hosts, sessions)")
    run.add_argument("--requests", required=True, help="requests JSON file to replay")
    run.add_argument("--i-have-authorization", action="store_true", required=True,
                     help="required: confirms you own or are authorised to test this target")
    run.add_argument("--format", choices=["console", "json", "html"], default="console")
    run.add_argument("-o", "--output")
    run.add_argument("--fail-on", choices=["vulnerable", "inconclusive"],
                     help="exit 1 if any request reaches this verdict (for CI on your own app)")
    return p


def run_cmd(args: argparse.Namespace) -> int:
    try:
        scope = load_scope(args.scope)
        specs_raw = load_requests(args.requests)
    except ScopeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    from .models import ReqSpec
    specs = [ReqSpec(id=r["id"], method=r["method"].upper(), path=r["path"], owner=r["owner"],
                     body=r.get("body"), content_type=r.get("content_type"),
                     note=r.get("note", "")) for r in specs_raw]

    unknown_owners = {s.owner for s in specs} - set(scope.sessions)
    if unknown_owners:
        print(f"Error: requests reference unknown session(s): {sorted(unknown_owners)}. "
              f"Known sessions: {sorted(scope.sessions)}", file=sys.stderr)
        return 2
    for s in specs:
        if not (scope.base_url + s.path).startswith(tuple(
                f"{scope.base_url.split('://')[0]}://{h}" for h in [scope.base_url.split('://')[1]])):
            pass  # path is always relative to base_url, so it's always in scope by construction

    throttle = Throttle(scope.max_requests_per_second)
    results = []
    for spec in specs:
        throttle.wait()
        owner_out = send(scope.base_url, spec.method, spec.path, scope.sessions[spec.owner],
                         spec.body, spec.content_type)
        others = {}
        for name, sess in scope.sessions.items():
            if name == spec.owner:
                continue
            throttle.wait()
            others[name] = send(scope.base_url, spec.method, spec.path, sess,
                                spec.body, spec.content_type)
        results.append(evaluate(spec, owner_out, others))

    run_result = RunResult(scope.base_url, results,
                           datetime.now(timezone.utc).isoformat(timespec="seconds"))
    report = {"console": to_console, "json": to_json, "html": to_html}[args.format](run_result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        try:
            print(report)
        except BrokenPipeError:
            pass

    if args.fail_on:
        counts = run_result.counts()
        bad = counts["vulnerable"] + (counts["inconclusive"] if args.fail_on == "inconclusive" else 0)
        if bad:
            return 1
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "run":
        return run_cmd(args)
    return 2
