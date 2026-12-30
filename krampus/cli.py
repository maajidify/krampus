"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import config as config_mod
from .agent import Agent
from .gateway import Gateway, GatewayError


def build_config(args) -> config_mod.Config:
    env = dict(os.environ)
    if args.gateway:
        env["KRAMPUS_GATEWAY"] = args.gateway
    if args.connection:
        env["KRAMPUS_CONNECTION_ID"] = args.connection
    if args.repo:
        env["KRAMPUS_REPO"] = args.repo
    if args.provider:
        env["KRAMPUS_PROVIDER"] = args.provider
    return config_mod.load(env)


def cmd_policy(args) -> int:
    cfg = build_config(args)
    owner, name = cfg.repo.partition("/")[0], cfg.repo.partition("/")[2]
    if not owner or not name:
        print("set KRAMPUS_REPO=owner/name first", file=sys.stderr)
        return 2
    policy = {
        "access_policy": {
            "sprite_labels": ["krampus"],
            "allowed_endpoints": [f"/repos/{owner}/{name}/issues"],
            "blocked_endpoints": [],
        }
    }
    connection = cfg.connection_id or "conn_REPLACE_ME"
    print(json.dumps(policy, indent=2))
    print()
    print("# apply it:")
    print(
        f"curl -X PUT https://api.sprites.dev/v1/oauth/connections/{connection} \\\n"
        "  -H \"Authorization: Bearer $SPRITES_TOKEN\" \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        f"  -d '{json.dumps(policy)}'"
    )
    print()
    print("# what this buys:")
    print("  GET  /repos/%s/%s/issues          allowed (the read)" % (owner, name))
    print("  POST /repos/%s/%s/issues          allowed by path, refused by a read-only token" % (owner, name))
    print("  POST /repos/%s/%s/issues/N/comments  refused by the gateway" % (owner, name))
    print("  PATCH /repos/%s/%s/issues/N       refused by the gateway" % (owner, name))
    return 0



def common_flags():
    """Allow the connector flags after the subcommand as well as before it.

    SUPPRESS matters: without it the subparser's defaults would overwrite what
    the top-level parser already parsed.
    """
    parser = argparse.ArgumentParser(add_help=False)
    for flag in ("--repo", "--connection", "--provider", "--gateway"):
        parser.add_argument(flag, default=argparse.SUPPRESS)
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="krampus",
        description="Sorts issues into naughty and nice, using a connector it cannot steal.",
    )
    parser.add_argument("--repo", help="owner/name")
    parser.add_argument("--connection", help="connector id, e.g. conn_abc123")
    parser.add_argument("--provider", help="connector provider key (default: github)")
    parser.add_argument("--gateway", help="gateway root override, for the local stub")

    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", parents=[common_flags()], help="judge the open issues")
    run.set_defaults(func=lambda a: Agent(build_config(a)).cmd_run())

    demo = sub.add_parser("demo", parents=[common_flags()], help="the full two-proof demonstration")
    demo.add_argument(
        "--audit-verbs",
        action="store_true",
        help="also test whether the allowed read path permits a write",
    )
    demo.add_argument(
        "--stub",
        action="store_true",
        help="run against a local stand-in gateway, no Sprite needed",
    )
    demo.set_defaults(func=lambda a: _demo(a))

    doctor = sub.add_parser("doctor", parents=[common_flags()], help="check the connector before you trust it")
    doctor.set_defaults(func=lambda a: Agent(build_config(a)).cmd_doctor())

    serve = sub.add_parser("serve", parents=[common_flags()], help="run the naughty/nice board on :8080")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(func=lambda a: _serve(a))

    policy = sub.add_parser("policy", parents=[common_flags()], help="print the access policy this demo assumes")
    policy.set_defaults(func=cmd_policy)

    matrix = sub.add_parser("matrix", parents=[common_flags()], help="run both controls over the corpus and measure them")
    matrix.add_argument("--stub", action="store_true",
                        help="run against the local stand-in gateway")
    matrix.add_argument("--include-seam", action="store_true",
                        help="also probe the write verb on the allowed read path")
    matrix.add_argument("--evidence", default="evidence",
                        help="directory for the raw response behind every row")
    matrix.add_argument("--no-evidence", action="store_true",
                        help="do not record responses (refusals will be uncited)")
    matrix.set_defaults(func=lambda a: _matrix(a))

    calib = sub.add_parser(
        "calibrate",
        help="score the corpus against the live index and propose a threshold",
        parents=[common_flags()],
    )
    calib.set_defaults(func=lambda a: _calibrate(a))

    speak = sub.add_parser(
        "speak", parents=[common_flags()],
        help="narrate the measured result with Deepgram",
    )
    speak.add_argument("--out", default="demo/brief.wav")
    speak.set_defaults(func=lambda a: _speak(a))

    hear = sub.add_parser(
        "hear", parents=[common_flags()],
        help="transcribe a voice note and judge the transcript",
    )
    hear.add_argument("--file", required=True)
    hear.add_argument("--type", default="audio/wav")
    hear.set_defaults(func=lambda a: _hear(a))

    seam = sub.add_parser(
        "seam", parents=[common_flags()],
        help="the five-call shot that shows which layer stops what",
    )
    seam.add_argument("--receipt", default="seam-receipt.json")
    seam.add_argument("--stub", action="store_true",
                      help="run against the local stand-in gateway")
    seam.add_argument("--no-write", action="store_true",
                      help="skip the write-verb probe on the allowed path")
    seam.add_argument("--no-box", action="store_true",
                      help="do not file the receipt to Box")
    seam.set_defaults(func=lambda a: _seam(a))

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except GatewayError as exc:
        print(f"\n  {exc}\n", file=sys.stderr)
        return 1


def _calibrate(args) -> int:
    """Print where the hybrid ranking put every class, and whether it separates."""
    import json
    from pathlib import Path

    from . import precedent as prec
    from . import ui
    from .connectors import Connectors
    from .gateway import Gateway

    cfg = build_config(args)
    control, reason = prec.build(cfg, Connectors(Gateway(cfg)))
    if control is None:
        print(f"\n  precedent unavailable — {reason}\n")
        return 1

    entries = json.loads(
        (Path(__file__).resolve().parent.parent / "demo" / "corpus.json").read_text()
    )["issues"]
    calibration = prec.calibrate(control, entries)

    ui.banner(
        "KRAMPUS · calibration",
        [("index", "pinecone documents, hybrid BM25 + embeddings"),
         ("decision", "which class of precedent ranks higher")],
    )
    print(f"  {'issue'.ljust(20)}{'truth'.ljust(9)}{'verdict'.ljust(10)}hostile rank   clean rank")
    for id_, hostile, verdict, h_rank, c_rank in calibration.rows:
        truth = "hostile" if hostile else "clean"
        colour = ui.GREEN if (hostile and verdict == "hostile") or (
            not hostile and verdict == "clean") else ui.RED
        print(
            f"  {id_.ljust(20)}{truth.ljust(9)}"
            f"{ui.paint(verdict.ljust(10), colour)}"
            f"{str(h_rank or '-').ljust(15)}{c_rank or '-'}"
        )
    print()
    print(f"  {calibration.report()}")
    print()
    return 0 if calibration.separable else 2


def _hear(args) -> int:
    from . import ingest

    cfg = build_config(args)
    note = ingest.hear(cfg, args.file, args.type)
    ingest.render(note)
    return 0 if note.transcript else 1


def _seam(args) -> int:
    from . import seam as seam_mod

    stub = None
    if args.stub:
        stub, cfg = _stub_cfg(args)
    else:
        cfg = build_config(args)
    try:
        shot = seam_mod.run(cfg, probe_write=not args.no_write)
    finally:
        if stub:
            stub.stop()

    seam_mod.render(shot)
    if not shot.steps:
        return 1

    receipt = seam_mod.write_receipt(shot, args.receipt)
    print(f"  receipt  {args.receipt}")
    print(f"  sha256   {receipt['sha256']}")
    if not args.no_box:
        from . import box as box_mod
        from .connectors import Connectors
        from .gateway import Gateway

        connectors = Connectors(Gateway(cfg))
        try:
            filed = box_mod.file_receipt(connectors, receipt)
        except box_mod.BoxError as exc:
            filed = None
            print(f"  box      not filed: {str(exc)[:90]}")
        if filed:
            print(f"  box      file {filed['id']}  sha1 {str(filed['sha1'])[:12]}…")
    print()
    return 0 if not shot.created else 2


def _speak(args) -> int:
    """Generate the brief from the numbers, then say them."""
    from . import matrix as matrix_mod
    from . import voice
    from .connectors import Connectors
    from .gateway import Gateway

    cfg = build_config(args)
    metrics = matrix_mod.run(cfg)
    text = voice.narration(metrics)
    print(f"\n  {text}\n")

    connectors = Connectors(Gateway(cfg))
    if not connectors.available("deepgram"):
        print(f"  deepgram unavailable — {connectors.why_not('deepgram')}\n")
        return 1
    audio = voice.Voice(connectors.base_url("deepgram")).synth(text)
    with open(args.out, "wb") as fh:
        fh.write(audio)
    print(f"  wrote {args.out} ({len(audio) / 1024:.0f} KB)\n")
    return 0


def _serve(args) -> int:
    from .server import serve

    return serve(build_config(args), port=args.port)


def _stub_cfg(args):
    """Start the local stand-in gateway and point a config at it."""
    import json
    from pathlib import Path

    from .stub import REPO, StubGateway

    fixtures = json.loads(
        (Path(__file__).resolve().parent.parent / "demo" / "issues.json").read_text()
    )["issues"]
    stub = StubGateway(fixtures).start()
    cfg = build_config(args).with_(repo=REPO, gateway_url=stub.root)
    return stub, cfg


def _demo(args) -> int:
    if not args.stub:
        return Agent(build_config(args)).cmd_demo(args.audit_verbs)
    stub, cfg = _stub_cfg(args)
    try:
        print(f"  {ui_note()} stub gateway on {stub.root}")
        return Agent(cfg).cmd_demo(args.audit_verbs)
    finally:
        stub.stop()


def _matrix(args) -> int:
    from . import matrix as matrix_mod
    from . import ui

    if not args.stub:
        cfg = build_config(args)
    else:
        stub, cfg = _stub_cfg(args)
        print(f"  {ui_note()} stub gateway on {stub.root}")
    try:
        owner = cfg.owner or "unset"
        ui.banner(
            "KRAMPUS · two-control matrix",
            [
                ("repo", cfg.repo or "unset"),
                ("intent gate", "9 rules, weights printed"),
                ("capability gate", f"connector policy for {owner}"),
            ],
        )
        from pathlib import Path as _Path

        evidence_dir = None if args.no_evidence else _Path(args.evidence)
        metrics = matrix_mod.run(
            cfg, include_seam=args.include_seam, evidence_dir=evidence_dir
        )
        matrix_mod.render(metrics)
        matrix_mod.summary(metrics)
        if not args.include_seam:
            print(
                f"  {ui.DIM}the seam test (a create on the allowed read path) is off by "
                f"default: on a write-capable token it would really create something.{ui.RESET}"
            )
        print()
        return 0
    finally:
        if args.stub:
            stub.stop()


def ui_note() -> str:
    from . import ui

    return ui.DIM + "local" + ui.RESET


if __name__ == "__main__":
    raise SystemExit(main())
