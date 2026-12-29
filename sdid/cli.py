"""Standalone unified CLI entrypoint for `sdid` (`sdid spec`, `sdid ledger`, `sdid split-audit`, `sdid version`).

Pure Python standard library (`0s` startup; zero hard runtime dependency on `rule0`).
"""

from __future__ import annotations

import sys
from typing import Optional, Sequence

from sdid import __version__


def _print_help() -> None:
    print(
        f"sdid {__version__} — Twin-Loop Spec-Driven Iterative Development & Experiment Ledger\n"
        "\n"
        "Usage: sdid <subcommand> [args...]\n"
        "\n"
        "Subcommands:\n"
        "  spec          Validate, compile, audit, and analyze Twin-Loop SDID specs (`spec/`)\n"
        "  machines      Validate declarative YAML state machine specs (`spec/machines/*.fsm.yaml`)\n"
        "  ledger        Append, render, compare, and verify empirical experiment ledgers\n"
        "  split-audit   Verify train/val/test group disjointness and split manifests\n"
        "  version       Print installed sdid version\n"
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        _print_help()
        return 0

    cmd = args[0]
    rest = args[1:]
    if cmd in ("version", "--version", "-V"):
        print(f"sdid {__version__}")
        return 0
    if cmd == "spec":
        from sdid.spec import main as spec_main

        return spec_main(rest)
    if cmd == "machines":
        from sdid.machines import main as machines_main

        return machines_main(rest)
    if cmd == "ledger":
        from sdid.ledger import main as ledger_main

        return ledger_main(rest)
    if cmd in ("split-audit", "split_audit"):
        from sdid.split_audit import main as split_audit_main

        return split_audit_main(rest)

    print(f"ERROR: Unknown sdid subcommand {cmd!r}. Run `sdid --help` for usage.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
