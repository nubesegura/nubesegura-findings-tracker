"""One scan and its sending: `python -I main.py <tool> [--repository DIR] [--rules DIR --folder DIR ...]`.

It never makes a workflow fail. A scan that fails is sent as failed, with a closed reason and nothing of the tool.
"""

import argparse
import os
import sys
from pathlib import Path
from typing import NoReturn

_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(_ROOT), str(_ROOT / "src" / "backend")]
try:
    from findings_tracker.domain.report import FailureReason, Tool, failed_mark
    from sender import checkov, gitleaks, pip_audit, send
    from sender.evidence import ScanFailed, tracked_files
except Exception:
    if __name__ != "__main__":
        raise
    print("::warning::The findings report was not sent.")
    raise SystemExit(0) from None


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # The default one prints the arguments, which can have a path of the runner.
        raise ValueError("wrong arguments")


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = _Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("tool", choices=[tool.value for tool in Tool])
    parser.add_argument("--repository", type=Path, default=Path())
    parser.add_argument("--python", default=sys.executable, help="interpreter that has the tool")
    parser.add_argument("--gitleaks", default="gitleaks", help="gitleaks program")
    parser.add_argument("--rules", type=Path, help="checkout of the rules repository")
    parser.add_argument("--folder", action="append", help="folder for Checkov; `templates` if none")
    parser.add_argument("--environment", default="prod", help="rule set of Checkov")
    return parser.parse_args(argv)


def _scan(arguments: argparse.Namespace) -> bytes:
    repository = arguments.repository.resolve()
    if arguments.tool == Tool.GITLEAKS:
        return gitleaks.scan(arguments.gitleaks, repository)
    tracked = tracked_files(repository)
    if arguments.tool == Tool.PIP_AUDIT:
        return pip_audit.scan(arguments.python, repository, tracked)
    if arguments.rules is None:
        raise ScanFailed(FailureReason.SETUP_FAILED)
    folders = arguments.folder or ["templates"]
    options = checkov.Options(arguments.rules.resolve(), folders, arguments.environment, arguments.python)
    return checkov.scan(options, repository, tracked)


def main(argv: list[str], runtime: send.Runtime) -> int:
    try:
        arguments = _arguments(argv)
        tool = Tool(arguments.tool)
        try:
            data = _scan(arguments)
        except Exception as error:
            reason = error.reason if isinstance(error, ScanFailed) else FailureReason.TOOL_ERROR
            print(f"::warning::The {tool} scan failed ({reason}).")
            data = failed_mark(tool, reason)
        send.send_report(data, tool, runtime)
    except Exception:
        # No detail: the text of an exception can carry a path, a value or the address.
        print("::warning::The findings report was not sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], send.Runtime(os.environ)))
