"""One scan and what follows it: `python -I main.py <tool> [--mode M] [--repository DIR] ...`.

`send` (the default) sends the report and never makes a workflow fail: a scan that fails is sent as failed, with a
closed reason and nothing of the tool. `ask` only asks for the exceptions and never fails either. `check` compares the
scan with them and ends as `compare.py` does; anything that goes wrong ends with 2, never with a pass. The images
(`ecr`) are only sent.
"""

import argparse
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import NoReturn

_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(_ROOT), str(_ROOT / "src" / "backend")]
try:
    from findings_tracker.domain.report import FailureReason, Tool, failed_mark
    from sender import ask, checkov, compare, ecr, gitleaks, pip_audit, send
    from sender.evidence import ScanFailed, tracked_files
except Exception:
    if __name__ != "__main__":
        raise
    if "--mode=check" in sys.argv:
        print("::error::The check did not run.")
        raise SystemExit(2) from None
    print("::warning::The findings report was not sent.")
    raise SystemExit(0) from None


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # The default one prints the arguments, which can have a path of the runner.
        raise ValueError("wrong arguments")


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = _Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("tool", choices=[tool.value for tool in Tool])
    parser.add_argument("--mode", choices=["send", "check", "ask"], default="send")
    parser.add_argument("--exceptions", choices=["files", "api"], default="files", help="`send`: who excludes")
    parser.add_argument("--answer", type=Path, help="`check` of Checkov: what the job that asked handed over")
    parser.add_argument("--repository", type=Path, default=Path())
    parser.add_argument("--python", default=sys.executable, help="interpreter that has the tool")
    parser.add_argument("--gitleaks", default="gitleaks", help="gitleaks program")
    parser.add_argument("--rules", type=Path, help="checkout of the rules repository")
    parser.add_argument("--folder", action="append", help="folder for Checkov; `templates` if none")
    parser.add_argument("--environment", default="prod", help="rule set of Checkov")
    parser.add_argument("--images", default="", help="names of the images of `ecr`, or `none`")
    return parser.parse_args(argv)


def _scan(arguments: argparse.Namespace) -> bytes:
    repository = arguments.repository.resolve()
    # With the API, and in a check, the portal decides what is excluded: everything the tools find is reported.
    exclude = arguments.mode == "send" and arguments.exceptions == "files"
    if arguments.tool == Tool.GITLEAKS:
        return gitleaks.scan(arguments.gitleaks, repository, exclude=exclude)
    tracked = tracked_files(repository)
    if arguments.tool == Tool.PIP_AUDIT:
        return pip_audit.scan(arguments.python, repository, tracked, exclude=exclude)
    if arguments.rules is None:
        raise ScanFailed(FailureReason.SETUP_FAILED)
    folders = arguments.folder or ["templates"]
    options = checkov.Options(arguments.rules.resolve(), folders, arguments.environment, arguments.python)
    return checkov.scan(options, repository, tracked)


def _report(arguments: argparse.Namespace, runtime: send.Runtime) -> bytes:
    """The report of the scan, also when it fails."""
    tool = Tool(arguments.tool)
    try:
        if tool is Tool.ECR:
            return ecr.scan(arguments.images, arguments.repository.resolve(), runtime)
        return _scan(arguments)
    except Exception as error:
        reason = error.reason if isinstance(error, ScanFailed) else FailureReason.TOOL_ERROR
        print(f"::warning::The {tool} scan failed ({reason}).")
        return failed_mark(tool, reason)


# The answer goes to the next job as one environment variable, and Linux does not start a program with a larger one
# than 128 KiB.
MAX_HANDED_BYTES = 100_000


def _ask(tool: Tool, runtime: send.Runtime) -> None:
    answer = ask.ask(tool, int(runtime.environ["GITHUB_REPOSITORY_ID"]), runtime)
    handed = answer.handed()
    if len(handed) > MAX_HANDED_BYTES:
        print(f"::error::{len(answer.entries)} exceptions are too many to hand to the next job; none will count.")
        answer = compare.Answer(compare.Word.NO_ANSWER)
        handed = answer.handed()
    with Path(runtime.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"exceptions={handed}\n")
    if answer.word is compare.Word.USED:
        print("The exceptions were read.")
    else:
        print(f"::warning::The exceptions could not be read ({answer.word}). The scan goes on without them.")


def _check(arguments: argparse.Namespace, runtime: send.Runtime) -> int:
    data = _report(arguments, runtime)
    environ = runtime.environ
    branch = environ.get("GITHUB_BASE_REF") or environ.get("GITHUB_REF_NAME", "")
    reader: compare.Reader = compare.read_answer
    given = None
    # The job that scans with the rules of Checkov has no token: another one asked.
    if arguments.tool == Tool.CHECKOV:
        if arguments.answer and arguments.answer.is_file():
            given = arguments.answer.read_bytes()
    else:

        def reader(_: bytes | None, tool: Tool, repository_id: int, __: datetime) -> compare.Answer:
            return ask.ask(tool, repository_id, runtime)

    return compare.run(data, reader, given, branch, environ, datetime.now(UTC))


def main(argv: list[str], runtime: send.Runtime) -> int:
    checking = "--mode=check" in argv
    try:
        arguments = _arguments(argv)
        tool = Tool(arguments.tool)
        if tool is Tool.ECR:
            checking = arguments.mode == "check"
            # Before entering AWS, so that the scan of the day is not spent on a report that cannot leave.
            send.endpoint(runtime.environ, tool)
            token = (send.TOKEN_URL_VARIABLE, send.TOKEN_REQUEST_VARIABLE)
            if arguments.mode != "send" or not all(runtime.environ.get(name) for name in token):
                raise ValueError("the images cannot be sent")
        if arguments.mode == "check":
            checking = True
            return _check(arguments, runtime)
        if arguments.mode == "ask":
            _ask(tool, runtime)
        else:
            send.send_report(_report(arguments, runtime), tool, runtime)
    except Exception:
        # No detail: the text of an exception can carry a path, a value or the address.
        if checking:
            print("::error::The check did not run.")
            return 2
        if "--mode=ask" in argv:
            print("::warning::The exceptions could not be read (no_answer). The scan goes on without them.")
        else:
            print("::warning::The findings report was not sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], send.Runtime(os.environ)))
