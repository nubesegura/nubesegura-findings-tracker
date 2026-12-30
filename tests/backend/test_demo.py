"""The local demonstration of `scripts/demo.py`."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2]


def test_the_local_demonstration_runs_and_gives_what_each_step_expects(tmp_path: Path) -> None:
    done = subprocess.run(  # noqa: S603 - this interpreter and a script of the repository
        [sys.executable, str(ROOT / "scripts/demo.py")],
        env=os.environ | {"TMPDIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )

    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    assert "ALL DATA IS FAKE" in done.stdout
    assert "every step gave what was expected" in done.stdout
