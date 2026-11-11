"""Run the QA suites in a separate pytest process.

Why a separate process?
- A crashed or hung browser cannot take the worker down with it.
- The process gets a *minimal* environment: the target URL and an output
  folder, but NOT the database password or SECRET_KEY (least privilege).
- It can be stopped cleanly on cancel or timeout.

Safe subprocess rules followed here: the command is a list of arguments (no
shell, so nothing can be injected), the working directory is fixed, there is
a hard time limit, and output goes to a log file instead of an unbounded pipe.
"""

# subprocess is used only with a fixed argument list (see the rules above).
import contextlib
import os
import subprocess  # nosec B404
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from worker.qa.junit import JUnitError, ParsedCase, parse_junit

SUITES_DIR = Path(__file__).resolve().parents[2] / "qa_suites"

# Which suite folders each profile runs. "generic" only browses (safe for any
# authorized target). "juice_shop" also registers users and logs in, so it is
# only allowed on lab targets.
PROFILES: dict[str, tuple[str, ...]] = {
    "generic": ("generic",),
    "juice_shop": ("generic", "juice_shop"),
}
STATE_CHANGING_PROFILES = frozenset({"juice_shop"})

# pytest exit codes: 0 all passed, 1 some tests failed. Anything else means the
# run itself did not work (interrupted, internal error, usage error, no tests).
NORMAL_EXIT_CODES = frozenset({0, 1})
POLL_SECONDS = 2.0
TERMINATE_GRACE_SECONDS = 10.0
LOG_TAIL_CHARS = 2000


@dataclass
class QaRunRequest:
    target_url: str
    profile: str
    artifacts_dir: Path
    max_duration_s: float
    action_timeout_ms: int


@dataclass
class QaRunResult:
    cases: list[ParsedCase] = field(default_factory=list)
    exit_code: int | None = None
    timed_out: bool = False
    stopped: bool = False
    report_error: str | None = None
    log_tail: str = ""

    @property
    def problem(self) -> str | None:
        """Why the run cannot be trusted as complete, or None if it can."""
        if self.stopped:
            return "stopped"
        if self.timed_out:
            return "The QA run hit its time limit and was stopped."
        if self.exit_code not in NORMAL_EXIT_CODES:
            return f"The QA test run did not complete (pytest exit code {self.exit_code})."
        if self.report_error:
            return self.report_error
        if not self.cases:
            return "The QA test run produced no test results."
        return None


def build_command(request: QaRunRequest, suites_dir: Path, junit_path: Path) -> list[str]:
    folders = [str(suites_dir / folder) for folder in PROFILES[request.profile]]
    return [
        sys.executable,
        "-m",
        "pytest",
        "-c",
        str(suites_dir / "pytest.ini"),
        "--rootdir",
        str(suites_dir),
        f"--junitxml={junit_path}",
        "-p",
        "no:cacheprovider",
        "-q",
        *folders,
    ]


# Only a fallback HOME for the pytest child process; SentinelQA writes nothing there.
FALLBACK_HOME = "/tmp"  # nosec B108  # noqa: S108

def build_environment(request: QaRunRequest) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", FALLBACK_HOME),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "SQA_TARGET_URL": request.target_url,
        "SQA_ARTIFACTS_DIR": str(request.artifacts_dir),
        "SQA_TIMEOUT_MS": str(request.action_timeout_ms),
    }
    if "PLAYWRIGHT_BROWSERS_PATH" in os.environ:
        env["PLAYWRIGHT_BROWSERS_PATH"] = os.environ["PLAYWRIGHT_BROWSERS_PATH"]
    return env


def _tail(path: Path) -> str:
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - LOG_TAIL_CHARS))
            return handle.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def run_suites(
    request: QaRunRequest,
    *,
    on_tick: Callable[[], bool] = lambda: False,
    suites_dir: Path = SUITES_DIR,
    clock: Callable[[], float] = time.monotonic,
) -> QaRunResult:
    """Run the suites. on_tick() is called every couple of seconds; returning True stops the run."""
    if request.profile not in PROFILES:
        raise ValueError(f"Unknown QA profile: {request.profile}")
    request.artifacts_dir.mkdir(parents=True, exist_ok=True)
    junit_path = request.artifacts_dir / "junit.xml"
    log_path = request.artifacts_dir / "pytest-output.log"
    result = QaRunResult()
    deadline = clock() + request.max_duration_s

    with log_path.open("wb") as log:
        # Fixed argument list, no shell, nothing from the target website in the command.
        process = subprocess.Popen(  # nosec B603  # noqa: S603
            build_command(request, suites_dir, junit_path),
            cwd=suites_dir,
            env=build_environment(request),
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            while process.poll() is None:
                if on_tick():
                    result.stopped = True
                    break
                if clock() > deadline:
                    result.timed_out = True
                    break
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=POLL_SECONDS)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=TERMINATE_GRACE_SECONDS)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    result.exit_code = process.returncode
    result.log_tail = _tail(log_path)
    if not (result.stopped or result.timed_out):
        try:
            result.cases = parse_junit(junit_path)
        except JUnitError as exc:
            result.report_error = str(exc)
    return result
