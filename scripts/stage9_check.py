"""Fresh-worktree acceptance run: real tests, pilot, and independent verification."""
import argparse
import datetime
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import ssl
import subprocess
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []
        self.started = {}

    def startTest(self, test):
        super().startTest(test)
        self.started[test.id()] = time.perf_counter()

    def record(self, test, status, detail=None):
        row = {"test": test.id(), "status": status,
               "duration_ms": (time.perf_counter() - self.started.get(test.id(), time.perf_counter()))*1000}
        if detail is not None:
            row["detail"] = detail
        self.rows.append(row)

    def addSuccess(self, test):
        super().addSuccess(test)
        self.record(test, "passed")

    def addError(self, test, err):
        super().addError(test, err)
        self.record(test, "error", self._exc_info_to_string(err, test))

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.record(test, "failed", self._exc_info_to_string(err, test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.record(test, "skipped", reason)

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.record(test, "expected_failure", self._exc_info_to_string(err, test))

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.record(test, "unexpected_success")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.record(test, "subtest_failed", self._exc_info_to_string(err, test))


def source_digest():
    files = sorted([ROOT/"main.py", ROOT/"requirements.txt"] +
                   [f for directory in ("overlay", "scripts", "tests", "configs", "tools")
                    for f in (ROOT/directory).rglob("*")
                    if f.is_file() and "__pycache__" not in f.parts and f.suffix not in (".pyc",)])
    # Content hashes cover code/config, not runtime state or private keys.
    digest = hashlib.sha256()
    for f in files:
        digest.update(f.relative_to(ROOT).as_posix().encode() + b"\0" + f.read_bytes())
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-dependency-mismatch", action="store_true",
                        help="diagnostics only; not a pinned-environment acceptance")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    os.chdir(ROOT)
    req = dict(line.strip().split("==", 1) for line in (ROOT/"requirements.txt").read_text().splitlines()
               if line.strip() and not line.startswith("#"))
    actual = {}
    for package in req:
        try:
            actual[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            actual[package] = None
    summary = {"started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
               "python": sys.version, "platform": platform.platform(),
               "openssl": ssl.OPENSSL_VERSION, "requirements": req,
               "dependencies": actual, "dependencies_exact": actual == req,
               "source_sha256": source_digest(), "status": "in_progress"}
    write_json(output/"summary.json", summary)
    def finish(status, **extra):
        summary.update(status=status, finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), **extra)
        write_json(output/"summary.json", summary)
    try:
        if actual != req and not args.allow_dependency_mismatch:
            raise RuntimeError("Dependency pins differ. Install requirements.txt in a fresh venv.")
        print("Running all unit, integration and negative tests...", flush=True)
        with (output/"tests.log").open("w", encoding="utf-8") as log:
            suite = unittest.defaultTestLoader.discover(str(ROOT/"tests"), top_level_dir=str(ROOT))
            result = unittest.TextTestRunner(stream=log, verbosity=2, resultclass=Result).run(suite)
        write_json(output/"tests.json", {"tests_run": result.testsRun,
            "passed": sum(r["status"] == "passed" for r in result.rows),
            "failures": len(result.failures), "errors": len(result.errors),
            "skipped": len(result.skipped), "expected_failures": len(result.expectedFailures),
            "unexpected_successes": len(result.unexpectedSuccesses), "tests": result.rows})
        if not result.wasSuccessful() or result.testsRun < 78 or any(r["status"] != "passed" for r in result.rows):
            raise RuntimeError("Test suite not fully passed; see tests.log and tests.json.")
        print("Running fresh star and ring network pilot...", flush=True)
        with (output/"pilot.log").open("w", encoding="utf-8") as log:
            subprocess.run([sys.executable, str(ROOT/"scripts/stage6_demo.py"), "--output",
                            str(output/"pilot")], stdout=log, stderr=subprocess.STDOUT, check=True)
        from scripts.verify_stage6_evidence import verify_scheme
        verified = [verify_scheme(output/"pilot"/scheme) for scheme in ("star", "ring")]
        write_json(output/"pilot_verification.json", verified)
        finish("passed", tests_run=result.testsRun, schemes=verified)
        print("STAGE 9 CHECK OK" if actual == req else "STAGE 9 DIAGNOSTIC OK (dependency mismatch)")
    except Exception as exc:
        finish("failed", error=f"{type(exc).__name__}: {exc}")
        raise


if __name__ == "__main__":
    main()
