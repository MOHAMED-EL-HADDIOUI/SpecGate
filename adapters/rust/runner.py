"""
SpecGate Rust Adapter — cargo-test driver.

Receives a JSON verification task from SpecGate, runs the target package's
own test suite (`cargo test -p <package>`, package derived from the target
path `crates/<package>/...`), parses the result, and outputs structured JSON.

Same honesty protocol as the other adapters: PASS only if tests actually ran
(tests_run > 0); otherwise SKIPPED, never a vacuous PASS.

Usage:
    python runner.py <task_json_path>
"""
import json
import re
import subprocess
import sys
import time
from pathlib import Path


def find_package(target_path: str):
    """Derive (workspace_root, package) from a crates/<pkg>/... target path."""
    if not target_path:
        return None, None
    p = Path(target_path).resolve()
    parts = p.parts
    if "crates" not in parts:
        return None, None
    idx = parts.index("crates")
    if idx + 1 >= len(parts):
        return None, None
    package = parts[idx + 1]
    # Workspace root: walk up from the target until a Cargo.toml with [workspace] is found.
    cur = p.parent
    for _ in range(8):
        manifest = cur / "Cargo.toml"
        if manifest.exists():
            try:
                text = manifest.read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            if "[workspace]" in text:
                return str(cur), package
        if cur.parent == cur:
            break
        cur = cur.parent
    return None, None


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"status": "ERROR", "message": "Usage: runner.py <task_json>"}))
        return 1
    try:
        with open(sys.argv[1], encoding="utf-8") as f:
            task = json.load(f)
    except Exception as e:
        print(json.dumps({"status": "ERROR", "message": "Failed to load task: {}".format(e)}))
        return 1

    start_ms = int(time.time() * 1000)
    req_id = task.get("requirement_id", "unknown")
    params = task.get("parameters", {})
    target_path = params.get("target") or task.get("target") or ""

    def base():
        return {"requirement_id": req_id, "cases_tested": 0,
                "duration_ms": int(time.time() * 1000) - start_ms}

    ws_root, package = find_package(target_path)
    if not ws_root or not package:
        out = base()
        out.update({"status": "SKIPPED",
                    "message": "rust adapter needs a crates/<package>/... target path"})
        print(json.dumps(out))
        return 0

    try:
        proc = subprocess.run(
            ["cargo", "test", "-p", package, "--lib"],
            cwd=ws_root,
            capture_output=True,
            text=True,
            timeout=600,
        )
    except FileNotFoundError:
        out = base()
        out.update({"status": "SKIPPED", "message": "cargo not installed"})
        print(json.dumps(out))
        return 0
    except subprocess.TimeoutExpired:
        out = base()
        out.update({"status": "ERROR", "message": "cargo test timed out after 600s"})
        print(json.dumps(out))
        return 1

    combined = proc.stdout + "\n" + proc.stderr
    passed = failed = 0
    for m in re.finditer(r"test result: ok\. (\d+) passed; (\d+) failed", combined):
        passed += int(m.group(1))
        failed += int(m.group(2))
    out = base()
    out["cases_tested"] = passed + failed
    if passed + failed == 0:
        out.update({"status": "SKIPPED",
                    "message": "cargo test ran zero tests for package '{}'".format(package)})
        print(json.dumps(out))
        return 0
    if failed > 0 or proc.returncode != 0:
        out.update({"status": "FAIL", "category": "TEST_FAILED",
                    "message": "cargo test -p {}: {} passed, {} failed".format(package, passed, failed),
                    "counterexample": {"input": {"package": package},
                                        "expected": {"failed": 0},
                                        "observed": {"failed": failed}}})
        print(json.dumps(out))
        return 1
    out.update({"status": "PASS",
                "message": "cargo test -p {}: {} passed".format(package, passed)})
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
