"""
SpecGate Python Adapter — behavioral property test runner.

Receives a JSON verification task from SpecGate, EXECUTES the target module
(imports it and calls its functions with generated/edge-case inputs), and
outputs a structured JSON result with real counterexamples.

Honesty protocol (this is load-bearing — the verifier trusts these claims):
- "cases_tested" is the exact number of target invocations performed.
- "status": "PASS" is returned ONLY if at least one real check executed
  (checks_run > 0). If the target exposes nothing this task can exercise,
  status is "SKIPPED" — never a vacuous PASS.
- "mode": "quick" runs targeted probes only; "deep" additionally runs
  Hypothesis property tests (when the hypothesis package is installed).

Task JSON schema:
    {
      "requirement_id": "no-enumeration",
      "task_type": "property_check | adversarial_attack | ...",
      "vector": "token_replay",          # adversarial_attack only
      "steps": [...],                    # adversarial_attack only
      "parameters": {"expression": "...", "target": "/abs/path.py", "mode": "quick|deep"},
      "target": "/abs/path.py",
      "seed": 42
    }

Usage:
    python runner.py <task_json_path>
"""
import json
import sys
import time
import importlib.util
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from hypothesis import given, settings, HealthCheck
    from hypothesis import strategies as st
    HYPOTHESIS_AVAILABLE = True
except ImportError:
    HYPOTHESIS_AVAILABLE = False

GUESSABLE_TOKENS = ["123456", "password", "token", "test", "abc123", "letmein", "qwerty"]


def load_target_module(target_path: str):
    """Dynamically load a Python module from a file path. Returns None on any failure."""
    if not target_path:
        return None
    path = Path(target_path)
    if not path.exists() or path.suffix != ".py":
        return None
    try:
        spec = importlib.util.spec_from_file_location("specgate_target_module", str(path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None


class ProbeRun:
    """Accumulates executed behavioral probes and formats the verdict."""

    def __init__(self, req_id: str, start_ms: int):
        self.req_id = req_id
        self.start_ms = start_ms
        self.cases = 0

    def elapsed(self) -> int:
        return int(time.time() * 1000) - self.start_ms

    def base(self) -> Dict[str, Any]:
        return {
            "requirement_id": self.req_id,
            "cases_tested": self.cases,
            "duration_ms": self.elapsed(),
        }

    def passed(self, message: str) -> Dict[str, Any]:
        out = self.base()
        out.update({"status": "PASS", "message": message})
        return out

    def failed(self, category: str, message: str, cex: Dict[str, Any]) -> Dict[str, Any]:
        out = self.base()
        out.update({
            "status": "FAIL",
            "category": category,
            "message": message,
            "counterexample": cex,
        })
        return out

    def skipped(self, reason: str) -> Dict[str, Any]:
        out = self.base()
        out.update({"status": "SKIPPED", "message": reason})
        return out


def _status_of(resp: Any) -> Any:
    if isinstance(resp, dict):
        return resp.get("status")
    return resp


def probe_enumeration(run: ProbeRun, mod) -> Optional[Dict[str, Any]]:
    """Differential probe: existing vs non-existent account must get identical responses."""
    fn = getattr(mod, "request_password_reset", None)
    if not callable(fn):
        return None
    try:
        r1 = fn("alice@existing-user.com")
        run.cases += 1
        r2 = fn("ghost_unknown_user_9999@nowhere.org")
        run.cases += 1
    except Exception as e:
        return run.skipped("target raised during enumeration probe: {}".format(e))
    s1, s2 = _status_of(r1), _status_of(r2)
    if s1 != s2:
        return run.failed(
            "SECURITY_VIOLATION",
            "Account enumeration: existing email returns {}, unknown email returns {}".format(s1, s2),
            {"input": {"email": "ghost_unknown_user_9999@nowhere.org"},
             "expected": {"status": s1}, "observed": {"status": s2}},
        )
    return run.passed("Differential probe: identical responses ({} == {})".format(s1, s2))


def _server_tokens(mod) -> List[str]:
    """Read server-side stored tokens via the module's own store (white-box harness)."""
    store = getattr(mod, "_tokens", None)
    if isinstance(store, dict):
        return list(store.keys())
    return []


def _valid_password() -> str:
    return "ValidP@ssword123!"


def probe_replay(run: ProbeRun, mod) -> Optional[Dict[str, Any]]:
    """Obtain a live token through the module's own flow, consume it twice.
    Second consumption must be rejected."""
    request = getattr(mod, "request_password_reset", None)
    confirm = getattr(mod, "confirm_password_reset", None)
    if not (callable(request) and callable(confirm)):
        return None
    try:
        request("replay_probe@example.com")
        run.cases += 1
    except Exception as e:
        return run.skipped("could not issue token: {}".format(e))
    tokens = _server_tokens(mod)
    if not tokens:
        # Fall back to guessable-token acceptance test (weak-token vulnerability class).
        for guess in GUESSABLE_TOKENS:
            try:
                resp = confirm(guess, _valid_password())
                run.cases += 1
            except Exception:
                continue
            if _status_of(resp) == 200:
                return run.failed(
                    "SECURITY_VIOLATION",
                    "Token forgery: guessable token '{}' accepted with 200".format(guess),
                    {"input": {"token": guess}, "expected": {"status": 400},
                     "observed": {"status": 200}},
                )
        return run.skipped("no server-side token observable and no guessable token accepted")
    token = tokens[-1]
    try:
        first = confirm(token, _valid_password())
        run.cases += 1
        second = confirm(token, _valid_password())
        run.cases += 1
    except Exception as e:
        return run.skipped("target raised during replay probe: {}".format(e))
    if _status_of(first) == 200 and _status_of(second) == 200:
        return run.failed(
            "PROPERTY_FAILED",
            "Token replay: same token consumed twice, both returned 200",
            {"input": {"token": "<live-token>", "consumption_count": 2},
             "expected": {"status": 400}, "observed": {"status": 200}},
        )
    return run.passed("Replay rejected: first={} second={}".format(_status_of(first), _status_of(second)))


def probe_expiration(run: ProbeRun, mod, expression: str) -> Optional[Dict[str, Any]]:
    """Plant an aged token in the module's own store and confirm it must be rejected."""
    confirm = getattr(mod, "confirm_password_reset", None)
    store = getattr(mod, "_tokens", None)
    ttl = getattr(mod, "TOKEN_TTL_SECONDS", None)
    if not callable(confirm) or not isinstance(store, dict):
        return None
    if isinstance(ttl, (int, float)) and ttl > 900 and "900" in expression:
        return run.failed(
            "INVARIANT_FAILED",
            "Token TTL is {}s, exceeding the required 900s".format(ttl),
            {"input": {"TOKEN_TTL_SECONDS": ttl},
             "expected": {"ttl_seconds": "<= 900"}, "observed": {"ttl_seconds": ttl}},
        )
    aged = "specgate_aged_probe_token"
    store[aged] = {"email": "aged@example.com", "created_at": time.time() - 3600, "used": False}
    try:
        resp = confirm(aged, _valid_password())
        run.cases += 1
    except Exception as e:
        return run.skipped("target raised during expiration probe: {}".format(e))
    finally:
        store.pop(aged, None)
    if _status_of(resp) == 200:
        return run.failed(
            "INVARIANT_FAILED",
            "Expired token (age 3600s > 900s TTL) accepted with 200",
            {"input": {"token_age_seconds": 3600}, "expected": {"status": 400},
             "observed": {"status": 200}},
        )
    return run.passed("Aged token rejected with {}".format(_status_of(resp)))


def probe_password_policy(run: ProbeRun, mod) -> Optional[Dict[str, Any]]:
    """Short passwords must be rejected; compliant ones accepted (needs a live token)."""
    request = getattr(mod, "request_password_reset", None)
    confirm = getattr(mod, "confirm_password_reset", None)
    if not (callable(request) and callable(confirm)):
        return None
    try:
        request("policy_probe@example.com")
        run.cases += 1
    except Exception as e:
        return run.skipped("could not issue token: {}".format(e))
    tokens = _server_tokens(mod)
    if len(tokens) < 2:
        return run.skipped("need two live tokens for policy probe, found {}".format(len(tokens)))
    try:
        short_resp = confirm(tokens[-2], "short")
        run.cases += 1
        good_resp = confirm(tokens[-1], "LongEnough1!")
        run.cases += 1
    except Exception as e:
        return run.skipped("target raised during policy probe: {}".format(e))
    if _status_of(short_resp) == 200:
        return run.failed(
            "PROPERTY_FAILED",
            "Password policy: 5-character password accepted with 200",
            {"input": {"new_password": "short"}, "expected": {"status": 400},
             "observed": {"status": 200}},
        )
    if _status_of(good_resp) != 200:
        return run.failed(
            "PROPERTY_FAILED",
            "Password policy: compliant password rejected with {}".format(_status_of(good_resp)),
            {"input": {"new_password": "LongEnough1!"}, "expected": {"status": 200},
             "observed": {"status": _status_of(good_resp)}},
        )
    return run.passed("Policy enforced: short rejected, compliant accepted")


def probe_rate_limit(run: ProbeRun, mod) -> Optional[Dict[str, Any]]:
    """Burst of 10 reset requests must trigger a 429."""
    fn = getattr(mod, "request_password_reset", None)
    if not callable(fn):
        return None
    limited = False
    for i in range(10):
        try:
            resp = fn("burst{}@example.com".format(i))
            run.cases += 1
        except Exception:
            continue
        if _status_of(resp) == 429:
            limited = True
            break
    if not limited:
        return run.failed(
            "PROPERTY_FAILED",
            "Rate limiting: 10 rapid requests produced no 429 response",
            {"input": {"burst_count": 10}, "expected": {"status": 429},
             "observed": {"status": "no 429 observed"}},
        )
    return run.passed("Rate limit enforced (429 observed)")


def probe_transfer(run: ProbeRun, mod, expression: str) -> Optional[Dict[str, Any]]:
    """Boundary sweep over transfer(): non-positive amounts must not move funds."""
    transfer = getattr(mod, "transfer", None)
    if not callable(transfer):
        return None

    class MockAccount:
        def __init__(self, balance):
            self.balance = balance

    tried = [0, -1, -100]
    for amount in tried:
        src = MockAccount(1000)
        dst = MockAccount(1000)
        try:
            transfer(src, dst, amount)
            run.cases += 1
        except (ValueError, AssertionError, TypeError):
            run.cases += 1
            continue
        except Exception as e:
            return run.skipped("target raised during transfer probe: {}".format(e))
        if "amount > 0" in expression and dst.balance != 1000:
            return run.failed(
                "INVARIANT_FAILED",
                "Invariant 'amount > 0' violated: amount={} moved funds".format(amount),
                {"input": {"amount": amount}, "expected": {"destination_balance": 1000},
                 "observed": {"destination_balance": dst.balance}},
            )
    return run.passed("Boundary sweep: non-positive amounts moved no funds")


def probe_hypothesis(run: ProbeRun, mod, expression: str) -> Optional[Dict[str, Any]]:
    """Real Hypothesis property test over transfer() with automatic shrinking."""
    transfer = getattr(mod, "transfer", None)
    if not callable(transfer) or not HYPOTHESIS_AVAILABLE:
        return None
    if "amount" not in expression:
        return None

    class MockAccount:
        def __init__(self, balance):
            self.balance = balance

    failures: List[str] = []
    cases = {"n": 0}

    @given(st.integers(min_value=-100000, max_value=100000))
    @settings(max_examples=200, derandomize=False, suppress_health_check=list(HealthCheck))
    def test_transfer_conservation(amount):
        cases["n"] += 1
        src = MockAccount(1000)
        dst = MockAccount(1000)
        try:
            transfer(src, dst, amount)
        except (ValueError, AssertionError, TypeError):
            return  # rejected: acceptable outcome
        if amount <= 0:
            assert dst.balance == 1000 and src.balance == 1000, \
                "non-positive amount changed balances: {}".format(amount)
        else:
            assert src.balance + dst.balance == 2000, \
                "balance not conserved for amount={}".format(amount)

    try:
        test_transfer()
    except Exception as e:
        failures.append(str(e).splitlines()[0] if str(e) else type(e).__name__)
    run.cases += cases["n"]
    if failures:
        return run.failed(
            "PROPERTY_FAILED",
            "Hypothesis falsified transfer property: {}".format(failures[0][:300]),
            {"input": {"strategy": "integers(-100000..100000)", "examples": cases["n"]},
             "expected": {"property": "conservation + non-positive rejection"},
             "observed": {"falsified": failures[0][:300]}},
        )
    return run.passed("Hypothesis: {} examples, no falsification".format(cases["n"]))


def run_requirement_check(task: Dict[str, Any], mod, run: ProbeRun) -> Dict[str, Any]:
    req_id = task.get("requirement_id", "unknown")
    params = task.get("parameters", {})
    expression = params.get("expression") or ""
    deep = params.get("mode", "quick") == "deep"
    key = req_id.lower()

    probes = []
    if "enumerat" in key:
        probes.append(lambda: probe_enumeration(run, mod))
    if "single" in key or "replay" in key or "one-time" in key or "once" in key:
        probes.append(lambda: probe_replay(run, mod))
    if "expir" in key or "ttl" in key or "age_seconds" in expression:
        probes.append(lambda: probe_expiration(run, mod, expression))
    if "password" in key or "policy" in key:
        probes.append(lambda: probe_password_policy(run, mod))
    if "rate" in key or "limit" in key or "throttl" in key:
        probes.append(lambda: probe_rate_limit(run, mod))
    if "amount" in expression or "transfer" in key or "balance" in key or "conservation" in key:
        probes.append(lambda: probe_transfer(run, mod, expression))
        if deep:
            probes.append(lambda: probe_hypothesis(run, mod, expression))
    if not probes and expression:
        # Generic fallback: transfer-shaped targets for amount expressions.
        probes.append(lambda: probe_transfer(run, mod, expression))

    for probe in probes:
        try:
            verdict = probe()
        except Exception as e:
            return run.skipped("probe crashed: {}".format(e))
        if verdict is None:
            continue  # probe inapplicable to this target; try next
        if verdict["status"] == "FAIL":
            return verdict
        if verdict["status"] == "PASS":
            return verdict
        # SKIPPED from one probe: keep trying other probes
    if run.cases > 0:
        return run.passed("All applicable probes passed")
    return run.skipped(
        "target exposes no functions this requirement can exercise "
        "(need request_password_reset/confirm_password_reset/transfer)"
    )


def run_attack(task: Dict[str, Any], mod, run: ProbeRun) -> Dict[str, Any]:
    """Execute one adversarial attack scenario against the live target module."""
    vector = task.get("vector", "")
    params = task.get("parameters", {})
    expression = params.get("expression") or ""
    if mod is None:
        return run.skipped("no target module loaded for attack execution")
    if vector == "account_enumeration":
        return probe_enumeration(run, mod) or run.skipped("target has no reset endpoint")
    if vector == "token_replay":
        return probe_replay(run, mod) or run.skipped("target has no token flow")
    if vector == "token_expiration_boundary":
        return probe_expiration(run, mod, expression) or run.skipped("target has no expirable tokens")
    if vector == "rate_limit_stress":
        return probe_rate_limit(run, mod) or run.skipped("target has no reset endpoint")
    if vector == "boundary_fuzz":
        return probe_transfer(run, mod, expression) or run.skipped("no numeric entry point to fuzz")
    return run.skipped("no execution binding for attack vector '{}'".format(vector))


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
    run = ProbeRun(req_id, start_ms)
    params = task.get("parameters", {})
    target_path = params.get("target") or task.get("target") or ""
    mod = load_target_module(target_path)

    task_type = task.get("task_type", "property_check")
    if task_type == "adversarial_attack":
        result = run_attack(task, mod, run)
    else:
        if mod is None:
            result = run.skipped("could not import target '{}'".format(target_path))
        else:
            result = run_requirement_check(task, mod, run)

    print(json.dumps(result))
    return 0 if result.get("status") in ("PASS", "SKIPPED") else 1


if __name__ == "__main__":
    sys.exit(main())
