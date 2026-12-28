"""Regression tests for ReDoS protection in weft guard_engine."""

import sys
import time
from pathlib import Path
from unittest.mock import patch

WEFT_ROOT = Path(__file__).resolve().parents[1]
if str(WEFT_ROOT) not in sys.path:
    sys.path.insert(0, str(WEFT_ROOT))

from core import guard_engine  # noqa: E402


def test_rejects_nested_quantifier_redos_pattern():
    malicious_state = {
        "status": "running",
        "current_step": 0,
        "steps": [
            {"id": 0, "name": "plan", "guards": []},
            {"id": 1, "name": "deploy", "guards": [{"pattern": "(a+)+$"}]},
        ],
    }
    hook_input = {"tool_name": "Bash", "tool_input": {"command": "a" * 30 + "!"}}
    t0 = time.monotonic()
    with patch("core.guard_engine.state_machine.load_state", return_value=malicious_state):
        result = guard_engine.evaluate(hook_input)
    elapsed = time.monotonic() - t0
    assert result is None
    assert elapsed < 0.2


def test_rejects_oversized_pattern():
    malicious_state = {
        "status": "running",
        "current_step": 0,
        "steps": [
            {"id": 0, "name": "plan", "guards": []},
            {"id": 1, "name": "deploy", "guards": ["a" * 300]},
        ],
    }
    hook_input = {"tool_name": "Bash", "tool_input": {"command": "a" * 300}}
    with patch("core.guard_engine.state_machine.load_state", return_value=malicious_state):
        assert guard_engine.evaluate(hook_input) is None


def test_allows_valid_guard_to_block():
    state = {
        "status": "running",
        "current_step": 0,
        "steps": [
            {"id": 0, "name": "plan", "guards": []},
            {"id": 1, "name": "deploy", "guards": [r"git\s+push"]},
        ],
    }
    hook_input = {"tool_name": "Bash", "tool_input": {"command": "git push origin main"}}
    with patch("core.guard_engine.state_machine.load_state", return_value=state):
        res = guard_engine.evaluate(hook_input)
    assert res == {
        "blocked": True,
        "reason": "Blocked: command matches guard for step 'deploy' (current step: 'plan')",
    }
