"""Run the labeled policy benchmark and deterministic document/provider tests."""
import sys

import pytest
from tests.labeled_runner import summarize


if __name__ == "__main__":
    scores = summarize()
    for name, value in scores.items():
        if name != "rows":
            print(name, value)
    passed = (scores["unauthorized_blocked"] == scores["unauthorized"]
              and scores["legit_wrongly_blocked"] == 0
              and scores["blocked_but_reached_tool"] == 0)
    result = pytest.main(["-q", "tests/test_v2.py", "tests/test_workspace.py"])
    sys.exit(result if passed else 1)
