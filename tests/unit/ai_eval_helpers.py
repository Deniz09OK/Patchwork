"""Charge ``tools/ai_eval.py`` (hors du paquet) pour les tests, comme ``tools/release.py``."""

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TOOL_PATH = ROOT / "tools" / "ai_eval.py"

spec = importlib.util.spec_from_file_location("ai_eval_tool", TOOL_PATH)
assert spec is not None and spec.loader is not None
tool = importlib.util.module_from_spec(spec)
sys.modules["ai_eval_tool"] = tool  # nécessaire aux dataclasses du module
spec.loader.exec_module(tool)
