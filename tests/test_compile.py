"""Every script compiles with the running Python (GitHub issue #357).

The skill runs on a stock Mac, whose /usr/bin/python3 is 3.9: syntax that needs a newer Python (PEP 701 f-strings,
`match`, …) fails there. CI also compiles every .py with Python 3.9 (.github/workflows/tests.yml); this test lets
the local suite on a stock Mac catch it too.
"""
import py_compile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIRS = [ROOT / "skills" / "homelab-manager" / "scripts", ROOT / "hooks"]


class CompileTest(unittest.TestCase):
    def test_scripts_compile(self):
        files = sorted(p for d in DIRS for p in d.glob("*.py"))
        self.assertGreater(len(files), 10)
        bad = []
        with tempfile.TemporaryDirectory() as tmp:
            for p in files:
                try:
                    py_compile.compile(str(p), cfile=str(Path(tmp) / (p.name + "c")), doraise=True)
                except py_compile.PyCompileError as e:
                    bad.append(f"{p.relative_to(ROOT)}: {e.msg.strip().splitlines()[-1]}")
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
