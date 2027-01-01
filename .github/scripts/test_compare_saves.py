"""Regression tests for the save comparison report."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import compare_saves as saves


def output(ms):
    return "".join(f"{key} {ms} ms\n" * count for key, count in saves.COUNTS.items())


class ComparisonTests(unittest.TestCase):
    def test_incomplete_or_invalid_runs_are_rejected(self):
        for text in [output(1).split("\n", 1)[1], output("nan"), output(0), output(1) * 2]:
            with self.assertRaises(ValueError):
                saves.measurements(text)

    def test_alternates_and_compares_per_run_medians(self):
        with tempfile.TemporaryDirectory() as work:
            a, b = [Path(work).resolve() / name for name in ("a", "b")]
            a.touch()
            b.touch()
            with patch.object(saves.subprocess, "check_output",
                              side_effect=map(output, [10, 12, 12, 10, 500, 1])) as run:
                samples = saves.compare(a, b, 3)
                self.assertEqual([call.args[0][0] for call in run.call_args_list],
                                 [a, b, b, a, a, b])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(saves.summarize(samples, None))
                self.assertFalse(saves.summarize(samples, 20))
                self.assertEqual(saves.summarize(samples, 19), list(saves.COUNTS))
            with self.assertRaises(ValueError):
                saves.compare(a, a, 1)


if __name__ == "__main__":
    unittest.main()
