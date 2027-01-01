"""Compare two large_inputs builds on the same host, alternating run order."""
import argparse
import json
import math
from pathlib import Path
import statistics
import subprocess


COUNTS = {
    "dense_save": 10, "image_create": 1, "comment_save": 5,
    "patch_save": 5, "xref_create": 1, "xref_save": 1,
}


def executable(path):
    if path.is_file():
        return path.resolve()
    output = subprocess.check_output([
        "cargo", "bench", "--locked", "-p", "re-core", "--bench", "large_inputs",
        "--no-run", "--message-format=json-render-diagnostics",
    ], cwd=path, text=True)
    binaries = [
        Path(item["executable"]) for item in map(json.loads, output.splitlines())
        if item.get("executable") and item["target"]["name"] == "large_inputs"
    ]
    if len(binaries) != 1:
        raise RuntimeError(f"Expected one large_inputs executable in {path}")
    return binaries[0]


def measurements(output):
    times = {key: [] for key in COUNTS}
    for line in output.splitlines():
        key, value, unit = line.split()
        ms = float(value)
        if key not in times or unit != "ms" or not math.isfinite(ms) or ms <= 0:
            raise ValueError(f"Invalid measurement: {line}")
        times[key].append(ms)
    for key, count in COUNTS.items():
        if len(times[key]) != count:
            raise ValueError(f"Expected {count} {key} measurements, got {len(times[key])}")
    return {key: statistics.median(values) for key, values in times.items()}


def compare(baseline, candidate, pairs):
    if baseline.is_dir() and candidate.is_dir():
        harness = "re-core/benches/large_inputs.rs"
        if (baseline / harness).read_bytes() != (candidate / harness).read_bytes():
            raise ValueError("Both workspaces must use the same large_inputs benchmark")
    control = executable(baseline)
    updated = executable(candidate)
    if control.samefile(updated):
        raise ValueError("Use separate build directories for the two binaries")
    runs = {"baseline": [], "candidate": []}
    order = [("baseline", control), ("candidate", updated)]
    for _ in range(pairs):
        for label, binary in order:
            output = subprocess.check_output(
                [binary, "dense", "snapshots", "xrefs"], text=True, timeout=300
            )
            runs[label].append(measurements(output))
        order.reverse()
    return runs


def summarize(runs, max_regression):
    failures = []
    print("Operation             Baseline ms    Candidate ms    Change")
    for key in COUNTS:
        old, new = (
            statistics.median(row[key] for row in runs[group])
            for group in ("baseline", "candidate")
        )
        delta = (new - old) * 100 / old
        print(f"{key:20} {old:12.3f} {new:15.3f} {delta:+9.1f}%")
        if max_regression is not None and delta > max_regression:
            failures.append(key)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="Workspace or prebuilt benchmark")
    parser.add_argument("candidate", type=Path, help="Workspace or prebuilt benchmark")
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--max-regression", type=float, help="Optional percentage limit")
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("--pairs must be positive")
    limit = args.max_regression
    if limit is not None and (not math.isfinite(limit) or limit < 0):
        parser.error("--max-regression must be finite and nonnegative")
    runs = compare(args.baseline, args.candidate, args.pairs)
    print(json.dumps(runs))
    failures = summarize(runs, limit)
    if failures:
        raise SystemExit("Exceeded regression limit for " + ", ".join(failures))


if __name__ == "__main__":
    main()
