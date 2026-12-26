#!/usr/bin/env python3
"""Measure the HTTP scanner without mixing observation overhead into throughput.

From the SecVec checkout run
    python3 tools/secvec-bench/observe.py --input mixed.frame --out /tmp/measurement --pairs 6
Add --stages 3 or --passes to run separate diagnostic builds after the pairs.
Each subprocess warms the complete framed input once and measures one traversal.
The input stays local. Output includes the executable and CPU profiles, never rows.
"""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[2]
CMD = "./cmd/secvec-http-bench"
INVARIANTS = ("InputSHA256", "Calls", "Bytes", "FullBytes", "Payload", "Alert",
              "Review", "Incomplete", "DecisionSHA256")
METRICS = ("RawMbps", "TimeNs", "RequestsPerSecond", "P50", "P95", "P99", "P999",
           "Memory", "Allocs", "BytesPerOp", "AllocsPerOp", "NumGC")


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda: f.read(1 << 20), b""):
            h.update(part)
    return h.hexdigest()


def command(*args, **kw):
    return subprocess.run(args, cwd=ROOT, stdout=subprocess.PIPE, check=True, **kw).stdout.decode()


def save(path, value):
    with path.open("x", encoding="utf8") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write("\n")


def verify(record, baseline):
    for key in INVARIANTS:
        if record[key] != baseline[key]:
            raise ValueError(f"{record['Mode']} differs in {key}")


def medians(rows):
    return {key: statistics.median(r[key] for r in rows) for key in METRICS}


def summary(pairs):
    if not pairs:
        raise ValueError("empty measurement")
    base = pairs[0]["off"]
    for pair in pairs:
        for mode in ("off", "cpu"):
            if pair[mode]["Mode"] != mode:
                raise ValueError("mismatched measurement mode")
            verify(pair[mode], base)
    result = {key: base[key] for key in INVARIANTS}
    result["Pairs"] = len(pairs)
    for mode in ("off", "cpu"):
        result[mode] = medians([p[mode] for p in pairs])
    for key in ("TimeNs", "RawMbps", "P99"):
        result["PairedDeltaPct" + key] = statistics.median(
            100 * (p["cpu"][key] / p["off"][key] - 1) for p in pairs)
    return result


def build(binary, *options):
    tags = "minirehs_regions,secvec_observe" if options else "minirehs_regions"
    command("go", "build", "-tags=" + tags, *options, "-o", str(binary), CMD)


def run(binary, source, directory, mode, index):
    name = f"{mode}-{index:02d}"
    args = [str(binary), "observe", "-mode=" + mode]
    if mode == "cpu":
        args.append("-cpuprofile=" + str(directory / (name + ".pprof")))
    with source.open("rb") as f:
        data = json.loads(command(*args, stdin=f, env=dict(os.environ, GOMAXPROCS="1")))
    save(directory / (name + ".json"), data)
    print(name, "%.2f Mbps" % data["RawMbps"], data["P99"], "ns P99",
          data["Allocs"], "allocations", flush=True)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", required=True, type=Path, help="framed HTTP input")
    parser.add_argument("--out", required=True, type=Path, help="new directory, never overwritten")
    parser.add_argument("--pairs", type=int, default=6, help="alternating off/cpu and cpu/off pairs")
    parser.add_argument("--cgo", choices=("0", "1"), default="1")
    parser.add_argument("--stages", type=int, default=0, help="additional, separately timed stage traversals")
    parser.add_argument("--passes", action="store_true", help="extra pass counting logical byte visits")
    args = parser.parse_args()
    if not 1 <= args.pairs <= 100 or not 0 <= args.stages <= 100:
        parser.error("use 1..100 pairs and 0..100 stage traversals")
    if not args.input.is_file():
        parser.error("--input must be a regular file")
    os.umask(0o077)
    os.environ.update(CGO_ENABLED=args.cgo, GOWORK="off")
    source, out = args.input.resolve(), args.out.resolve()
    out.mkdir(mode=0o700, parents=True)
    binary = out / "http-bench"
    build(binary)
    metadata = {
        "Host": platform.platform(), "Machine": platform.machine(), "CGO_ENABLED": args.cgo,
        "GOMAXPROCS": 1, "Build": command("go", "version", "-m", str(binary)),
        "ExecutableSHA256": digest(binary), "InputSHA256": digest(source),
        "Pprof": "Profile initialization, stop, GC and sorting excluded from elapsed time",
        "WarmTraversals": 1, "TimedTraversals": 1, "Clock": "wall",
        "Rate": "input bytes * 8000 / wall nanoseconds",
    }
    save(out / "environment.json", metadata)
    pairs = []
    for i in range(args.pairs):
        modes = ("off", "cpu") if i % 2 == 0 else ("cpu", "off")
        pair = {}
        for mode in modes:
            r = run(binary, source, out, mode, i + 1)
            if r["InputSHA256"] != metadata["InputSHA256"]:
                raise ValueError("input changed")
            if pairs:
                verify(r, pairs[0]["off"])
            pair[mode] = r
        verify(pair["cpu"], pair["off"])
        pairs.append(pair)
    result = summary(pairs)
    profiles = sorted(str(f) for f in out.glob("cpu-*.pprof"))
    for order in ("flat", "cum"):
        report = command("go", "tool", "pprof", "-top", "-" + order, "-nodecount=60",
                         str(binary), *profiles)
        (out / (order + ".txt")).write_text(report, encoding="utf8")
    save(out / "paired.json", result)
    print("median off %.2f Mbps, CPU profiler %.2f Mbps, paired elapsed change %+.2f%%" % (
        result["off"]["RawMbps"], result["cpu"]["RawMbps"], result["PairedDeltaPctTimeNs"]), flush=True)
    if args.stages or args.passes:
        from observe_overlay import diagnose
        diagnose(out, source, result, args, build, run, verify, command, save)


if __name__ == "__main__":
    main()
