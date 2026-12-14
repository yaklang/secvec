"""Build local PGO profiles using only a specified training pack.

Example from the repository root (profiles and binaries stay outside Git):
  python3 tools/secvec-bench/train_pgo.py /private/fit.bin /private/profiles --clang
  go build -pgo=/private/profiles/http.pprof -tags minirehs_regions ./cmd/secvec-http-bench

With --clang also append the following to CGO_CFLAGS for the second command:
  -fprofile-instr-use=/private/profiles/http.profdata -Wno-profile-instr-unprofiled -Werror=profile-instr-out-of-date
Apply on the same code and toolchain.
Compare the resulting binaries on different, held-out input without instrumentation.
"""

import argparse
import json
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

from corpus import file_sha

ROOT = Path(__file__).resolve().parents[2]
NATIVE_SOURCES = ("nn_fast.c", "stream_fast.c", "stream_decode_fast.c")


def run(*cmd, **kwargs):
    return subprocess.run(
        cmd, check=True, cwd=ROOT, stdout=subprocess.PIPE, **kwargs
    ).stdout


def verify(result, digest, runs):
    rows = [json.loads(line) for line in result.splitlines()]
    if len(rows) != runs or not rows:
        raise ValueError("missing training report")
    for n, row in enumerate(rows, 1):
        if (
            row["input_sha256"] != digest
            or row["run"] != n
            or row["settings"].get("profiling") is not True
        ):
            raise ValueError("unexpected input or profiling configuration")
        for key in ("requests", "input_bytes", "incomplete", "by_label", "settings"):
            if row[key] != rows[0][key]:
                raise ValueError("inconsistent training report")
    return {
        key: rows[0][key]
        for key in (
            "input_sha256",
            "requests",
            "input_bytes",
            "incomplete",
            "by_label",
            "settings",
        )
    }


def train(args):
    pack, out = args.training.resolve(), args.output.resolve()
    digest = file_sha(pack)
    if args.sha256 and digest != args.sha256:
        raise ValueError("unexpected training pack digest")
    config = json.loads(
        run(
            "go",
            "env",
            "-json",
            "GOARCH",
            "GOOS",
            "GOVERSION",
            "CC",
            "CGO_ENABLED",
            "CGO_CFLAGS",
            "CGO_LDFLAGS",
        )
    )
    if args.clang and config["CGO_ENABLED"] != "1":
        raise ValueError("--clang requires cgo and Clang's instrumentation runtime")
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        exe = Path(temp) / "train"
        tags = "minirehs_regions"
        flags = [
            "-format",
            "framed",
            "-runs",
            str(args.runs),
            "-max-bytes",
            str(pack.stat().st_size),
        ]

        def collect(env, *extra):
            run(
                "go",
                "build",
                "-tags",
                tags,
                "-pgo=off",
                "-o",
                exe,
                "./cmd/secvec-http-bench",
                env=env,
            )
            with pack.open("rb") as source:
                result = run(exe, *flags, *extra, stdin=source, env=env)
            return verify(result, digest, args.runs)

        cpu = out / "http.pprof"
        info = collect(os.environ, "-cpuprofile", cpu)
        # Go accepts a profile with no samples as a no-op. Require at
        # least one sampled detector frame before publishing a manifest.
        if b"github.com/yaklang/secvec." not in run("go", "tool", "pprof", "-raw", cpu):
            raise ValueError(
                "no secvec CPU samples; increase --runs or use a larger training pack"
            )
        files = {cpu.name: file_sha(cpu)}
        if args.clang:
            tags += ",secvec_clang_profile"
            raw = Path(temp) / "http.profraw"
            native = out / "http.profdata"
            env = dict(os.environ, LLVM_PROFILE_FILE=str(raw))
            # Generated cgo wrappers reuse the same function names across
            # packages with different bodies. Only instrument the kernels.
            sources = Path(temp) / "sources"
            sources.write_text("".join(f"src:*{name}\n" for name in NATIVE_SOURCES))
            for name in ("CGO_CFLAGS", "CGO_LDFLAGS"):
                env[name] = config[name] + " -fprofile-instr-generate"
            env["CGO_CFLAGS"] += " " + shlex.quote(f"-fprofile-list={sources}")
            if collect(env) != info:
                raise ValueError("native profiling changed the training summary")
            run("llvm-profdata", "merge", raw, "-output", native)
            counters = run("llvm-profdata", "show", "--all-functions", native)
            if any(name.encode() + b":" not in counters for name in NATIVE_SOURCES):
                raise ValueError("expected kernel not present in LLVM profile")
            files[native.name] = file_sha(native)
    metadata = {
        "schema": "secvec.http.pgo.v1",
        "go": config,
        "native_sources": NATIVE_SOURCES if args.clang else (),
        "training": info,
        "sha256": files,
    }
    (out / "training.json").write_text(
        json.dumps(metadata, sort_keys=True, indent=2) + "\n"
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("training", type=Path, help="framed training data only")
    cli.add_argument("output", type=Path, help="new private directory")
    cli.add_argument("--runs", type=int, default=2)
    cli.add_argument("--sha256", help="expected digest of the framed training input")
    cli.add_argument(
        "--clang",
        action="store_true",
        help="also train a separate C profile with llvm-profdata",
    )
    args = cli.parse_args()
    if not 1 <= args.runs <= 10000:
        cli.error("--runs must be between 1 and 10000")
    train(args)


if __name__ == "__main__":
    main()
