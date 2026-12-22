"""Measure release compiler and script runtimes on the same /bin/sh workload."""

import random
import subprocess
import sys
import tempfile
from pathlib import Path
from statistics import median
from time import perf_counter_ns


MODES = {
    "classic": [],
    "native": ["-n"],
    "compressed": ["-n", "--compress"],
    "aes": ["-n", "--aes"],
    "chacha": ["-n", "--chacha"],
    "stdin": ["-n", "--stdin-mode"],
}
WARMUPS = 3
BUILDS = 15
RUNS = 51


def script(size):
    header = b"#!/bin/sh\n"
    body = b'printf "%s|%s\\n" "$1" "$2"\n'
    padding = size - len(header) - len(body) - 1
    comments = "".join(
        f"# documentation line {i:05d} for a test script used for measuring speed.\n"
        for i in range(padding // 64 + 1)
    )
    return header + comments[:padding].encode() + b"\n" + body


def measure(command, expected=b"", stdin=None):
    start = perf_counter_ns()
    result = subprocess.run(command, input=stdin, capture_output=True, timeout=30)
    elapsed = (perf_counter_ns() - start) / 1_000_000
    if result.returncode or result.stdout != expected:
        raise RuntimeError(f"Unexpected result: {result!r}")
    return elapsed


def benchmark(compilers, directory, size):
    source = directory / "script.sh"
    data = script(size)
    source.write_bytes(data)
    args = ["one two", "é"]
    expected = "one two|é\n".encode()
    builds = {}
    runs = {
        "sh/file": (["/bin/sh", source, *args], None),
        "sh/pipe": (["/bin/sh", "-s", "--", *args], data),
    }
    for i, compiler in enumerate(compilers):
        for mode, flags in MODES.items():
            name = f"{i}/{mode}"
            output = directory / f"{i}-{mode}"
            builds[name] = ([compiler, "-f", source, "-o", output, *flags], output)
            runs[name] = ([output, *args], None)

    # Interleave versions and modes to reduce bias from changing CPU load.
    rng = random.Random(14)
    order = list(runs)
    timings = {name: [] for name in runs}
    sizes = {name: [] for name in builds}
    compilation = {name: [] for name in builds}
    for iteration in range(WARMUPS + BUILDS):
        rng.shuffle(order)
        for name in order:
            if name in builds:
                build_command, output = builds[name]
                elapsed = measure(build_command)
                if iteration >= WARMUPS:
                    compilation[name].append(elapsed)
                    sizes[name].append(output.stat().st_size)
            command, stdin = runs[name]
            measure(command, expected, stdin)

    for iteration in range(WARMUPS + RUNS):
        rng.shuffle(order)
        for name in order:
            command, stdin = runs[name]
            elapsed = measure(command, expected, stdin)
            if iteration >= WARMUPS:
                timings[name].append(elapsed)

    for name in runs:
        build = f"{median(compilation[name]):.2f}" if name in builds else "-"
        output_size = median(sizes[name]) if name in builds else "-"
        run = median(timings[name])
        print(f"{size:>8} {name:<16} {build:>10} {run:>10.2f} {output_size:>12}")


if __name__ == "__main__":
    binaries = [Path(p).resolve() for p in sys.argv[1:] or ["target/release/rshc"]]
    for index, binary in enumerate(binaries):
        print(f"{index} = {binary}")
    print(f"Medians over {BUILDS} builds and {RUNS} warm runs (ms), sizes in bytes")
    print("   input mode                  build        run       output")
    with tempfile.TemporaryDirectory(prefix="rshc-bench-") as tmp:
        for length in (1024, 65536):
            benchmark(binaries, Path(tmp), length)
