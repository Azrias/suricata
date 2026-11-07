"""Bounded Windows AC/BM vs HS benchmark; synthetic defaults, not a production claim."""
import argparse
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import statistics
import subprocess
import time


def cache_manifest(directory):
    return {path.name: {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                        "mtime_ns": path.stat().st_mtime_ns}
            for path in sorted(directory.glob("*.hs"))}


class MemoryCounters(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
        (name, ctypes.c_size_t) for name in (
            "peak_working_set", "working_set", "peak_paged_pool", "paged_pool",
            "peak_nonpaged_pool", "nonpaged_pool", "pagefile", "peak_pagefile")]


def measure(command, log_path):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD]
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel.GetProcessTimes.restype = wintypes.BOOL
    peak = 0
    started = time.perf_counter()
    with log_path.open("w", encoding="utf-8") as log, subprocess.Popen(
            command, stdout=log, stderr=subprocess.STDOUT) as process:
        deadline = started + 180
        while True:
            counters = MemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            if psapi.GetProcessMemoryInfo(int(process._handle), ctypes.byref(counters), counters.cb):
                peak = max(peak, counters.peak_working_set)
            if process.poll() is not None:
                break
            if time.perf_counter() > deadline:
                process.kill()
                process.wait()
                raise TimeoutError(f"Benchmark timed out: {log_path}")
            time.sleep(0.01)
        elapsed = time.perf_counter() - started
        if process.returncode:
            raise RuntimeError(f"Exit {process.returncode}: {log_path}")
        creation, exit_time, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
        if not kernel.GetProcessTimes(int(process._handle), ctypes.byref(creation), ctypes.byref(exit_time),
                                      ctypes.byref(kernel_time), ctypes.byref(user_time)):
            raise ctypes.WinError(ctypes.get_last_error())
        cpu = sum((value.dwHighDateTime << 32) + value.dwLowDateTime
                  for value in (kernel_time, user_time)) / 10_000_000
    if not peak:
        raise RuntimeError("No process-memory samples collected")
    text = log_path.read_text(encoding="utf-8", errors="replace")
    packet_count = re.search(r"read 1 file, (\d+) packets", text)
    return {"wall_seconds": elapsed, "cpu_seconds": cpu,
            "peak_working_set_observed_bytes": peak,
            "packets": int(packet_count[1]) if packet_count else None}


def main():
    if os.name != "nt":
        raise SystemExit("This benchmark uses native Windows process accounting.")
    base = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--patterns", type=int, default=1024)
    parser.add_argument("--rules", type=Path)
    parser.add_argument("--pcap", type=Path, default=base / "suricata-verify/tests/bug-2482-01/proxyCONNECT_443.pcap")
    parser.add_argument("--candidate", type=Path, default=base / "windows-install/bin/suricata.exe")
    parser.add_argument("--baseline", type=Path, default=base / ".build-tmp/vectorscan-baseline/windows-install/bin/suricata.exe")
    args = parser.parse_args()
    if args.repeats < 3 or args.patterns < 1:
        parser.error("Use at least 3 repeats and a positive pattern count")
    out = base / ".build-tmp" / ("vectorscan-benchmark-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    out.mkdir()
    rules = args.rules.resolve() if args.rules else out / "synthetic.rules"
    if not args.rules:
        rng = random.Random(20261025)
        lines = []
        for number in range(args.patterns):
            pattern = bytes(rng.randrange(256) for _ in range(16)).hex(" ")
            lines.append(f'alert tcp any any -> any any (msg:"VS synthetic {number}"; '
                         f'content:"|{pattern}|"; sid:{9000000 + number}; rev:1;)')
        rules.write_text("\n".join(lines) + "\n", encoding="utf-8")
    config = out / "benchmark.yaml"
    # -vv sets the global level, but the default console sink filters Perf.
    # Cache-service summaries use Perf, independently of stats.enabled.
    config.write_text("%YAML 1.1\n---\nstats:\n  enabled: no\noutputs: []\n"
                      "logging:\n  default-log-level: perf\n  outputs:\n"
                      "    - console:\n        enabled: yes\n        level: perf\n", encoding="utf-8")
    variants = [("baseline-ac", args.baseline, "ac", "bm"),
                ("candidate-ac", args.candidate, "ac", "bm"),
                ("candidate-hs", args.candidate, "hs", "hs")]
    result = {"generated_utc": datetime.now(timezone.utc).isoformat(),
              "synthetic_rules": not bool(args.rules), "patterns": args.patterns if not args.rules else None,
              "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
              "pcap": str(args.pcap.resolve()), "pcap_bytes": args.pcap.stat().st_size,
              "pcap_sha256": hashlib.sha256(args.pcap.read_bytes()).hexdigest(),
              "host": {"platform": platform.platform(), "cpu": platform.processor(),
                       "logical_cpus": os.cpu_count()},
              "repeats": args.repeats, "configuration": config.read_text(encoding="utf-8"),
              "measurement": "Whole-process wall/CPU; sampled OS working-set high-water mark. Warm filesystem, not a clean-machine test.",
              "variants": {}}
    commands = {}
    for label, binary, mpm, spm in variants:
        directory = out / label
        directory.mkdir()
        cache = directory / "cache"
        cache.mkdir()
        command = [str(binary.resolve()), "--runmode=single", "-k", "none", "-vv",
                   "-c", str(config), "-S", str(rules),
                   "--set", f"mpm-algo={mpm}", "--set", f"spm-algo={spm}",
                   "--set", "detect.sgh-mpm-caching=yes",
                   "--set", f"detect.sgh-mpm-caching-path={cache}",
                   "--set", f"classification-file={base / 'etc/classification.config'}",
                   "--set", f"reference-config-file={base / 'etc/reference.config'}",
                   "--set", f"threshold-file={base / 'threshold.config'}"]
        commands[label] = command
        cold = directory / "cold"
        cold.mkdir()
        cold_result = measure(command + ["-T", "-l", str(cold)], cold / "process.log")
        result["variants"][label] = {"binary": str(binary.resolve()),
                                     "command": command,
                                     "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                                     "cold_config": cold_result, "warm_config": [], "replay": []}
        # Test mode does not save newly compiled databases. Prime with a real
        # replay before calling subsequent configuration tests cache-warm.
        prime = directory / "prime"
        prime.mkdir()
        result["variants"][label]["prime_replay"] = measure(
            command + ["-r", str(args.pcap.resolve()), "-l", str(prime)], prime / "process.log")
        if label == "candidate-hs" and not list(cache.glob("*.hs")):
            raise RuntimeError("HS prime replay did not create a pattern cache")
        result["variants"][label]["primed_cache"] = cache_manifest(cache)
    # Rotate order across repeats to reduce systematic order bias.
    for repeat in range(args.repeats):
        order = variants[repeat % len(variants):] + variants[:repeat % len(variants)]
        for label, _, _, _ in order:
            for mode in ("warm_config", "replay"):
                directory = out / label / f"{mode}-{repeat}"
                directory.mkdir()
                extra = ["-T"] if mode == "warm_config" else ["-r", str(args.pcap.resolve())]
                sample = measure(commands[label] + extra + ["-l", str(directory)], directory / "process.log")
                if mode == "replay" and not sample["packets"]:
                    raise RuntimeError(f"No packet-processing confirmation: {directory}")
                if label == "candidate-hs" and mode == "replay":
                    text = (directory / "process.log").read_text(encoding="utf-8", errors="replace")
                    counts = re.search(r"rule group caching - loaded: (\d+) newly cached: (\d+) total cacheable: (\d+)", text)
                    if not counts or int(counts[1]) < 1 or int(counts[2]) != 0 or counts[1] != counts[3]:
                        raise RuntimeError(f"HS cache was not loaded: {directory}")
                    sample["cache"] = dict(zip(("loaded", "newly_cached", "total_cacheable"),
                                               map(int, counts.groups())))
                if label == "candidate-hs":
                    if cache_manifest(out / label / "cache") != result["variants"][label]["primed_cache"]:
                        raise RuntimeError(f"HS cache changed after priming: {directory}")
                result["variants"][label][mode].append(sample)
            print(f"Completed repeat {repeat + 1}/{args.repeats}: {label}", flush=True)
    packet_counts = {sample["packets"] for variant in result["variants"].values() for sample in variant["replay"]}
    if len(packet_counts) != 1:
        raise RuntimeError(f"Packet counts differ: {packet_counts}")
    for label, variant in result["variants"].items():
        summary = {}
        for mode in ("warm_config", "replay"):
            summary[mode] = {key: {"median": statistics.median(sample[key] for sample in variant[mode]),
                                  "min": min(sample[key] for sample in variant[mode]),
                                  "max": max(sample[key] for sample in variant[mode])}
                             for key in ("wall_seconds", "cpu_seconds", "peak_working_set_observed_bytes")}
        variant["summary"] = summary
        print(f"{label}: replay median wall={summary['replay']['wall_seconds']['median']:.3f}s; "
              f"CPU={summary['replay']['cpu_seconds']['median']:.3f}s; "
              f"peak WS={summary['replay']['peak_working_set_observed_bytes']['median'] / 1048576:.1f} MiB")
    (out / "results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Results: {out}")
    print("Synthetic rejection workload by default; no production throughput claim.")


if __name__ == "__main__":
    main()
