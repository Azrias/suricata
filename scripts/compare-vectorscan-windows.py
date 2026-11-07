"""Compare offline AC/BM and hs/hs results on identical pinned captures/rules."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import time


def normalize(value):
    if isinstance(value, dict):
        result = {key: normalize(item) for key, item in value.items()}
        if "event_type" in result:
            for key in ("timestamp", "flow_id", "pcap_filename"):
                result.pop(key, None)
        # Offline replay races flow expiry against process shutdown. Preserve
        # other reasons (e.g. forced/emergency), state, actions and counters.
        if result.get("event_type") == "flow" and result.get("flow", {}).get("reason") in {"timeout", "shutdown"}:
            result["flow"]["reason"] = "timeout-or-shutdown"
        return result
    if isinstance(value, list):
        return [normalize(item) for item in value]
    return value


def main():
    base = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, default=base / ".build-tmp/vectorscan-baseline/windows-install/bin/suricata.exe")
    parser.add_argument("--candidate", type=Path, default=base / "windows-install/bin/suricata.exe")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--include-boundary", action="store_true",
                        help="Also compare malformed/truncated/overlapping protocol inputs")
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")
    out = base / ".build-tmp" / ("vectorscan-comparison-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    out.mkdir()
    fixtures = [
        ("http", "alert-distance-within-1/input.pcap", "alert-distance-within-1/test.rules"),
        ("http2", "http2-keywords/input.pcap", "http2-basic/test.rules"),
        ("tls", "tls-alpn-log-detect-02/input.pcap", "tls-alpn-log-detect-02/test.rules"),
        ("dns", "dns-eve-v2-udp-nxdomain-soa/dns-udp-nxdomain-soa.pcap", None),
        ("smb", "smb2-01/smb2-peter.pcap", None),
    ]
    if args.include_boundary:
        fixtures.extend([
            ("dns-malformed", "dns-udp-junkrequest-first/input.pcap", None),
            ("mqtt-truncated", "mqtt-frames-truncated/input.pcap", "mqtt-frames-truncated/test.rules"),
            ("http-truncated", "http-mime-truncated/input.pcap", None),
            ("tcp-overlap", "eve-overlap-payload-01/tcp-overlap.pcap", "eve-overlap-payload-01/tcp-overlap.rules"),
        ])
    # Generated test input, not a production ruleset.
    generic_rules = out / "generic.rules"
    generic_rules.write_text('alert ip any any -> any any (msg:"parity"; sid:9990001;)\n', encoding="utf-8")
    results = {}
    for name, capture, rules in fixtures:
        records = []
        for label, exe, mpm, spm in (("baseline", args.baseline, "ac", "bm"),
                                     ("vectorscan", args.candidate, "hs", "hs")):
            target = out / name / label
            target.mkdir(parents=True)
            cache = target / "cache"
            cache.mkdir()
            command = [str(exe.resolve()), "--runmode", "single", "-k", "none",
                       "-c", str(base / "suricata.yaml"), "-r", str(base / "suricata-verify/tests" / capture),
                       "-S", str(base / "suricata-verify/tests" / rules) if rules else str(generic_rules),
                       "-l", str(target), "--set", f"mpm-algo={mpm}", "--set", f"spm-algo={spm}",
                       "--set", f"detect.sgh-mpm-caching-path={cache}",
                       "--set", f"classification-file={base / 'etc/classification.config'}",
                       "--set", f"reference-config-file={base / 'etc/reference.config'}",
                       "--set", f"threshold-file={base / 'threshold.config'}",
                       "--set", "detect.profiling.grouping.dump-to-disk=no", "-vv"]
            durations = []
            previous = None
            for repeat in range(args.repeats):
                # Only touch this run's generated cache, never a user cache.
                # Check cold compilation, warm loading, and invalid-cache rebuild.
                if label == "vectorscan" and repeat == 2:
                    for database in cache.glob("*.hs"):
                        database.write_bytes(b"invalid test cache\n")
                run = target / f"run-{repeat}"
                run.mkdir()
                run_command = command.copy()
                run_command[run_command.index("-l") + 1] = str(run)
                started = time.perf_counter()
                with (run / "process.log").open("w", encoding="utf-8") as log:
                    subprocess.run(run_command, cwd=base, stdout=log, stderr=subprocess.STDOUT,
                                   check=True, timeout=300)
                durations.append(time.perf_counter() - started)
                if label == "vectorscan" and name in {"http", "tls"}:
                    log_text = (run / "process.log").read_text(encoding="utf-8")
                    if not list(cache.glob("*.hs")):
                        raise RuntimeError(f"No generated HS cache: {name}")
                    if repeat == 1 and not re.search(r"rule group caching - loaded: [1-9]", log_text):
                        raise RuntimeError(f"Warm cache not loaded: {name}")
                    if repeat == 2 and ("HS_INVALID" not in log_text or
                            not re.search(r"newly cached: [1-9]", log_text)):
                        raise RuntimeError(f"Invalid cache not rebuilt: {name}")
                events = [json.loads(line) for line in (run / "eve.json").read_text(encoding="utf-8").splitlines() if line]
                normalized = Counter(json.dumps(normalize(event), sort_keys=True) for event in events
                                     if event.get("event_type") != "stats")
                if not normalized:
                    raise RuntimeError(f"No events for {name}/{label}")
                if previous is not None and previous != normalized:
                    raise RuntimeError(f"Repeated-run mismatch for {name}/{label}; see {out}")
                previous = normalized
            records.append(normalized)
            results[f"{name}/{label}"] = {"seconds": durations, "events": sum(normalized.values())}
        if records[0] != records[1]:
            (out / f"{name}-difference.json").write_text(json.dumps({
                "baseline_only": list((records[0] - records[1]).elements()),
                "vectorscan_only": list((records[1] - records[0]).elements()),
            }, indent=2), encoding="utf-8")
            raise RuntimeError(f"Event mismatch: {name}; see {out}")
        print(f"PASS {name}: {sum(records[0].values())} equivalent events")
    (out / "summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Outputs: {out}")
    print("Elapsed times are diagnostics, not a throughput benchmark.")


if __name__ == "__main__":
    main()
