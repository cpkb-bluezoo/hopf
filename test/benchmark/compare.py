#!/usr/bin/env python3
"""Compare HTTP/3 servers: requests per second, p99 latency and server CPU
time per request, over alternating rounds on one machine. Linux only."""

import argparse
import os
import statistics
import subprocess
import sys
import time

PORT = 18600


def cpu_seconds(pid):
    with open("/proc/%d/stat" % pid) as stat:
        fields = stat.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def measure(options, binary):
    server = subprocess.Popen(
        [binary, "--mode=h3", "--port=%d" % PORT, "--cert=" + options.cert, "--key=" + options.key],
        stdout=subprocess.DEVNULL)
    try:
        time.sleep(1)
        load = subprocess.Popen(
            [options.load, "--url=https://localhost:%d/" % PORT,
             "--connections=%d" % options.connections, "--concurrency=%d" % options.concurrency,
             "--duration=%d" % options.duration, "--warmup=%d" % options.warmup],
            stdout=subprocess.PIPE, text=True)
        # CPU time is read inside the measured period, a second in from each end.
        time.sleep(options.warmup + 1)
        before, started = cpu_seconds(server.pid), time.monotonic()
        time.sleep(options.duration - 2)
        after, ended = cpu_seconds(server.pid), time.monotonic()
        output = load.communicate(timeout=60)[0]
        if server.poll() is not None:
            sys.exit("%s exited while being measured" % binary)
    finally:
        server.terminate()
        server.wait()
    lines = [line for line in output.splitlines() if line.startswith("CSV,")]
    if load.returncode or not lines:
        sys.exit("the load client failed against %s:\n%s" % (binary, output))
    # CSV,label,concurrency,requests,errors,seconds,rps,mbps,p50,p90,p99,p999
    fields = lines[-1].split(",")
    errors, rps, p99 = int(fields[4]), float(fields[6]), float(fields[10])
    if rps <= 0:
        sys.exit("no requests were served by %s" % binary)
    return {"rps": rps, "p99_ms": p99, "cpu_us": (after - before) / (ended - started) / rps * 1e6,
            "errors": errors}


def spread(rows, key, digits):
    values = [row[key] for row in rows]
    return "%.*f (%.*f to %.*f)" % (
        digits, statistics.median(values), digits, min(values), digits, max(values))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", action="append", required=True, metavar="NAME=BINARY")
    parser.add_argument("--load", required=True, help="the HTTP/3 load client")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--connections", type=int, default=10)
    parser.add_argument("--concurrency", type=int, default=200)
    parser.add_argument("--duration", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--out", default="results", help="directory for the results")
    options = parser.parse_args()
    if options.duration < 3 or options.rounds < 1:
        parser.error("a round needs a duration of 3 seconds or more, and there must be one")

    servers = [spec.split("=", 1) for spec in options.server]
    results = {name: [] for name, _ in servers}
    os.makedirs(options.out, exist_ok=True)
    with open(os.path.join(options.out, "compare.csv"), "w") as csv:
        csv.write("round,server,rps,p99_ms,cpu_us_per_request,errors\n")
        for number in range(1, options.rounds + 1):
            # Each goes first in turn, so that drift does not favour one.
            for name, binary in servers if number % 2 else servers[::-1]:
                row = measure(options, binary)
                results[name].append(row)
                line = "%d,%s,%.0f,%.3f,%.2f,%d" % (
                    number, name, row["rps"], row["p99_ms"], row["cpu_us"], row["errors"])
                print(line, flush=True)
                csv.write(line + "\n")
                time.sleep(2)

    summary = [
        "HTTP/3, %d connections, %d requests in flight, %d rounds of %d s on %d processors."
        % (options.connections, options.concurrency, options.rounds, options.duration,
           len(os.sched_getaffinity(0))),
        "Median and range.",
        "",
        "| Server | Requests/s | p99 ms | CPU µs/request | Errors |",
        "|---|---|---|---|---|",
    ]
    for name, rows in results.items():
        summary.append("| %s | %s | %s | %s | %d |" % (
            name, spread(rows, "rps", 0), spread(rows, "p99_ms", 2), spread(rows, "cpu_us", 1),
            sum(row["errors"] for row in rows)))
    text = "\n".join(summary) + "\n"
    with open(os.path.join(options.out, "compare.md"), "w") as markdown:
        markdown.write(text)
    print("\n" + text)


if __name__ == "__main__":
    main()
