"""Gumdrop's HTTP benchmark with hopf added as one more server.

Run it from that benchmark's directory, with nothing to measure it the same
way as the others and compare like with like:

    python3 path/to/with_hopf.py            measure (run_charts.py)
    python3 path/to/with_hopf.py chart      draw what was measured (chart.py)

HOPF_BIN names the hopf server, by default the release build in server/.
The environment of run_charts.py (SERVERS, PROTOCOLS, WINDOWS...) applies,
and the CPU affinity given is followed."""
import os
import sys

TREE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.getcwd())
import chart
import run_charts

processors = len(os.sched_getaffinity(0))
os.cpu_count = lambda: processors

HOPF = os.path.abspath(os.environ.get("HOPF_BIN") or os.path.join(TREE, "server/target/release/hopf-bench-server"))
known = run_charts.servers
environment = run_charts.environment


def servers():
    command = [HOPF, "--port=%d" % run_charts.PORT, "--cert=" + os.path.abspath("certs/benchmark-cert.pem"),
               "--key=" + os.path.abspath("certs/benchmark-key.pem")]
    hopf = {"label": "hopf",
            "workers": {"http1": "%d workers" % (2 * processors), "http2": "%d workers" % (2 * processors),
                        "http3": "%d threads" % min(processors, 16)},
            "command": {"http1": command, "http2": command, "http3": command + ["--mode=h3"]}}
    return dict([("hopf", hopf)] + list(known().items()))


run_charts.servers = servers
run_charts.HTTP3_SERVERS = ["hopf"] + run_charts.HTTP3_SERVERS
# the commit recorded is Gumdrop's; note hopf's as well
run_charts.environment = lambda: environment() + "hopf: %s\n" % run_charts.output_of(
    ["git", "-C", TREE, "rev-parse", "HEAD"])
# beside Gumdrop on the charts
chart.SERVERS.insert(1, "hopf")

if sys.argv[1:] == ["chart"]:
    chart.main(["chart.py", "results/charts.csv", "results/charts"])
else:
    run_charts.main()
