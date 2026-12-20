"""Gumdrop's run_charts.py with hopf added. Follows the CPU affinity it is given."""
import os
import run_charts

processors = len(os.sched_getaffinity(0))
os.cpu_count = lambda: processors

HOPF = "/home/chris/cpkb-bluezoo/hopf/test/benchmark/server/target/release/hopf-bench-server"
known = run_charts.servers

def servers():
    all = known()
    command = [HOPF, "--port=%d" % run_charts.PORT, "--cert=" + os.path.abspath("certs/benchmark-cert.pem"),
               "--key=" + os.path.abspath("certs/benchmark-key.pem")]
    hopf = {"label": "hopf",
            "workers": {"http1": "%d workers" % (2 * processors), "http2": "%d workers" % (2 * processors),
                        "http3": "%d threads" % min(processors, 16)},
            "command": {"http1": command, "http2": command, "http3": command + ["--mode=h3"]}}
    return dict([("hopf", hopf)] + list(all.items()))

run_charts.servers = servers
run_charts.HTTP3_SERVERS = ["hopf"] + run_charts.HTTP3_SERVERS
# the commit recorded is gumdrop's; note hopf's as well
environment = run_charts.environment
run_charts.environment = lambda: environment() + "hopf: %s\n" % run_charts.output_of(
    ["git", "-C", "/home/chris/cpkb-bluezoo/hopf", "rev-parse", "HEAD"])
run_charts.main()
