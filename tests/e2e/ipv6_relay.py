#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end test for the IPv6Relay feature (requires root + netns).

Topology (four network namespaces; radvd is the "reference router"
acting as the campus upstream, the mock Drcom server provides the
authentication so the relay's ONLINE gating is exercised for real;
the router serves TWO downstream LANs and one extra ULA prefix):

    netns "up"  [radvd + mock drcom server]        netns "host"
      wan-up  <----veth---->  wan-rtr  (daemon)  lan-rtr <----veth----> lan-host
                             lan2-rtr <---veth---> lan2-host    netns "host2"
    2001:db8:1:2::1/64 + 10.0.12.1/24             accept_ra=1 (end hosts)
    extra prefix: fd12:3456:789a::/64

Asserts:
  1. the router's WAN SLAACs an address from radvd (accept_ra=2);
  2. both hosts SLAAC an address in the same /64 from the re-originated
     RAs and install a default route through the router;
  3. both hosts SLAAC an address in the extra ULA prefix (A bit kept);
  4. the RAs on each LAN carry that LAN's MAC as SLLA (per-LAN SLLA);
  5. the daemon installed the /128 host routes via the right LANs
     (route lookups resolve through each host's segment);
  6. upstream pings to both hosts resolve through the NTF_PROXY entry;
  7. cross-segment ULA ping works both ways (per-LAN /128 routes);
  8. host -> upstream ping works (kernel forwarding both ways);
  9. SIGTERM withdraws: both hosts lose the default route and the ULA
     addresses are deprecated (lifetime-0 RA on both prefix sets).

Run: sudo python3 tests/e2e/ipv6_relay.py /path/to/jlu-drcom-authd
"""
import os
import fcntl
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = "2001:db8:1:2::"
# Prefix as it appears inside actual addresses ("2001:db8:1:2:xxxx...").
NET_PREFIX = "2001:db8:1:2:"
ULA_NET_PREFIX = "fd12:3456:789a:"
UP4 = "10.0.12.1/24"
PORT = 61440


def run(cmd, check=True, timeout=30):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(
            f"command failed: {' '.join(cmd)}\nstdout: {r.stdout}\nstderr: {r.stderr}")
    return r.stdout


def ns(nsname, *cmd, check=True, timeout=30):
    return run(["ip", "netns", "exec", nsname] + list(cmd), check=check, timeout=timeout)


def wait_until(fn, timeout, interval=0.5, desc=""):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            last = fn()
            if last:
                return last
        except Exception as exc:  # noqa: BLE001 - polling helper
            last = exc
        time.sleep(interval)
    raise RuntimeError(f"timeout after {timeout}s waiting for {desc or fn}: {last}")


class Rig:
    """Namespaces, veths, radvd and process lifecycle."""

    def __init__(self, daemon_path):
        self.daemon_path = daemon_path
        self.radvd = None
        self.mock = None
        self.daemon = None
        self.tcpdump = None
        self.lan_tcpdump = None
        self.rtr_wan_tcpdump = None
        self.rtr_lan_tcpdump = None
        self.rtr_lan2_tcpdump = None
        self.tcpdump_file = None
        self.lan_tcpdump_file = None
        self.rtr_wan_tcpdump_file = None
        self.rtr_lan_tcpdump_file = None
        self.rtr_lan2_tcpdump_file = None
        self.tmp = tempfile.mkdtemp(prefix="drcom-ipv6-e2e-")
        self.radvd_conf = os.path.join(self.tmp, "radvd.conf")
        self.daemon_conf = os.path.join(self.tmp, "daemon.conf")

    def setup(self):
        for name in ("up", "rtr", "host", "host2"):
            run(["ip", "netns", "add", name])
            ns(name, "ip", "link", "set", "lo", "up")

        run(["ip", "link", "add", "wan-up", "type", "veth", "peer", "name", "wan-rtr"])
        run(["ip", "link", "add", "lan-rtr", "type", "veth", "peer", "name", "lan-host"])
        run(["ip", "link", "add", "lan2-rtr", "type", "veth", "peer", "name", "lan2-host"])
        # Move each end into its namespace *before* configuring it there.
        run(["ip", "link", "set", "wan-up", "netns", "up"])
        run(["ip", "link", "set", "wan-rtr", "netns", "rtr"])
        run(["ip", "link", "set", "lan-rtr", "netns", "rtr"])
        run(["ip", "link", "set", "lan-host", "netns", "host"])
        run(["ip", "link", "set", "lan2-rtr", "netns", "rtr"])
        run(["ip", "link", "set", "lan2-host", "netns", "host2"])
        for nsname, dev in (("up", "wan-up"), ("rtr", "wan-rtr"),
                            ("rtr", "lan-rtr"), ("host", "lan-host"),
                            ("rtr", "lan2-rtr"), ("host2", "lan2-host")):
            ns(nsname, "ip", "link", "set", "dev", dev, "up")

        # Upstream side: campus router address + IPv4 for the Drcom auth UDP.
        ns("up", "ip", "-6", "addr", "add", f"{PREFIX}1/64", "dev", "wan-up")
        ns("up", "ip", "-4", "addr", "add", UP4, "dev", "wan-up")

        # Router side: forwarding, RA processing on the WAN, kernel proxy NDP.
        ns("rtr", "sysctl", "-q", "-w", "net.ipv6.conf.all.forwarding=1")
        ns("rtr", "sysctl", "-q", "-w", "net.ipv6.conf.all.proxy_ndp=1")
        ns("rtr", "sysctl", "-q", "-w", "net.ipv6.conf.wan-rtr.accept_ra=2")
        ns("rtr", "ip", "-4", "addr", "add", "10.0.12.2/24", "dev", "wan-rtr")
        # Downstream stays an end-host (default accept_ra=1, forwarding=0).

        # Reference upstream router software: radvd in the "up" namespace.
        with open(self.radvd_conf, "w") as fp:
            fp.write(f"""interface wan-up
{{
\tAdvSendAdvert on;
\tMinRtrAdvInterval 3;
\tMaxRtrAdvInterval 8;
\tAdvDefaultLifetime 30;
\tprefix {PREFIX}/64
\t{{
\t\tAdvOnLink on;
\t\tAdvAutonomous on;
\t\tAdvValidLifetime 300;
\t\tAdvPreferredLifetime 150;
\t}};
}};
""")
        self.radvd = subprocess.Popen(
            ["ip", "netns", "exec", "up", "radvd", "--nodaemon", "--debug=2",
             "--logmethod=stderr_clean", "--config", self.radvd_conf,
             "--pidfile", os.path.join(self.tmp, "radvd.pid")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(2)
        if self.radvd.poll() is not None:
            out = self.radvd.stdout.read() or b""
            raise RuntimeError(f"radvd exited early: {out.decode('utf-8', 'replace')}")

        # Mock Drcom server in "up" so the ONLINE gating is real.
        self.mock = subprocess.Popen(
            ["ip", "netns", "exec", "up", sys.executable,
             os.path.join(HERE, "mock_server.py"), str(PORT)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, "DRCOM_MOCK_BIND": "0.0.0.0",
                 "DRCOM_MOCK_DEADLINE": "180"})
        time.sleep(1)
        print("---- up: listening UDP sockets ----", flush=True)
        print(ns("up", "ss", "-uln", check=False), flush=True)

        # v4 sanity: the mock must be reachable (no ICMP refused) from rtr.
        probe = ns("rtr", sys.executable, "-c",
                   "import socket\n"
                   "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                   f"s.connect(('10.0.12.1', {PORT}))\n"
                   "s.send(b'probe')\n"
                   "try:\n"
                   "    s.settimeout(1.0)\n"
                   "    s.recv(2)\n"
                   "    print('probe: got data')\n"
                   "except socket.timeout:\n"
                   "    print('probe: silent (reachable)')\n"
                   "except ConnectionRefusedError as e:\n"
                   "    print('probe: REFUSED', e)\n",
                   check=False)
        print(f"---- v4 probe from rtr to mock: {probe.strip()}", flush=True)

        # Packet-level evidence for diagnosis.
        if shutil.which("tcpdump"):
            self.tcpdump_file = os.path.join(self.tmp, "up-wan.tcpdump")
            self.tcpdump = subprocess.Popen(
                ["ip", "netns", "exec", "up", "tcpdump", "-n", "-l",
                 "-i", "wan-up", "udp", "port", str(PORT), "or", "icmp"],
                stdout=open(self.tcpdump_file, "w"), stderr=subprocess.STDOUT)
            self.lan_tcpdump_file = os.path.join(self.tmp, "host-lan.tcpdump")
            self.lan_tcpdump = subprocess.Popen(
                ["ip", "netns", "exec", "host", "tcpdump", "-n", "-vv", "-l",
                 "-i", "lan-host", "icmp6"],
                stdout=open(self.lan_tcpdump_file, "w"), stderr=subprocess.STDOUT)
            self.rtr_wan_tcpdump_file = os.path.join(self.tmp, "rtr-wan.tcpdump")
            self.rtr_wan_tcpdump = subprocess.Popen(
                ["ip", "netns", "exec", "rtr", "tcpdump", "-n", "-l",
                 "-i", "wan-rtr", "icmp6"],
                stdout=open(self.rtr_wan_tcpdump_file, "w"), stderr=subprocess.STDOUT)
            self.rtr_lan_tcpdump_file = os.path.join(self.tmp, "rtr-lan.tcpdump")
            self.rtr_lan_tcpdump = subprocess.Popen(
                ["ip", "netns", "exec", "rtr", "tcpdump", "-n", "-vv", "-l",
                 "-i", "lan-rtr", "icmp6"],
                stdout=open(self.rtr_lan_tcpdump_file, "w"), stderr=subprocess.STDOUT)
            self.rtr_lan2_tcpdump_file = os.path.join(self.tmp, "rtr-lan2.tcpdump")
            self.rtr_lan2_tcpdump = subprocess.Popen(
                ["ip", "netns", "exec", "rtr", "tcpdump", "-n", "-vv", "-l",
                 "-i", "lan2-rtr", "icmp6"],
                stdout=open(self.rtr_lan2_tcpdump_file, "w"), stderr=subprocess.STDOUT)
        else:
            print("(tcpdump not available; no capture)", flush=True)

        # Wait for the upstream RA to be flowing (rtr WAN SLAAC).
        wait_until(lambda: "2001:db8:1:2:" in ns(
            "rtr", "ip", "-6", "addr", "show", "dev", "wan-rtr", check=False),
            timeout=40, desc="router WAN SLAAC")

        # The daemon under test, in the router namespace.
        with open(self.daemon_conf, "w") as fp:
            fp.write(f"""[Authentication]
Username = e2euser
Password = e2epass

[Network]
Server = 10.0.12.1
Port = {PORT}
Interface = wan-rtr
MAC = de:ad:be:ef:00:01
Hostname = e2e-host

[Daemon]
KeepAliveSec = 2
RecvTimeoutMs = 2000
LogLevel = debug
Foreground = true

[IPv6Relay]
Enabled = true
UpstreamIface = wan-rtr
DownstreamIface = lan-rtr, lan2-rtr
ExtraPrefix = fd12:3456:789a::/64
MaxRtrAdvIntervalSec = 8
AddressTtlSec = 90
""")
        self.daemon = subprocess.Popen(
            ["ip", "netns", "exec", "rtr", self.daemon_path,
             "-c", self.daemon_conf, "-f"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        wait_until(lambda: b"login successful" in self.daemon_log(),
                   timeout=15, desc="daemon login")

    def daemon_log(self):
        """Accumulated (non-blocking) stdout+stderr of the daemon."""
        try:
            fd = self.daemon.stdout.fileno()
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
            while True:
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    break
                self._log = (getattr(self, "_log", b"")) + chunk
            fcntl.fcntl(fd, fcntl.F_SETFL, fl)
        except (ValueError, OSError):
            pass
        return getattr(self, "_log", b"")

    def teardown(self):
        procs = (self.daemon, self.radvd, self.mock, self.tcpdump, self.lan_tcpdump,
                 self.rtr_wan_tcpdump, self.rtr_lan_tcpdump, self.rtr_lan2_tcpdump)
        for proc in procs:
            if proc and proc.poll() is None:
                proc.terminate()
        for proc in procs:
            if proc:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for name in ("up", "rtr", "host", "host2"):
            run(["ip", "netns", "del", name], check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)



def drain_nonblock(proc):
    """Non-blocking read of whatever the process printed so far."""
    try:
        import fcntl
        fd = proc.stdout.fileno()
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
        data = proc.stdout.read() or b""
        fcntl.fcntl(fd, fcntl.F_SETFL, fl)
        return data
    except (BlockingIOError, ValueError, OSError):
        return b""


def dump_debug(rig):
    """Dump process logs and netns state to stderr for CI diagnosis."""
    try:
        for name, proc in (("radvd", rig.radvd), ("mock", rig.mock),
                           ("daemon", rig.daemon)):
            if proc is None:
                continue
            print(f"---- {name} (alive={proc.poll() is None}) ----", file=sys.stderr)
            sys.stderr.buffer.write(drain_nonblock(proc))
            sys.stderr.flush()
        if rig.daemon:
            print("---- daemon log (accumulated) ----", file=sys.stderr)
            sys.stderr.buffer.write(rig.daemon_log())
            sys.stderr.flush()
        for nsname in ("up", "rtr", "host", "host2"):
            for cmd in (["ip", "-6", "addr"], ["ip", "-6", "route"],
                        ["ip", "-6", "neigh"], ["ip", "-4", "addr"],
                        ["ip", "-4", "route"]):
                out = ns(nsname, *cmd, check=False)
                print(f"---- {nsname}: {' '.join(cmd)} ----\n{out}", file=sys.stderr)
        for var in ("net.ipv6.conf.all.forwarding", "net.ipv6.conf.all.proxy_ndp",
                    "net.ipv6.conf.wan-rtr.accept_ra"):
            out = ns("rtr", "sysctl", var, check=False)
            print(f"---- rtr: {var} = {out.strip()}", file=sys.stderr)
        if rig.tcpdump_file and os.path.exists(rig.tcpdump_file):
            print("---- tcpdump (up:wan-up) ----", file=sys.stderr)
            with open(rig.tcpdump_file) as fp:
                sys.stderr.write(fp.read())
            sys.stderr.flush()
        for fname, label in ((rig.lan_tcpdump_file, "host:lan-host icmp6"),
                            (rig.rtr_wan_tcpdump_file, "rtr:wan-rtr icmp6"),
                            (rig.rtr_lan_tcpdump_file, "rtr:lan-rtr icmp6"),
                            (rig.rtr_lan2_tcpdump_file, "rtr:lan2-rtr icmp6")):
            if fname and os.path.exists(fname):
                print(f"---- tcpdump ({label}) ----", file=sys.stderr)
                with open(fname) as fp:
                    sys.stderr.write(fp.read())
                sys.stderr.flush()
    except Exception as exc:  # noqa: BLE001 - best effort diagnostics
        print(f"(debug dump failed: {exc})", file=sys.stderr)


def host_global_addr():
    out = ns("host", "ip", "-6", "addr", "show", "dev", "lan-host", check=False)
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet6 " + NET_PREFIX) and "scope global" in line:
            return line.split()[1].split("/")[0]
    return None


def host2_global_addr():
    out = ns("host2", "ip", "-6", "addr", "show", "dev", "lan2-host", check=False)
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet6 " + NET_PREFIX) and "scope global" in line:
            return line.split()[1].split("/")[0]
    return None


def ns_global_ula(nsname, dev):
    """The SLAACed ULA address of @p nsname on @p dev, or None."""
    out = ns(nsname, "ip", "-6", "addr", "show", "dev", dev, check=False)
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet6 " + ULA_NET_PREFIX) and "scope global" in line:
            return line.split()[1].split("/")[0]
    return None


def tcpdump_saw_slla(path, mac):
    """True when the capture at @p path shows an RA whose SLLA option
    carries @p mac (tcpdump -vv prints the RA header followed by
    indented option lines, including 'source link-address')."""
    if not path or not os.path.exists(path):
        return False
    with open(path) as fp:
        lines = fp.readlines()
    for i, line in enumerate(lines):
        if "router advertisement" not in line:
            continue
        if mac in "".join(lines[i:i + 10]):
            return True
    return False


def main(daemon_path):
    if not os.path.exists(daemon_path):
        print(f"daemon not found: {daemon_path}", file=sys.stderr)
        return 1
    if os.geteuid() != 0:
        print("SKIP: ipv6 relay e2e needs root + netns (CI runs it under sudo)")
        return 0
    if shutil.which("radvd") is None:
        print("SKIP: radvd not installed (CI installs it)")
        return 0

    rig = Rig(daemon_path)
    try:
        rig.setup()
        print("[ipv6-e2e] topology up, daemon authenticated", flush=True)

        # 2. both hosts SLAAC from the re-originated RAs + default routes.
        addr = wait_until(host_global_addr, timeout=30, desc="host SLAAC address")
        print(f"[ipv6-e2e] host address: {addr}", flush=True)
        addr2 = wait_until(host2_global_addr, timeout=30, desc="host2 SLAAC address")
        print(f"[ipv6-e2e] host2 address: {addr2}", flush=True)
        for nsname in ("host", "host2"):
            wait_until(lambda: "default via" in ns(
                nsname, "ip", "-6", "route", "show", "default", check=False),
                timeout=10, desc=f"{nsname} default route")

        # 3. both hosts SLAAC from the extra ULA prefix (A bit kept).
        ula1 = wait_until(lambda: ns_global_ula("host", "lan-host"),
                          timeout=30, desc="host ULA address")
        ula2 = wait_until(lambda: ns_global_ula("host2", "lan2-host"),
                          timeout=30, desc="host2 ULA address")
        print(f"[ipv6-e2e] ULAs: host {ula1}, host2 {ula2}", flush=True)

        # 4. per-LAN SLLA: the RAs on each LAN carry that LAN's own MAC.
        if shutil.which("tcpdump"):
            mac1 = ns("rtr", "ip", "link", "show", "lan-rtr").split("ether ")[1].split()[0]
            mac2 = ns("rtr", "ip", "link", "show", "lan2-rtr").split("ether ")[1].split()[0]
            assert mac1 != mac2, f"veth LAN MACs collide: {mac1}"
            wait_until(lambda: tcpdump_saw_slla(rig.rtr_lan_tcpdump_file, mac1),
                       timeout=15, desc="RA with lan-rtr SLLA")
            wait_until(lambda: tcpdump_saw_slla(rig.rtr_lan2_tcpdump_file, mac2),
                       timeout=15, desc="RA with lan2-rtr SLLA")
            assert not tcpdump_saw_slla(rig.rtr_lan2_tcpdump_file, mac1), \
                "RA on lan2 carries lan-rtr's MAC (SLLA not per-LAN)"
            assert not tcpdump_saw_slla(rig.rtr_lan_tcpdump_file, mac2), \
                "RA on lan1 carries lan2-rtr's MAC (SLLA not per-LAN)"
            print(f"[ipv6-e2e] per-LAN SLLA verified ({mac1} / {mac2})", flush=True)

        # 5. /128 host routes installed via the right LANs.
        wait_until(lambda: "lan-rtr" in ns(
            "rtr", "ip", "-6", "route", "show", addr, check=False),
            timeout=10, desc="/128 route for host")
        wait_until(lambda: "lan2-rtr" in ns(
            "rtr", "ip", "-6", "route", "show", addr2, check=False),
            timeout=10, desc="/128 route for host2 via lan2-rtr")
        wait_until(lambda: "lan-rtr" in ns(
            "rtr", "ip", "-6", "route", "show", ula1, check=False),
            timeout=10, desc="/128 route for host ULA")
        wait_until(lambda: "lan2-rtr" in ns(
            "rtr", "ip", "-6", "route", "show", ula2, check=False),
            timeout=10, desc="/128 route for host2 ULA via lan2-rtr")

        # 6. upstream -> both hosts resolve via the NTF_PROXY entries.
        ns("up", "ping", "-6", "-c", "2", "-W", "3", addr)
        ns("up", "ping", "-6", "-c", "2", "-W", "3", addr2)
        neigh = ns("up", "ip", "-6", "neigh", "show", "dev", "wan-up", check=False)
        rtr_mac = ns("rtr", "ip", "link", "show", "wan-rtr").split("ether ")[1].split()[0]
        assert rtr_mac in neigh, f"upstream neighbor entry lacks router MAC {rtr_mac}: {neigh}"
        print(f"[ipv6-e2e] upstream NS proxied to router MAC {rtr_mac}", flush=True)

        # 7. cross-segment ULA ping, both ways (per-LAN /128 routes).
        ns("host", "ping", "-6", "-c", "2", "-W", "3", ula2)
        ns("host2", "ping", "-6", "-c", "2", "-W", "3", ula1)
        print("[ipv6-e2e] cross-segment ULA pings OK", flush=True)

        # 8. host -> upstream (kernel forwarding both ways).
        ns("host", "ping", "-6", "-c", "2", "-W", "3", f"{PREFIX}1")
        ns("host2", "ping", "-6", "-c", "2", "-W", "3", f"{PREFIX}1")

        # 9. withdraw: SIGTERM sends lifetime-0 RAs on both LANs; both
        # hosts drop the default route and the ULA addresses deprecate.
        rig.daemon.send_signal(signal.SIGTERM)
        rig.daemon.wait(timeout=10)
        for nsname in ("host", "host2"):
            wait_until(lambda: "default via" not in ns(
                nsname, "ip", "-6", "route", "show", "default", check=False),
                timeout=15, desc=f"{nsname} default route withdrawn")

        def ula_deprecated(nsname, dev):
            out = ns(nsname, "ip", "-6", "addr", "show", "dev", dev, check=False)
            return (ULA_NET_PREFIX not in out) or ("deprecated" in out)

        wait_until(lambda: ula_deprecated("host", "lan-host"),
                   timeout=15, desc="host ULA deprecated/withdrawn")
        wait_until(lambda: ula_deprecated("host2", "lan2-host"),
                   timeout=15, desc="host2 ULA deprecated/withdrawn")

        print("[ipv6-e2e] PASS: dual-LAN RA relay + ULA extras, per-LAN SLLA, "
              "NTF_PROXY, cross-segment ULA, withdraw",
              flush=True)
        return 0
    except Exception as exc:  # noqa: BLE001 - dump context, then re-raise
        print(f"[ipv6-e2e] FAIL: {exc}", file=sys.stderr, flush=True)
        dump_debug(rig)
        raise
    finally:
        rig.teardown()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: ipv6_relay.py /path/to/jlu-drcom-authd", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
