#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end test for the Dhcp4 (IPv4 DHCP server) feature.

Requires root + netns; CI runs it under sudo.

Topology (four namespaces; the mock Drcom server keeps the daemon's
auth side alive, but the DHCP service is NOT auth-gated by design):

    netns "up"  [mock drcom server]
      wan-up 10.9.0.1/24 <----veth----> wan-rtr 10.9.0.2/24
                                              (daemon, netns "rtr")
      shared pool 10.42.0.0/24:
      lan1-rtr 10.42.0.1/24 <---veth---> lan1-host   netns "host1"
      lan2-rtr 10.42.0.2/24 <---veth---> lan2-host   netns "host2"

busybox udhcpc is the reference real-world client on host1; host2 uses
the hand-crafted dhcp4_client.py for the edge cases (identity moves,
renewals, releases, NAK paths).

Asserts:
  1. udhcpc leases an address from the shared pool, with a default
     route through the router (reference client interop);
  2. a second client on the second segment leases from the same pool;
  3. the daemon installed per-lease /32 host routes via the right
     segments, and enabled proxy_arp on both serving interfaces;
  4. cross-segment ping works both ways (proxy_arp + /32 routes);
  5. the same device keeps its address across a daemon restart,
     across RELEASE (sticky), and when it moves segments (identity =
     client-id); the /32 route follows the segment it renews on;
  6. a REQUEST for an out-of-pool address is NAKed;
  7. a unicast RENEWING REQUEST extends the lease;
  8. a RELEASE frees the address for the next client.

Run: sudo python3 tests/e2e/dhcp4.py /path/to/jlu-drcom-authd
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
POOL_BASE = "10.42.0."
PORT = 61440
HOST2_MAC = "02:00:00:00:00:0b"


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


def udhcpc_cmd():
    """The reference client, as an argv list (prefix)."""
    if shutil.which("udhcpc"):
        return ["udhcpc"]
    if shutil.which("busybox"):
        return ["busybox", "udhcpc"]
    return None


class Rig:
    """Namespaces, veths, mock server, daemon and client lifecycle."""

    def __init__(self, daemon_path):
        self.daemon_path = daemon_path
        self.mock = None
        self.daemon = None
        self.udhcpc = None
        self.rtr_tcpdump = None
        self.host2_tcpdump = None
        self.rtr_tcpdump_file = None
        self.host2_tcpdump_file = None
        self.tmp = tempfile.mkdtemp(prefix="drcom-dhcp4-e2e-")
        self.daemon_conf = os.path.join(self.tmp, "daemon.conf")
        self.lease_file = os.path.join(self.tmp, "dhcp4.leases")
        self.script = os.path.join(self.tmp, "udhcpc-script.sh")
        self._log = b""

    def start_captures(self):
        """Packet-level evidence for diagnosis (tcpdump optional)."""
        if not shutil.which("tcpdump"):
            print("(tcpdump not available; no capture)", flush=True)
            return
        self.rtr_tcpdump_file = os.path.join(self.tmp, "rtr.tcpdump")
        self.rtr_tcpdump = subprocess.Popen(
            ["ip", "netns", "exec", "rtr", "tcpdump", "-n", "-vv", "-l",
             "-i", "any", "udp", "port", "67", "or", "udp", "port", "68"],
            stdout=open(self.rtr_tcpdump_file, "w"), stderr=subprocess.STDOUT)
        self.host2_tcpdump_file = os.path.join(self.tmp, "host2.tcpdump")
        self.host2_tcpdump = subprocess.Popen(
            ["ip", "netns", "exec", "host2", "tcpdump", "-n", "-vv", "-l",
             "-e", "-i", "lan2-host", "udp", "port", "67", "or", "udp",
             "port", "68"],
            stdout=open(self.host2_tcpdump_file, "w"), stderr=subprocess.STDOUT)

    def setup(self):
        for name in ("up", "rtr", "host1", "host2"):
            run(["ip", "netns", "add", name])
            ns(name, "ip", "link", "set", "lo", "up")

        for a, b in (("wan-up", "wan-rtr"), ("lan1-rtr", "lan1-host"),
                     ("lan2-rtr", "lan2-host")):
            run(["ip", "link", "add", a, "type", "veth", "peer", "name", b])

        run(["ip", "link", "set", "wan-up", "netns", "up"])
        run(["ip", "link", "set", "wan-rtr", "netns", "rtr"])
        run(["ip", "link", "set", "lan1-rtr", "netns", "rtr"])
        run(["ip", "link", "set", "lan1-host", "netns", "host1"])
        run(["ip", "link", "set", "lan2-rtr", "netns", "rtr"])
        run(["ip", "link", "set", "lan2-host", "netns", "host2"])

        for nsname, dev in (("up", "wan-up"), ("rtr", "wan-rtr"),
                            ("rtr", "lan1-rtr"), ("host1", "lan1-host"),
                            ("rtr", "lan2-rtr"), ("host2", "lan2-host")):
            ns(nsname, "ip", "link", "set", "dev", dev, "up")

        # Fixed client MAC on host2 so the hand-crafted client's chaddr
        # (taken from the interface) is deterministic.
        ns("host2", "ip", "link", "set", "dev", "lan2-host",
           "address", HOST2_MAC)

        # Upstream (auth only): the DHCP service itself is not gated on
        # auth, but a running daemon needs a live session.
        ns("up", "ip", "-4", "addr", "add", "10.9.0.1/24", "dev", "wan-up")
        ns("rtr", "ip", "-4", "addr", "add", "10.9.0.2/24", "dev", "wan-rtr")

        # The router: forwarding for cross-segment traffic, one address
        # inside the shared pool per serving interface.
        ns("rtr", "sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
        ns("rtr", "ip", "-4", "addr", "add", "10.42.0.1/24", "dev", "lan1-rtr")
        ns("rtr", "ip", "-4", "addr", "add", "10.42.0.2/24", "dev", "lan2-rtr")

        # Mock Drcom server in "up" so the daemon's auth state stays up.
        self.mock = subprocess.Popen(
            ["ip", "netns", "exec", "up", sys.executable,
             os.path.join(HERE, "mock_server.py"), str(PORT)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, "DRCOM_MOCK_BIND": "0.0.0.0",
                 "DRCOM_MOCK_DEADLINE": "240"})
        time.sleep(1)

        with open(self.daemon_conf, "w") as fp:
            fp.write(f"""[Authentication]
Username = e2euser
Password = e2epass

[Network]
Server = 10.9.0.1
Port = {PORT}
Interface = wan-rtr
MAC = de:ad:be:ef:00:01
Hostname = e2e-host

[Daemon]
KeepAliveSec = 2
RecvTimeoutMs = 2000
LogLevel = debug
Foreground = true

[Dhcp4]
Enabled = true
Interfaces = lan1-rtr, lan2-rtr
Pool = 10.42.0.0/24
LeaseTimeSec = 120
LeaseFile = {self.lease_file}
""")

        # The udhcpc configuration script (busybox may not ship one).
        with open(self.script, "w") as fp:
            fp.write("""#!/bin/sh
case "$1" in
bound|renew)
  ip addr flush dev "$interface" 2>/dev/null
  ip addr add "$ip/${subnet}" dev "$interface"
  ip link set "$interface" up
  ip route replace default via "$router"
  ;;
deconfig)
  ip addr flush dev "$interface"
  ip route del default 2>/dev/null
  ;;
esac
exit 0
""")
        os.chmod(self.script, 0o755)

        self.start_captures()
        self.start_daemon()

    def start_daemon(self):
        self._log = b""
        self.daemon = subprocess.Popen(
            ["ip", "netns", "exec", "rtr", self.daemon_path,
             "-c", self.daemon_conf, "-f"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        wait_until(lambda: b"login successful" in self.daemon_log(),
                   timeout=15, desc="daemon login")

    def daemon_log(self):
        """Accumulated (non-blocking) stdout+stderr of the daemon."""
        import fcntl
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
                self._log += chunk
            fcntl.fcntl(fd, fcntl.F_SETFL, fl)
        except (ValueError, OSError):
            pass
        return self._log

    def stop_daemon(self):
        if self.daemon and self.daemon.poll() is None:
            self.daemon.send_signal(signal.SIGTERM)
            try:
                self.daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.daemon.kill()
                self.daemon.wait(timeout=5)
        self.daemon = None

    def teardown(self):
        procs = (self.daemon, self.mock, self.udhcpc, self.rtr_tcpdump,
                 self.host2_tcpdump)
        for proc in procs:
            if proc and proc.poll() is None:
                proc.terminate()
        for proc in procs:
            if proc:
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for name in ("up", "rtr", "host1", "host2"):
            run(["ip", "netns", "del", name], check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers over the hand-crafted client ----

    def client(self, nsname, iface, *args, timeout=30, check=True):
        """Run dhcp4_client.py inside @p nsname; returns its stdout.

        A NAK exits 1 by design, so NAK-expecting callers pass check=False
        and assert on the output."""
        out = ns(nsname, sys.executable, os.path.join(HERE, "dhcp4_client.py"),
                 iface, *args, timeout=timeout, check=check)
        return out.strip()

    def host1_mac(self):
        out = ns("host1", "cat", "/sys/class/net/lan1-host/address")
        return out.strip().replace(":", "")


def host1_pool_addr():
    out = ns("host1", "ip", "-4", "addr", "show", "dev", "lan1-host", check=False)
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("inet " + POOL_BASE) and "scope global" in line:
            return line.split()[1].split("/")[0]
    return None


def dump_debug(rig):
    """Dump process logs and netns state to stderr for CI diagnosis."""
    try:
        for name, proc in (("mock", rig.mock), ("daemon", rig.daemon)):
            if proc is None:
                continue
            print(f"---- {name} (alive={proc.poll() is None}) ----",
                  file=sys.stderr)
            try:
                import fcntl
                fd = proc.stdout.fileno()
                fl = fcntl.fcntl(fd, fcntl.F_GETFL)
                fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
                sys.stderr.buffer.write(proc.stdout.read() or b"")
                fcntl.fcntl(fd, fcntl.F_SETFL, fl)
            except (BlockingIOError, ValueError, OSError):
                pass
            sys.stderr.flush()
        if rig.daemon is not None:
            print("---- daemon log (accumulated) ----", file=sys.stderr)
            sys.stderr.buffer.write(rig.daemon_log())
            sys.stderr.flush()
        if os.path.exists(rig.lease_file):
            print("---- lease file ----", file=sys.stderr)
            with open(rig.lease_file) as fp:
                sys.stderr.write(fp.read())
            sys.stderr.flush()
        for nsname in ("up", "rtr", "host1", "host2"):
            for cmd in (["ip", "-4", "addr"], ["ip", "route"],
                        ["ip", "neigh"]):
                out = ns(nsname, *cmd, check=False)
                print(f"---- {nsname}: {' '.join(cmd)} ----\n{out}",
                      file=sys.stderr)
        for var in ("net.ipv4.conf.lan1-rtr.proxy_arp",
                    "net.ipv4.conf.lan2-rtr.proxy_arp"):
            out = ns("rtr", "sysctl", var, check=False)
            print(f"---- rtr: {var} = {out.strip()}", file=sys.stderr)
        for fname, label in ((rig.rtr_tcpdump_file, "rtr: any udp 67/68"),
                            (rig.host2_tcpdump_file, "host2: lan2-host udp 67/68")):
            if fname and os.path.exists(fname):
                print(f"---- tcpdump ({label}) ----", file=sys.stderr)
                with open(fname) as fp:
                    sys.stderr.write(fp.read())
                sys.stderr.flush()
    except Exception as exc:  # noqa: BLE001 - best effort diagnostics
        print(f"(debug dump failed: {exc})", file=sys.stderr)


def main(daemon_path):
    if not os.path.exists(daemon_path):
        print(f"daemon not found: {daemon_path}", file=sys.stderr)
        return 1
    if os.geteuid() != 0:
        print("SKIP: dhcp4 e2e needs root + netns (CI runs it under sudo)")
        return 0
    if udhcpc_cmd() is None:
        print("SKIP: udhcpc/busybox not installed (CI installs busybox)")
        return 0

    rig = Rig(daemon_path)
    try:
        rig.setup()
        print("[dhcp4-e2e] topology up, daemon authenticated", flush=True)

        # 1. Reference client: udhcpc leases from the shared pool with a
        #    default route through the router.
        rig.udhcpc = subprocess.Popen(
            ["ip", "netns", "exec", "host1"] + udhcpc_cmd() +
            ["-i", "lan1-host", "-s", rig.script, "-n", "-q", "-t", "10"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = rig.udhcpc.stdout.read().decode("utf-8", "replace")
        rc = rig.udhcpc.wait(timeout=30)
        rig.udhcpc = None
        assert rc == 0, f"udhcpc failed ({rc}):\n{out}"
        ip1 = wait_until(host1_pool_addr, timeout=10, desc="host1 address")
        print(f"[dhcp4-e2e] udhcpc leased {ip1}", flush=True)
        assert ip1 != "10.42.0.1" and ip1 != "10.42.0.2", \
            f"reserved address handed out: {ip1}"
        assert "default via" in ns("host1", "ip", "route"), \
            "udhcpc installed no default route"

        # 2. A second client on the second segment leases from the same pool.
        id2 = HOST2_MAC.replace(":", "")
        out = rig.client("host2", "lan2-host", "lease", "01" + id2)
        ip2 = out.split()[1].split("=")[1]
        print(f"[dhcp4-e2e] host2 leased {ip2}", flush=True)
        ns("host2", "ip", "-4", "addr", "add", f"{ip2}/24", "dev", "lan2-host")
        ns("host2", "ip", "route", "replace", "default", "via", "10.42.0.2")

        # 3. Per-lease /32 host routes via the right segments, and
        #    proxy_arp enabled by the daemon on both serving interfaces.
        wait_until(lambda: "lan1-rtr" in ns(
            "rtr", "ip", "route", "show", ip1, check=False),
            timeout=10, desc="/32 route for host1")
        wait_until(lambda: "lan2-rtr" in ns(
            "rtr", "ip", "route", "show", ip2, check=False),
            timeout=10, desc="/32 route for host2")
        for dev in ("lan1-rtr", "lan2-rtr"):
            v = ns("rtr", "sysctl", "-n", f"net.ipv4.conf.{dev}.proxy_arp").strip()
            assert v == "1", f"proxy_arp not enabled on {dev}: {v}"
        print("[dhcp4-e2e] /32 routes + proxy_arp verified", flush=True)

        # 4. Cross-segment ping both ways (proxy_arp + /32 routes).
        ns("host1", "ping", "-c", "2", "-W", "3", ip2)
        ns("host2", "ping", "-c", "2", "-W", "3", ip1)
        print("[dhcp4-e2e] cross-segment pings OK", flush=True)

        # 5a. Sticky across a daemon restart.
        rig.stop_daemon()
        rig.start_daemon()
        rig.udhcpc = subprocess.Popen(
            ["ip", "netns", "exec", "host1"] + udhcpc_cmd() +
            ["-i", "lan1-host", "-s", rig.script, "-n", "-q", "-t", "10"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        rc = rig.udhcpc.wait(timeout=30)
        out = rig.udhcpc.stdout.read().decode("utf-8", "replace")
        rig.udhcpc = None
        assert rc == 0, f"udhcpc after restart failed:\n{out}"
        ip1b = wait_until(host1_pool_addr, timeout=10, desc="host1 re-lease")
        assert ip1b == ip1, f"restart lost stickiness: {ip1} -> {ip1b}"
        print(f"[dhcp4-e2e] sticky across daemon restart ({ip1})", flush=True)

        # 5b. RELEASE frees the address but remembers it for the client.
        out = rig.client("host2", "lan2-host", "release", "01" + id2, ip2, "10.42.0.2")
        assert out == "SENT", f"release failed: {out}"
        # A different client now gets the freed address (lowest free).
        out = rig.client("host2", "lan2-host", "discover", "010203040506")
        got = out.split()[1].split("=")[1]
        assert got == ip2, f"released address not reused: {got} != {ip2}"
        # The releasing client still gets its own address back.
        out = rig.client("host2", "lan2-host", "discover", "01" + id2)
        got = out.split()[1].split("=")[1]
        assert got == ip2, f"sticky-after-release lost: {got} != {ip2}"
        print(f"[dhcp4-e2e] release freed + remembered {ip2}", flush=True)

        # 5c. The same device moving segments keeps its address: host2's
        #     client claims host1's identity (udhcpc identifies itself by
        #     an 'ether' client-id = 01 + its MAC, so replay exactly
        #     those bytes from the other segment).
        h1 = "01" + rig.host1_mac()
        out = rig.client("host2", "lan2-host", "discover", h1)
        moved = out.split()[1].split("=")[1]
        assert moved == ip1, f"moved device lost its address: {moved} != {ip1}"
        sid = out.split()[2].split("=")[1]
        out = rig.client("host2", "lan2-host", "request", h1, ip1, sid)
        assert out.startswith("ACK"), f"moved device re-REQUEST failed: {out}"
        wait_until(lambda: "lan2-rtr" in ns(
            "rtr", "ip", "route", "show", ip1, check=False),
            timeout=10, desc="/32 route moved to lan2")
        print(f"[dhcp4-e2e] moved device kept {ip1}; /32 route followed",
              flush=True)

        # 6. Out-of-pool REQUEST is NAKed (the client exits 1 by design).
        out = rig.client("host2", "lan2-host", "request", h1,
                         "10.99.0.5", sid, timeout=15, check=False)
        assert out.endswith("NAK"), f"out-of-pool REQUEST not NAKed: {out!r}"
        print("[dhcp4-e2e] out-of-pool REQUEST NAKed", flush=True)

        # 7. Unicast RENEWING REQUEST extends the lease.  (RELEASEd
        #    leases are only remembered — the client must REQUEST again
        #    before it may renew.)
        out = rig.client("host2", "lan2-host", "request", "01" + id2, ip2,
                         "10.42.0.2")
        assert out.startswith("ACK"), f"re-REQUEST after release failed: {out}"
        out = rig.client("host2", "lan2-host", "renew", "01" + id2, ip2,
                         "10.42.0.2")
        assert out.startswith("ACK"), f"unicast renewal failed: {out}"
        print("[dhcp4-e2e] unicast renewal ACKed", flush=True)

        print("[dhcp4-e2e] PASS: shared pool, sticky leases, moves, "
              "NAK, renewal, release, cross-segment",
              flush=True)
        return 0
    except Exception as exc:  # noqa: BLE001 - dump context, then re-raise
        print(f"[dhcp4-e2e] FAIL: {exc}", file=sys.stderr, flush=True)
        dump_debug(rig)
        raise
    finally:
        rig.teardown()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: dhcp4.py /path/to/jlu-drcom-authd", file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
