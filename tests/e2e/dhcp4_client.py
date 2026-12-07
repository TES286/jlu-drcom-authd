#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Minimal DHCPv4 client used by the dhcp4 e2e rig.

Runs inside a network namespace (invoked via `ip netns exec`).  The
chaddr is always the interface's real MAC so replies addressed to it
are actually delivered; the client identity (option 61) is taken from
the command line as raw hex, which lets the tests simulate "the same
device on another segment" precisely: identity = the bytes another
client was identified by.

Usage:
  dhcp4_client.py IFACE lease ID_HEX            [discover+request, print LEASE]
  dhcp4_client.py IFACE discover ID_HEX [WANT_IP]  [print OFFER]
  dhcp4_client.py IFACE request ID_HEX WANT_IP SID [print ACK/NAK]
  dhcp4_client.py IFACE renew ID_HEX IP SID       [unicast REQUEST, print ACK/NAK]
  dhcp4_client.py IFACE release ID_HEX IP SID     [send RELEASE, print SENT]

Exit status 0 on success (ACK/OFFER/SENT), 1 on NAK/timeout.
"""
import socket
import struct
import sys
import time

MAGIC = b"\x63\x82\x53\x63"
OPT_PAD, OPT_MASK, OPT_REQUESTED_IP, OPT_MSG_TYPE, OPT_SERVER_ID, OPT_PRL, \
    OPT_MAX_MSG, OPT_CLIENT_ID, OPT_END = 0, 1, 50, 53, 54, 55, 57, 61, 255
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = 1, 2, 3, 4, 5, 6, 7


def ip2int(s):
    return struct.unpack("!I", socket.inet_aton(s))[0]


def int2ip(v):
    return socket.inet_ntoa(struct.pack("!I", v))


def mac_bytes(iface):
    with open(f"/sys/class/net/{iface}/address") as fp:
        return bytes.fromhex(fp.read().strip().replace(":", ""))


def encode_opts(pairs):
    out = bytearray()
    for code, data in pairs:
        out.append(code)
        out.append(len(data))
        out += data
    out.append(OPT_END)
    return bytes(out)


def build_msg(xid, chaddr, opts, ciaddr=0, flags=0):
    # flags = 0 (like busybox udhcpc): replies arrive L2-unicast to our
    # chaddr and IP-unicast to yiaddr, which address-less stacks reliably
    # deliver (RFC 2131 4.1 table 3). A broadcast flag would make the
    # server send to 255.255.255.255, which a namespace without any IPv4
    # address yet cannot locally route.
    head = struct.pack("!BBBBIHHIIII", 1, 1, 6, 0, xid, 0, flags,
                       ciaddr, 0, 0, 0)
    head += chaddr  # 16 bytes (MAC + zero padding), already padded
    head += b"\x00" * 64
    head += b"\x00" * 128
    head += MAGIC
    return head + opts


def parse_reply(data):
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    yiaddr = struct.unpack("!I", data[16:20])[0]
    ciaddr = struct.unpack("!I", data[12:16])[0]
    msg_type = None
    server_id = None
    p = 240
    while p + 1 < len(data):
        code = data[p]
        if code == OPT_END:
            break
        if code == OPT_PAD:
            p += 1
            continue
        olen = data[p + 1]
        if p + 2 + olen > len(data):
            break
        body = data[p + 2:p + 2 + olen]
        if code == OPT_MSG_TYPE and olen == 1:
            msg_type = body[0]
        elif code == OPT_SERVER_ID and olen == 4:
            server_id = struct.unpack("!I", body)[0]
        p += 2 + olen
    return {"type": msg_type, "yiaddr": yiaddr, "ciaddr": ciaddr,
            "sid": server_id}


class Client:
    """A DHCP client with a UDP :68 send socket and an AF_PACKET raw
    receive socket.  The raw path is how real clients (udhcpc, dhclient)
    see replies addressed to an address the host has not configured
    yet — a plain UDP socket cannot receive IP-unicast OFFERs to yiaddr
    while the host has no IPv4 address, nor broadcast replies (the
    namespace cannot route 255.255.255.255 locally)."""

    def __init__(self, iface):
        self.iface = iface
        self.chaddr = mac_bytes(iface) + b"\x00" * 10
        self.mac = self.chaddr[:6]

        # Send path: proper source port 68 (0.0.0.0 until configured).
        # SO_BINDTODEVICE scopes the route lookup to the interface —
        # without it a namespace with no IPv4 address has no route for
        # even the limited broadcast ("Network is unreachable").
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, 25,  # SO_BINDTODEVICE
                                 iface.encode() + b"\x00")
        except OSError:
            pass
        self.sock.bind(("", 68))

        # Receive path: every IPv4 frame on the interface.
        self.rx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                socket.htons(0x0800))
        self.rx.bind((iface, 0))
        self.rx.settimeout(6)
        self.xid = int(time.time()) & 0x7fffffff

    def _dhcp_from_frame(self, frame):
        """Extract the DHCP payload from an Ethernet frame, or None."""
        if len(frame) < 14 + 20 + 8 or frame[12:14] != b"\x08\x00":
            return None
        dst_mac = frame[:6]
        if dst_mac != b"\xff" * 6 and dst_mac != self.mac:
            return None
        ip_hdr = frame[14:34]
        if (ip_hdr[0] >> 4) != 4 or ip_hdr[9] != 17:
            return None
        ihl = (ip_hdr[0] & 0x0f) * 4
        udp = frame[14 + ihl:14 + ihl + 8]
        if len(udp) < 8 or udp[0:2] != b"\x00\x43":
            return None  # not from the server port
        sport, dport, ulen = struct.unpack("!HHH", udp[:6])
        if dport != 68:
            return None
        return frame[14 + ihl + 8:14 + ihl + ulen]

    def transact(self, msg, unicast_to=None):
        dst = unicast_to if unicast_to else ("255.255.255.255", 67)
        for _ in range(3):
            self.sock.sendto(msg, dst)
            deadline = time.time() + 3
            while time.time() < deadline:
                try:
                    frame, _from = self.rx.recvfrom(2048)
                except socket.timeout:
                    break
                data = self._dhcp_from_frame(frame)
                if not data:
                    continue
                print(f"recv {len(data)}B: {data[:64].hex()}",
                      file=sys.stderr, flush=True)
                reply = parse_reply(data)
                if not reply or reply["type"] is None:
                    continue
                return reply
        return None


def std_opts(client_id):
    opts = [(OPT_MSG_TYPE, bytes([DISCOVER])),
            (OPT_CLIENT_ID, client_id),
            (OPT_PRL, bytes([OPT_MASK, 3, 6, 15, 28, 58, 59])),
            (OPT_MAX_MSG, struct.pack("!H", 576))]
    return opts


def main():
    if len(sys.argv) < 4:
        print(__doc__, file=sys.stderr)
        return 2
    iface, cmd, id_hex = sys.argv[1], sys.argv[2], sys.argv[3]
    client_id = bytes.fromhex(id_hex)
    c = Client(iface)

    if cmd == "lease":
        msg = build_msg(c.xid, c.chaddr,
                        encode_opts(std_opts(client_id)))
        r = c.transact(msg)
        if not r or r["type"] != OFFER:
            print("no offer", file=sys.stderr)
            return 1
        opts = std_opts(client_id)[:]
        opts[0] = (OPT_MSG_TYPE, bytes([REQUEST]))
        opts.append((OPT_REQUESTED_IP, struct.pack("!I", r["yiaddr"])))
        opts.append((OPT_SERVER_ID, struct.pack("!I", r["sid"] or 0)))
        msg = build_msg(c.xid, c.chaddr, encode_opts(opts))
        r2 = c.transact(msg)
        if not r2 or r2["type"] != ACK:
            print("no ack", file=sys.stderr)
            return 1
        print(f"LEASE ip={int2ip(r2['yiaddr'])} sid={int2ip(r2['sid'] or 0)}")
        return 0

    if cmd == "discover":
        want = ip2int(sys.argv[4]) if len(sys.argv) > 4 else 0
        opts = std_opts(client_id)
        if want:
            opts.append((OPT_REQUESTED_IP, struct.pack("!I", want)))
        r = c.transact(build_msg(c.xid, c.chaddr, encode_opts(opts)))
        if not r or r["type"] != OFFER:
            print("no offer", file=sys.stderr)
            return 1
        print(f"OFFER ip={int2ip(r['yiaddr'])} sid={int2ip(r['sid'] or 0)}")
        return 0

    if cmd == "request":
        want = ip2int(sys.argv[4])
        sid = ip2int(sys.argv[5])
        opts = std_opts(client_id)
        opts[0] = (OPT_MSG_TYPE, bytes([REQUEST]))
        opts.append((OPT_REQUESTED_IP, struct.pack("!I", want)))
        opts.append((OPT_SERVER_ID, struct.pack("!I", sid)))
        r = c.transact(build_msg(c.xid, c.chaddr, encode_opts(opts)))
        if r and r["type"] == NAK:
            print("NAK")
            return 1
        if not r or r["type"] != ACK:
            print("no ack", file=sys.stderr)
            return 1
        print(f"ACK ip={int2ip(r['yiaddr'])}")
        return 0

    if cmd == "renew":
        have = ip2int(sys.argv[4])
        sid = ip2int(sys.argv[5])
        opts = std_opts(client_id)
        opts[0] = (OPT_MSG_TYPE, bytes([REQUEST]))
        msg = build_msg(c.xid, c.chaddr, encode_opts(opts), ciaddr=have,
                        flags=0)
        r = c.transact(msg, unicast_to=(int2ip(sid), 67))
        if r and r["type"] == NAK:
            print("NAK")
            return 1
        if not r or r["type"] != ACK:
            print("no ack", file=sys.stderr)
            return 1
        print(f"ACK ip={int2ip(have)}")
        return 0

    if cmd == "release":
        have = ip2int(sys.argv[4])
        sid = ip2int(sys.argv[5])
        opts = std_opts(client_id)
        opts[0] = (OPT_MSG_TYPE, bytes([RELEASE]))
        msg = build_msg(c.xid, c.chaddr, encode_opts(opts), ciaddr=have,
                        flags=0)
        c.sock.sendto(msg, (int2ip(sid), 67))
        print("SENT")
        return 0

    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
