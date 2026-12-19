#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import argparse
import csv
import hashlib
import hmac
import ipaddress
import json
import os
import random
import signal
import socket
import struct
import sys
import threading
import time
from pathlib import Path

MAGIC_COOKIE = 0x2112A442
MAGIC_BYTES = b"\x21\x12\xa4\x42"

MSG_BINDING_REQ = 0x0001
MSG_BINDING_RESP = 0x0101
MSG_ALLOC_REQ = 0x0003
MSG_ALLOC_RESP = 0x0103
MSG_ALLOC_ERR = 0x0113
MSG_REFRESH_REQ = 0x0004
MSG_REFRESH_RESP = 0x0104
MSG_REFRESH_ERR = 0x0114
MSG_PERM_REQ = 0x0008
MSG_PERM_RESP = 0x0108
MSG_PERM_ERR = 0x0118
MSG_SEND_IND = 0x0016
MSG_DATA_IND = 0x0017

ATTR_USERNAME = 0x0006
ATTR_MSG_INTEGRITY = 0x0008
ATTR_ERROR_CODE = 0x0009
ATTR_LIFETIME = 0x000D
ATTR_XOR_PEER_ADDR = 0x0012
ATTR_DATA = 0x0013
ATTR_REALM = 0x0014
ATTR_NONCE = 0x0015
ATTR_XOR_RELAYED_ADDR = 0x0016
ATTR_REQ_TRANSPORT = 0x0019
ATTR_XOR_MAPPED_ADDR = 0x0020


def pack_attr(atype: int, value: bytes) -> bytes:
    pad = (4 - (len(value) % 4)) % 4
    return struct.pack("!HH", atype, len(value)) + value + (b"\x00" * pad)


def encode_xor_addr(ip: str, port: int) -> bytes:
    xport = port ^ (MAGIC_COOKIE >> 16)
    raw_ip = socket.inet_aton(ip)
    xip = bytes(a ^ b for a, b in zip(raw_ip, MAGIC_BYTES))
    return struct.pack("!BBH", 0, 1, xport) + xip


def decode_xor_addr(val: bytes) -> tuple[str, int]:
    if len(val) < 8 or val[1] != 1:
        raise ValueError("Unsupported or truncated XOR-ADDRESS")
    _, _, xport = struct.unpack("!BBH", val[:4])
    port = xport ^ (MAGIC_COOKIE >> 16)
    ip_bytes = bytes(a ^ b for a, b in zip(val[4:8], MAGIC_BYTES))
    return socket.inet_ntoa(ip_bytes), port


def build_stun(msg_type: int, tx_id: bytes, attrs: list[tuple[int, bytes]], integrity_key: bytes | None = None) -> bytes:
    body = b"".join(pack_attr(k, v) for k, v in attrs)
    if integrity_key is not None:
        hdr_for_hmac = struct.pack("!HHI", msg_type, len(body) + 24, MAGIC_COOKIE) + tx_id
        digest = hmac.new(integrity_key, hdr_for_hmac + body, hashlib.sha1).digest()
        body += pack_attr(ATTR_MSG_INTEGRITY, digest)
    hdr = struct.pack("!HHI", msg_type, len(body), MAGIC_COOKIE) + tx_id
    return hdr + body


def parse_stun(data: bytes) -> tuple[int, bytes, dict[int, bytes]]:
    if len(data) < 20:
        raise ValueError("STUN packet < 20 bytes")
    msg_type, msg_len, cookie = struct.unpack("!HHI", data[:8])
    if (msg_type & 0xC000) != 0 or cookie != MAGIC_COOKIE or (msg_len % 4) != 0:
        raise ValueError("Invalid STUN header")
    if len(data) < 20 + msg_len:
        raise ValueError("Truncated STUN body")
    tx_id = data[8:20]
    attrs: dict[int, bytes] = {}
    pos = 20
    end = 20 + msg_len
    while pos < end:
        if pos + 4 > end:
            raise ValueError("Truncated TLV header")
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        if pos + alen > end:
            raise ValueError("Truncated TLV value")
        attrs[atype] = data[pos:pos + alen]
        pos += alen + ((4 - (alen % 4)) % 4)
    return msg_type, tx_id, attrs


def parse_error_code(val: bytes) -> int:
    if len(val) < 4:
        return 0
    return (val[2] & 0x07) * 100 + val[3]


def validate_ip_allowed(ip: str, allowed_net: ipaddress.IPv4Network) -> None:
    addr = ipaddress.IPv4Address(ip)
    if addr.is_multicast or addr.is_unspecified or addr.is_global:
        raise ValueError(f"Forbidden target IP (public/multicast/unspecified): {ip}")
    if addr not in allowed_net:
        raise ValueError(f"Target IP {ip} outside allowed CIDR {allowed_net}")


class GlobalBudgetLimiter:
    def __init__(self, max_rate: float = 15.0, total_budget: int = 1000, cleanup_reserve: int = 100, deadline_s: float = 110.0):
        self.min_interval = 1.0 / max_rate
        self.total_budget = total_budget
        self.op_budget = total_budget - cleanup_reserve
        self.start_ts = time.monotonic()
        self.deadline_s = deadline_s
        self.last_send = 0.0
        self.sent_total = 0
        self.lock = threading.Lock()
        self.stop_requested = False

    def acquire(self, is_cleanup: bool = False) -> None:
        with self.lock:
            now = time.monotonic()
            if now - self.start_ts > self.deadline_s:
                raise RuntimeError("Hard deadline exceeded")
            if self.stop_requested and not is_cleanup:
                raise RuntimeError("Stop requested")
            limit = self.total_budget if is_cleanup else self.op_budget
            if self.sent_total >= limit:
                raise RuntimeError("Datagram budget exhausted")
            wait = self.last_send + self.min_interval - now
            if wait > 0:
                time.sleep(wait)
            self.last_send = time.monotonic()
            self.sent_total += 1


class TurnClient:
    def __init__(self, name: str, server_ip: str, server_port: int, user: str, password: str,
                 allowed_net: ipaddress.IPv4Network, limiter: GlobalBudgetLimiter, timeout_s: float = 1.5):
        self.name = name
        self.server_ip = server_ip
        self.server_port = server_port
        self.user = user
        self.password = password
        self.allowed_net = allowed_net
        self.limiter = limiter
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(timeout_s)
        self.realm = ""
        self.nonce = ""
        self.key: bytes | None = None
        self.relay_addr: tuple[str, int] | None = None
        self.mapped_addr: tuple[str, int] | None = None
        self.allocated = False
        self.server_lifetime = 0

    def _send(self, pkt: bytes, is_cleanup: bool = False) -> None:
        validate_ip_allowed(self.server_ip, self.allowed_net)
        self.limiter.acquire(is_cleanup=is_cleanup)
        self.sock.sendto(pkt, (self.server_ip, self.server_port))

    def _txn(self, msg_type: int, attrs: list[tuple[int, bytes]], auth: bool = True, is_cleanup: bool = False) -> tuple[int, dict[int, bytes]]:
        for attempt in range(2):
            tx_id = os.urandom(12)
            req_attrs = list(attrs)
            key = None
            if auth and self.realm and self.nonce:
                req_attrs.extend([
                    (ATTR_USERNAME, self.user.encode()),
                    (ATTR_REALM, self.realm.encode()),
                    (ATTR_NONCE, self.nonce.encode()),
                ])
                key = hashlib.md5(f"{self.user}:{self.realm}:{self.password}".encode()).digest()
                self.key = key
            pkt = build_stun(msg_type, tx_id, req_attrs, integrity_key=key)
            self._send(pkt, is_cleanup=is_cleanup)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                raw, src = self.sock.recvfrom(2048)
                if src != (self.server_ip, self.server_port):
                    continue
                rtype, rtx, rattrs = parse_stun(raw)
                if rtx != tx_id:
                    continue
                if (rtype & 0x0110) == 0x0110:
                    code = parse_error_code(rattrs.get(ATTR_ERROR_CODE, b""))
                    if code in (401, 438) and attempt == 0:
                        self.realm = rattrs.get(ATTR_REALM, self.realm.encode()).decode()
                        self.nonce = rattrs.get(ATTR_NONCE, b"").decode()
                        break
                    return code, rattrs
                return rtype, rattrs
        raise TimeoutError(f"{self.name}: transaction timeout")

    def binding_smoke(self) -> tuple[str, int]:
        rtype, attrs = self._txn(MSG_BINDING_REQ, [], auth=False)
        if rtype != MSG_BINDING_RESP:
            raise RuntimeError(f"Binding failed: {rtype}")
        return decode_xor_addr(attrs[ATTR_XOR_MAPPED_ADDR])

    def allocate(self, lifetime: int = 120) -> tuple[str, int]:
        rtype, attrs = self._txn(MSG_ALLOC_REQ, [
            (ATTR_REQ_TRANSPORT, b"\x11\x00\x00\x00"),
            (ATTR_LIFETIME, struct.pack("!I", lifetime)),
        ], auth=True)
        if rtype != MSG_ALLOC_RESP:
            raise RuntimeError(f"{self.name} Allocate failed: {rtype}")
        self.relay_addr = decode_xor_addr(attrs[ATTR_XOR_RELAYED_ADDR])
        if ATTR_XOR_MAPPED_ADDR in attrs:
            self.mapped_addr = decode_xor_addr(attrs[ATTR_XOR_MAPPED_ADDR])
        validate_ip_allowed(self.relay_addr[0], self.allowed_net)
        self.server_lifetime = struct.unpack("!I", attrs[ATTR_LIFETIME])[0]
        self.allocated = True
        return self.relay_addr

    def create_permission(self, peer: tuple[str, int]) -> None:
        validate_ip_allowed(peer[0], self.allowed_net)
        rtype, _ = self._txn(MSG_PERM_REQ, [(ATTR_XOR_PEER_ADDR, encode_xor_addr(*peer))], auth=True)
        if rtype != MSG_PERM_RESP:
            raise RuntimeError(f"{self.name} CreatePermission failed: {rtype}")

    def send_indication(self, peer: tuple[str, int], payload: bytes) -> None:
        validate_ip_allowed(peer[0], self.allowed_net)
        if len(payload) > 512:
            raise ValueError("Payload > 512 bytes")
        pkt = build_stun(MSG_SEND_IND, os.urandom(12), [
            (ATTR_XOR_PEER_ADDR, encode_xor_addr(*peer)),
            (ATTR_DATA, payload),
        ])
        if len(pkt) > 1200:
            raise ValueError("UDP datagram > 1200 bytes")
        self._send(pkt, is_cleanup=False)

    def refresh(self, lifetime: int) -> bool:
        is_del = lifetime == 0
        try:
            rtype, attrs = self._txn(MSG_REFRESH_REQ, [(ATTR_LIFETIME, struct.pack("!I", lifetime))], auth=True, is_cleanup=is_del)
            if rtype == MSG_REFRESH_RESP:
                if is_del:
                    self.allocated = False
                else:
                    self.server_lifetime = struct.unpack("!I", attrs[ATTR_LIFETIME])[0]
                return True
            if is_del and rtype == 437:
                self.allocated = False
                return True
            return False
        except Exception:
            return False

    def close(self) -> None:
        self.sock.close()


def percentile_nearest_rank(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = max(0, min(len(s) - 1, int(-(-p / 100.0 * len(s) // 1)) - 1))
    return round(s[idx], 3)


def run_profile(args) -> dict:
    allowed_net = ipaddress.IPv4Network(args.allowed_cidr, strict=False)
    server_ip = socket.gethostbyname(args.server)
    validate_ip_allowed(server_ip, allowed_net)

    cycles_target = {"smoke": 2, "p1": 1, "p2": 10, "p3": 3}[args.profile]
    echoes_per_cycle = {"smoke": 3, "p1": 50, "p2": 5, "p3": 5}[args.profile]
    payload_size = args.payload_size

    limiter = GlobalBudgetLimiter(max_rate=args.rate, total_budget=1000, cleanup_reserve=100, deadline_s=110.0)
    stop_event = threading.Event()

    def on_sig(_signum, _frame):
        limiter.stop_requested = True
        stop_event.set()

    signal.signal(signal.SIGINT, on_sig)
    signal.signal(signal.SIGTERM, on_sig)

    rng = random.Random(args.seed)
    metrics = {
        "profile": args.profile,
        "server": f"{server_ip}:{args.port}",
        "cycles_started": 0,
        "cycles_success": 0,
        "cycles_failed": 0,
        "cycles_cancelled": 0,
        "allocated_total": 0,
        "deleted_confirmed": 0,
        "active_peak": 0,
        "cleanup_unconfirmed": 0,
        "echo_sent": 0,
        "echo_verified": 0,
        "echo_timeout": 0,
        "echo_mismatch": 0,
        "echo_duplicate": 0,
        "bytes_sent": 0,
        "bytes_verified": 0,
        "sent_datagrams": 0,
        "latencies_ms": [],
    }

    t_start = time.monotonic()
    for c in range(cycles_target):
        if stop_event.is_set() or (time.monotonic() - t_start) > 60.0:
            metrics["cycles_cancelled"] += (cycles_target - c)
            break
        if args.profile == "p3" and c == 1:
            limiter.stop_requested = True
            stop_event.set()
            metrics["cycles_cancelled"] += (cycles_target - c)
            break

        metrics["cycles_started"] += 1
        a = TurnClient("A", server_ip, args.port, args.user, args.password, allowed_net, limiter)
        b = TurnClient("B", server_ip, args.port, args.user, args.password, allowed_net, limiter)
        responder_stop = threading.Event()

        try:
            if c == 0:
                a.binding_smoke()
            relay_a = a.allocate(120)
            relay_b = b.allocate(120)
            if relay_a == relay_b:
                raise RuntimeError("Relay addresses are identical")
            metrics["allocated_total"] += 2
            metrics["active_peak"] = max(metrics["active_peak"], 2)

            a.create_permission(relay_b)
            b.create_permission(relay_a)

            seen_on_b: set[bytes] = set()

            def b_echo_loop():
                b.sock.settimeout(0.2)
                while not responder_stop.is_set() and not stop_event.is_set():
                    try:
                        raw, src = b.sock.recvfrom(2048)
                        if src != (server_ip, args.port):
                            continue
                        mtype, _, rattrs = parse_stun(raw)
                        if mtype == MSG_DATA_IND and ATTR_DATA in rattrs and ATTR_XOR_PEER_ADDR in rattrs:
                            peer = decode_xor_addr(rattrs[ATTR_XOR_PEER_ADDR])
                            if peer != relay_a:
                                continue
                            data = rattrs[ATTR_DATA]
                            req_hdr = data[:12]
                            if req_hdr not in seen_on_b:
                                seen_on_b.add(req_hdr)
                                b.send_indication(relay_a, data)
                    except socket.timeout:
                        continue
                    except Exception:
                        break

            thr = threading.Thread(target=b_echo_loop, daemon=True)
            thr.start()

            a.sock.settimeout(0.3)
            for seq in range(echoes_per_cycle):
                if stop_event.is_set() or (time.monotonic() - t_start) > 60.0:
                    break
                req_id = rng.getrandbits(32)
                hdr = struct.pack("!III", c, seq, req_id)
                body = rng.randbytes(payload_size - len(hdr))
                payload = hdr + body
                t0 = time.monotonic()
                a.send_indication(relay_b, payload)
                metrics["echo_sent"] += 1
                metrics["bytes_sent"] += len(payload)

                got_valid = False
                wait_until = t0 + 1.5
                while time.monotonic() < wait_until:
                    try:
                        raw, src = a.sock.recvfrom(2048)
                        if src != (server_ip, args.port):
                            continue
                        mtype, _, rattrs = parse_stun(raw)
                        if mtype != MSG_DATA_IND or ATTR_DATA not in rattrs:
                            continue
                        if decode_xor_addr(rattrs[ATTR_XOR_PEER_ADDR]) != relay_a and decode_xor_addr(rattrs[ATTR_XOR_PEER_ADDR]) != relay_b:
                            metrics["echo_mismatch"] += 1
                            continue
                        resp = rattrs[ATTR_DATA]
                        if resp[:12] == hdr and resp == payload:
                            if got_valid:
                                metrics["echo_duplicate"] += 1
                            else:
                                got_valid = True
                                metrics["echo_verified"] += 1
                                metrics["bytes_verified"] += len(resp)
                                metrics["latencies_ms"].append((time.monotonic() - t0) * 1000.0)
                                break
                        else:
                            metrics["echo_mismatch"] += 1
                    except socket.timeout:
                        continue
                if not got_valid:
                    metrics["echo_timeout"] += 1

            responder_stop.set()
            thr.join(timeout=1.0)
            a.sock.settimeout(1.5)
            b.sock.settimeout(1.5)
            a.refresh(60)
            b.refresh(60)
            metrics["cycles_success"] += 1
        except Exception:
            responder_stop.set()
            metrics["cycles_failed"] += 1
        finally:
            responder_stop.set()
            a.sock.settimeout(1.0)
            b.sock.settimeout(1.0)
            for cl in (a, b):
                if cl.allocated:
                    if cl.refresh(0):
                        metrics["deleted_confirmed"] += 1
                    else:
                        metrics["cleanup_unconfirmed"] += 1
                cl.close()

    elapsed = max(0.001, time.monotonic() - t_start)
    metrics["sent_datagrams"] = limiter.sent_total
    metrics["observation_s"] = round(elapsed, 3)
    metrics["udp_rate_pps"] = round(limiter.sent_total / elapsed, 2)
    metrics["goodput_bps"] = round(metrics["bytes_verified"] / elapsed, 2)
    metrics["p50_ms"] = percentile_nearest_rank(metrics["latencies_ms"], 50)
    metrics["p95_ms"] = percentile_nearest_rank(metrics["latencies_ms"], 95)
    metrics["latency_n"] = len(metrics["latencies_ms"])
    return metrics


def main() -> None:
    p = argparse.ArgumentParser(description="RelayLab TURN Echo & Churn CLI")
    p.add_argument("--server", default=os.getenv("TURN_SERVER", "172.28.0.2"))
    p.add_argument("--port", type=int, default=int(os.getenv("TURN_PORT", "3478")))
    p.add_argument("--user", default=os.getenv("TURN_USER", ""))
    p.add_argument("--password", default=os.getenv("TURN_PASS", ""))
    p.add_argument("--allowed-cidr", default=os.getenv("ALLOWED_CIDR", "172.28.0.0/24"))
    p.add_argument("--profile", choices=["smoke", "p1", "p2", "p3"], default="smoke")
    p.add_argument("--payload-size", type=int, default=256)
    p.add_argument("--rate", type=float, default=15.0)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--out-dir", default="reports")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    if args.rate > 20.0 or args.payload_size < 64 or args.payload_size > 512:
        p.error("Limits: rate <= 20 pps, payload-size in 64..512")

    if args.dry_run:
        ip = socket.gethostbyname(args.server)
        validate_ip_allowed(ip, ipaddress.IPv4Network(args.allowed_cidr, strict=False))
        print(json.dumps({"dry_run": "ok", "resolved_ip": ip, "profile": args.profile}))
        return

    if not args.user or not args.password:
        p.error("Provide --user/--password or TURN_USER/TURN_PASS env vars")

    res = run_profile(args)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(res, indent=2), encoding="utf-8")

    csv_fields = [k for k in res.keys() if k != "latencies_ms"]
    with (out / "report.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=csv_fields)
        w.writeheader()
        w.writerow({k: res[k] for k in csv_fields})

    print(json.dumps({k: res[k] for k in csv_fields}, indent=2))


if __name__ == "__main__":
    main()
