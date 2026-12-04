#!/usr/bin/env python3
"""
slowdnsd.py - referensi server untuk SlowDNS Tunnel Client (v1, protokol ringan).

Menerima query DNS (UDP 53, opsional TCP) untuk --domain, membongkar frame:
    uplink   : cid(2 BE) + len(2 BE) + data
    downlink : cid(2 BE) + len(2 BE) + data
Data per channel di-relay ke satu upstream TCP (mis. SSH 127.0.0.1:22 atau
proxy lokal). Balasan upstream di-frame dan ditaruh di answer TXT/A/AAAA/NULL/CNAME.

Dependensi: Python 3 stdlib saja. Bind port 53 butuh root: sudo python3 slowdnsd.py ...

Contoh:
    sudo python3 slowdnsd.py \
        --domain tunnel.example.com \
        --upstream 127.0.0.1:22 \
        --listen 0.0.0.0:53 \
        --answer txt \
        --auth alice:rahasia
"""

import argparse
import base64
import socket
import struct
import threading
import time
from collections import deque

# ---------- DNS wire helpers ----------

def parse_name(msg, pos):
    labels = []
    jumped = False
    next_pos = pos
    guard = 0
    while True:
        if pos >= len(msg):
            break
        ln = msg[pos]
        if ln == 0:
            pos += 1
            break
        if (ln & 0xC0) == 0xC0:
            ptr = ((ln & 0x3F) << 8) | msg[pos + 1]
            if not jumped:
                next_pos = pos + 2
            jumped = True
            pos = ptr
            guard += 1
            if guard > 20:
                break
            continue
        labels.append(msg[pos + 1:pos + 1 + ln].decode("ascii", "replace"))
        pos += 1 + ln
    return labels, (next_pos if jumped else pos)


def build_response(query, answers):
    """answers: list of (qtype, rdata_bytes). Question disalin apa adanya."""
    qid = struct.unpack("!H", query[0:2])[0]
    qdcount = struct.unpack("!H", query[4:6])[0]
    pos = 12
    for _ in range(qdcount):
        _, pos = parse_name(query, pos)
        pos += 4
    question = query[12:pos]

    out = bytearray()
    out += struct.pack("!HHHHHH", qid, 0x8180, qdcount, len(answers), 0, 0)
    out += question
    for qtype, rdata in answers:
        out += b"\xc0\x0c"          # pointer ke question name
        out += struct.pack("!HHIH", qtype, 1, 60, len(rdata))
        out += rdata
    return bytes(out)


def txt_rdata(chunk):
    out = bytearray()
    i = 0
    while i < len(chunk):
        n = min(255, len(chunk) - i)
        out += struct.pack("!B", n)
        out += chunk[i:i + n]
        i += n
    return bytes(out)

# ---------- payload decode label ----------

def _b32(s):
    pad = "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s.upper() + pad)

def _hex(s):
    return bytes.fromhex(s)

def _b64url(s):
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)

def decode_data_labels(labels):
    s = "".join(labels)
    if not s:
        return b""
    for fn in (_b32, _hex, _b64url):
        try:
            return fn(s)
        except Exception:
            pass
    return b""

# ---------- session / relay state ----------

class Session(threading.Thread):
    def __init__(self, sid, upstream, auth_ok, log):
        super().__init__(daemon=True)
        self.sid = sid
        self.upstream_host, self.upstream_port = upstream.rsplit(":", 1)
        self.upstream_port = int(self.upstream_port)
        self.auth_ok = auth_ok
        self.log = log
        self.sock = None
        self.buf = deque()
        self.lock = threading.Lock()
        self.alive = True
        self.last_seen = time.time()
        self.last_cid = 0

    def connect(self):
        try:
            s = socket.create_connection((self.upstream_host, self.upstream_port), timeout=10)
            s.settimeout(1.0)
            self.sock = s
            self.log(f"session {self.sid}: upstream {self.upstream_host}:{self.upstream_port} connected")
            self.start()
            return True
        except Exception as e:
            self.log(f"session {self.sid}: upstream gagal: {e}")
            return False

    def run(self):
        s = self.sock
        while self.alive:
            try:
                data = s.recv(1400)
                if not data:
                    break
                self.feed(self.last_cid, data)
            except socket.timeout:
                continue
            except Exception:
                break
        self.alive = False

    def feed(self, cid, data):
        with self.lock:
            self.buf.append((cid, data))

    def take_downlink(self, max_bytes=1200):
        out = bytearray()
        with self.lock:
            while self.buf and len(out) < max_bytes:
                cid, data = self.buf.popleft()
                view = memoryview(data)
                while view:
                    room = max_bytes - len(out) - 4
                    if room <= 0:
                        self.buf.appendleft((cid, bytes(view)))
                        return bytes(out)
                    piece = bytes(view[:room])
                    view = view[room:]
                    out += struct.pack("!HH", cid, len(piece))
                    out += piece
            return bytes(out)

    def send_upstream(self, cid, data):
        if not self.sock:
            return
        self.last_cid = cid
        try:
            self.sock.sendall(data)
            self.last_seen = time.time()
        except Exception:
            self.alive = False

# ---------- server ----------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", required=True, help="zona tunnel, mis. tunnel.example.com")
    ap.add_argument("--upstream", default="127.0.0.1:22", help="host:port tujuan relay (SSH/proxy)")
    ap.add_argument("--listen", default="0.0.0.0:53")
    ap.add_argument("--tcp", default="", help="mis. 0.0.0.0:53 untuk DNS-over-TCP")
    ap.add_argument("--answer", default="txt", choices=["txt", "a", "aaaa", "null", "cname"])
    ap.add_argument("--auth", default="", help="user:pass; kosongkan untuk tanpa cek")
    ap.add_argument("--ttl", type=int, default=30)
    args = ap.parse_args()

    domain_labels = [p.lower() for p in args.domain.strip(".").split(".") if p]
    auth_user, auth_pass = (args.auth.split(":", 1) + [""])[:2] if args.auth else ("", "")
    sessions = {}
    lock = threading.Lock()

    def log(msg):
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def handle_query(data, addr, sock, tcp=False):
        if len(data) < 12:
            return
        flags = struct.unpack("!H", data[2:4])[0]
        if flags & 0x8000:
            return
        qdcount = struct.unpack("!H", data[4:6])[0]
        pos = 12
        labels = []
        for _ in range(qdcount):
            labels, pos = parse_name(data, pos)
            pos += 4
        if not labels or labels[-len(domain_labels):] != domain_labels:
            return

        body = labels[:-len(domain_labels)] if len(labels) > len(domain_labels) else []
        sid = None
        pending_encoded = []
        user_ok = (auth_user == "")
        for lab in body:
            if lab.startswith("c") and lab[1:].isdigit():
                sid = int(lab[1:])
            elif lab.startswith("u"):
                try:
                    if decode_data_labels([lab[1:]]) == auth_user.encode():
                        user_ok = True
                except Exception:
                    pass
            elif lab.startswith("p"):
                try:
                    if decode_data_labels([lab[1:]]) == auth_pass.encode():
                        user_ok = True
                except Exception:
                    pass
            elif lab.startswith("q") and lab[1:].isdigit():
                continue
            else:
                pending_encoded.append(lab)

        if sid is None:
            return

        with lock:
            sess = sessions.get(sid)
            if sess is None:
                if not user_ok:
                    log(f"session {sid}: auth ditolak")
                    return
                sess = Session(sid, args.upstream, user_ok, log)
                if not sess.connect():
                    return
                sessions[sid] = sess
            elif auth_user and not sess.auth_ok and user_ok:
                sess.auth_ok = True
        sess.last_seen = time.time()

        payload = decode_data_labels(pending_encoded)
        if len(payload) >= 4:
            cid = struct.unpack("!H", payload[0:2])[0]
            length = struct.unpack("!H", payload[2:4])[0]
            frame_data = payload[4:4 + length]
            if len(frame_data) == length:
                sess.send_upstream(cid, frame_data)

        down = sess.take_downlink()
        answers = make_answers(down, args.answer)
        resp = build_response(data, answers)
        send_reply(sock, resp, addr, tcp)

    def send_reply(sock, resp, addr, tcp):
        if tcp:
            sock.sendall(struct.pack("!H", len(resp)) + resp)
        else:
            sock.sendto(resp, addr)

    udp_host, udp_port = args.listen.rsplit(":", 1)
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind((udp_host, int(udp_port)))
    log(f"UDP DNS listen {args.listen} | upstream {args.upstream} | answer={args.answer}")

    def udp_loop():
        while True:
            try:
                data, addr = udp_sock.recvfrom(4096)
                handle_query(data, addr, udp_sock, tcp=False)
            except Exception as e:
                log(f"udp error: {e}")

    threading.Thread(target=udp_loop, daemon=True).start()

    if args.tcp:
        th, tp = args.tcp.rsplit(":", 1)
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_sock.bind((th, int(tp)))
        tcp_sock.listen(16)
        log(f"TCP DNS listen {args.tcp}")

        def tcp_loop():
            while True:
                c, addr = tcp_sock.accept()
                threading.Thread(target=tcp_client, args=(c,), daemon=True).start()

        def tcp_client(c):
            try:
                while True:
                    hdr = c.recv(2)
                    if len(hdr) < 2:
                        break
                    ln = struct.unpack("!H", hdr)[0]
                    data = b""
                    while len(data) < ln:
                        chunk = c.recv(ln - len(data))
                        if not chunk:
                            break
                        data += chunk
                    if len(data) == ln:
                        handle_query(data, addr, c, tcp=True)
            except Exception:
                pass
            finally:
                c.close()

        threading.Thread(target=tcp_loop, daemon=True).start()

    try:
        while True:
            time.sleep(30)
            now = time.time()
            with lock:
                stale = [k for k, s in sessions.items() if now - s.last_seen > 300 or not s.alive]
                for k in stale:
                    sessions[k].alive = False
                    sessions.pop(k, None)
    except KeyboardInterrupt:
        log("shutting down")


def make_answers(down, mode):
    answers = []
    if not down:
        return answers
    if mode == "txt":
        for i in range(0, len(down), 240):
            answers.append((16, txt_rdata(down[i:i + 240])))
    elif mode == "a":
        for i in range(0, len(down), 4):
            chunk = down[i:i + 4].ljust(4, b"\x00")
            answers.append((1, chunk))
    elif mode == "aaaa":
        for i in range(0, len(down), 16):
            chunk = down[i:i + 16].ljust(16, b"\x00")
            answers.append((28, chunk))
    elif mode == "null":
        answers.append((10, down[:500]))
    elif mode == "cname":
        hexed = down.hex()
        labels = [hexed[j:j + 60] for j in range(0, len(hexed), 60)] or ["empty"]
        rdata = b"".join(bytes([min(63, len(x))]) + x.encode() for x in labels) + b"\x00"
        answers.append((5, rdata))
    return answers


if __name__ == "__main__":
    main()
