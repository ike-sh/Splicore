#!/usr/bin/env python3
"""Candidate-only, loopback, credential-bearing export data-plane retest.

Required: --splicore candidate binary and --out unique evidence directory.
Default: all six Splicore server directions, positive CLI export and manually
configured wrong PSK. --lifecycle adds restart, re-export, and real rotation.
Self-contained Python standard-library process fixture.
"""
import argparse
import datetime as dt
import ipaddress
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
def shared_helpers():
    SP, MH, SB = "splicore", "mihomo", "sing-box"
    VERSIONS = {MH: "1.19.34", SB: "1.14.6"}
    LO4, LO6, DOMAIN = "127.0.0.1", "::1", "localhost"
    SOCKS = "fixture-socks"
    PEER_SNELL = "fixture-snell"
    CLI_SECS, READY_SECS, TRIAL_SECS, STOP_SECS = 12, 12, 4, 4
    NEGATIVE_OBSERVE_SECS = TRIAL_SECS
    MATRIX = [
        (MH, 4, SP, 4), (MH, 5, SP, 5), (MH, 6, SP, 6),
        (SB, 4, SP, 4), (SB, 4, SP, 5), (SB, 6, SP, 6),
        (SP, 4, MH, 4), (SP, 5, MH, 5), (SP, 6, MH, 6),
        (SP, 4, SB, 5), (SP, 5, SB, 5), (SP, 6, SB, 6),
    ]
    TARGETS = [("ipv4", LO4), ("ipv6", LO6), ("domain", DOMAIN)]
    TRIALS = [(kind, label, host) for kind in ("tcp", "udp") for label, host in TARGETS]
    ENV = {k: v for k, v in os.environ.items() if k.upper() not in
           {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSLKEYLOGFILE",
            "GEOIP_DOWNLOAD_URL", "GEOSITE_DOWNLOAD_URL"}}
    ENV["NO_PROXY"] = "*"

    def utc():
        return dt.datetime.now(dt.timezone.utc).isoformat()



    def error(exc):
        return {"type": type(exc).__name__, "message": str(exc)}



    def put(path, obj):
        path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return path



    def record(stream, obj):
        stream.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")
        stream.flush()



    def ident(case):
        client, cv, server, sv = case
        return f"{client}-v{cv}--{server}-v{sv}"



    def endpoint(port):
        return {"host": LO4, "port": port}



    def ip_loopback(host):
        return ipaddress.ip_address(host).is_loopback



    def listen(kind, host=LO4, port=0):
        sock = socket.socket(socket.AF_INET6 if host == LO6 else socket.AF_INET,
                             socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
        try:
            if host == LO6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            if os.name == "nt":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            elif kind == "tcp":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
            if kind == "tcp":
                sock.listen(32)
            sock.settimeout(.1)
            return sock
        except BaseException:
            sock.close()
            raise



    def check_rebind(kind, host, port):
        until = time.monotonic() + 2
        while True:
            try:
                with listen(kind, host, port):
                    return {"kind": kind, "host": host, "port": port, "rebound": True}
            except OSError as exc:
                if time.monotonic() >= until:
                    return {"kind": kind, "host": host, "port": port, "rebound": False, "error": error(exc),
                            "errno": exc.errno, "winerror": getattr(exc, "winerror", None)}
                time.sleep(.05)



    def left(deadline):
        n = deadline - time.monotonic()
        if n <= 0:
            raise TimeoutError("trial deadline")
        return n



    def read_exact(s, n, deadline):
        chunks = bytearray()
        while len(chunks) < n:
            s.settimeout(left(deadline))
            b = s.recv(n - len(chunks))
            if not b:
                raise EOFError(f"EOF after {len(chunks)}/{n} requested bytes")
            chunks.extend(b)
        return bytes(chunks)



    def sha(data):
        return hashlib.sha256(data).hexdigest()



    def fingerprint(path):
        with path.open("rb") as f:
            h = hashlib.sha256()
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest()



    def addr(host, port):
        if host == DOMAIN:
            encoded = host.encode("ascii")
            return bytes([3, len(encoded)]) + encoded + struct.pack("!H", port)
        ip = ipaddress.ip_address(host)
        if not ip.is_loopback and not (host == "0.0.0.0" and port == 0):
            raise ValueError(f"not a loopback destination: {host}:{port}")
        return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack("!H", port)



    def decode_addr(atyp, take):
        if atyp in (1, 4):
            host = str(ipaddress.ip_address(take(4 if atyp == 1 else 16)))
        elif atyp == 3:
            host = take(take(1)[0]).decode("ascii")
        else:
            raise ValueError(f"invalid SOCKS ATYP {atyp}")
        return host, struct.unpack("!H", take(2))[0]



    def socks_request(sock, command, host, port, deadline, trace):
        sock.settimeout(left(deadline))
        sock.sendall(b"\x05\x01\x00")
        greeting = read_exact(sock, 2, deadline)
        trace["greeting_hex"] = greeting.hex()
        if greeting != b"\x05\x00":
            raise ValueError("incorrect SOCKS greeting")
        request = b"\x05" + bytes([command, 0]) + addr(host, port)
        trace["socks_request_hex"] = request.hex()
        sock.settimeout(left(deadline))
        sock.sendall(request)
        trace["socks_request_sent"] = True
        hdr = read_exact(sock, 4, deadline)
        trace["socks_reply_hex"] = hdr.hex()
        if hdr[0] != 5 or hdr[2] != 0:
            raise ValueError("incorrect SOCKS reply")
        if hdr[1] != 0:
            raise ConnectionRefusedError(f"SOCKS REP {hdr[1]}")
        return decode_addr(hdr[3], lambda n: read_exact(sock, n, deadline))



    def udp_frame(frame):
        if len(frame) < 4 or frame[:3] != b"\0\0\0":
            raise ValueError("invalid SOCKS UDP header")
        offset = 4
        def take(n):
            nonlocal offset
            segment = frame[offset:offset+n]
            if len(segment) != n:
                raise ValueError("truncated SOCKS UDP response")
            offset += n
            return segment
        host, port = decode_addr(frame[3], take)
        if host != DOMAIN and not ip_loopback(host):
            raise ValueError("non-loopback reported SOCKS UDP destination")
        return (host, port), frame[offset:]



    class Echo:
        """An independent loopback target; an accept counts even with zero payload."""
        def __init__(self, kind, host, request, reply):
            self.kind, self.host, self.request, self.reply = kind, host, request, reply
            self.stop = threading.Event()
            self.sent = threading.Event()
            self.lock = threading.Lock()
            self.events, self.errors, self.sockets, self.threads = [], [], [], []
            try:
                for address in ((LO4, LO6) if host == DOMAIN else (host,)):
                    sock = listen(kind, address, self.port if self.sockets else 0)
                    self.sockets.append(sock)
                    self.port = sock.getsockname()[1]
                self.addresses = [(s.getsockname()[0], self.port) for s in self.sockets]
                for sock in self.sockets:
                    t = threading.Thread(target=self.serve, args=(sock,), daemon=True)
                    t.start()
                    self.threads.append(t)
            except BaseException:
                self.close()
                raise

        def add(self, event):
            with self.lock:
                self.events.append(event)
                if event["event"] == "sent":
                    self.sent.set()

        def serve(self, sock):
            local = sock.getsockname()[0]
            while not self.stop.is_set():
                try:
                    if self.kind == "udp":
                        data, peer = sock.recvfrom(65535)
                        self.add({"event": "datagram", "address": local, "peer": peer[:2],
                                  "bytes": len(data), "sha256": sha(data), "matches_request": data == self.request})
                        if data == self.request:
                            sock.sendto(self.reply, peer)
                            self.add({"event": "sent", "address": local, "sha256": sha(self.reply)})
                        continue
                    conn, peer = sock.accept()
                    self.add({"event": "accept", "address": local, "peer": peer[:2]})
                    with conn:
                        try:
                            got = read_exact(conn, len(self.request), time.monotonic() + TRIAL_SECS)
                            self.add({"event": "received", "address": local, "peer": peer[:2],
                                      "bytes": len(got), "sha256": sha(got), "matches_request": got == self.request})
                            if got == self.request:
                                conn.sendall(self.reply)
                                self.add({"event": "sent", "address": local, "sha256": sha(self.reply)})
                        except (OSError, EOFError) as exc:
                            self.add({"event": "tcp_read_or_write_error", "error": error(exc)})
                except TimeoutError:
                    continue
                except OSError as exc:
                    if not self.stop.is_set():
                        with self.lock:
                            self.errors.append(error(exc))
                    return

        def close(self):
            self.stop.set()
            for sock in self.sockets:
                sock.close()
            for t in self.threads:
                t.join(TRIAL_SECS + .2)
            return not any(t.is_alive() for t in self.threads)



    def bidirectional(wires):
        return any(w["backend_connected"] and w["c2s"] > 0 and w["s2c"] > 0 for w in wires)


    class WireTap:
        """Transparent TCP relay: records real forwarded bytes to the designated Snell server."""
        def __init__(self, server_port):
            self.server_port = server_port
            self.sock = listen("tcp")
            self.port = self.sock.getsockname()[1]
            self.lock, self.stop = threading.Lock(), threading.Event()
            self.progress = threading.Condition(self.lock)
            self.rows, self.connections, self.workers = [], set(), []
            self.thread = threading.Thread(target=self.serve, daemon=True)
            self.thread.start()

        def serve(self):
            while not self.stop.is_set():
                try:
                    conn, peer = self.sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                row = {"client": peer[:2], "backend": [LO4, self.server_port],
                       "c2s": 0, "s2c": 0, "backend_connected": False, "open": True}
                with self.lock:
                    self.rows.append(row)
                    self.connections.add(conn)
                t = threading.Thread(target=self.bridge, args=(conn, row), daemon=True)
                self.workers.append(t)
                t.start()

        def copy(self, source, destination, row, direction):
            try:
                while not self.stop.is_set():
                    try:
                        data = source.recv(32768)
                    except TimeoutError:
                        continue
                    if not data:
                        break
                    destination.sendall(data)
                    with self.progress:
                        row[direction] += len(data)
                        self.progress.notify_all()
            except OSError as exc:
                with self.lock:
                    if not self.stop.is_set():
                        row[direction + "_error"] = error(exc)
            finally:
                with contextlib.suppress(OSError):
                    destination.shutdown(socket.SHUT_WR)

        def bridge(self, client, row):
            server = None
            try:
                server = socket.create_connection((LO4, self.server_port), 1)
                server.settimeout(.15)
                client.settimeout(.15)
                with self.lock:
                    self.connections.add(server)
                    row["backend_connected"] = True
                up = threading.Thread(target=self.copy, args=(client, server, row, "c2s"), daemon=True)
                up.start()
                self.copy(server, client, row, "s2c")
                up.join()
            except OSError as exc:
                with self.lock:
                    row["connect_error"] = error(exc)
            finally:
                client.close()
                if server is not None:
                    server.close()
                with self.lock:
                    self.connections.discard(client)
                    self.connections.discard(server)
                    row["open"] = False

        def cursor(self):
            with self.lock:
                return len(self.rows)

        def after(self, cursor, *, bidirectional_until=None):
            with self.progress:
                while bidirectional_until is not None and not bidirectional(self.rows[cursor:]):
                    remaining = bidirectional_until - time.monotonic()
                    if remaining <= 0 or not self.progress.wait(remaining):
                        break
                return [dict(row) for row in self.rows[cursor:]]

        def close(self):
            self.stop.set()
            self.sock.close()
            self.thread.join(.5)
            with self.lock:
                conns = list(self.connections)
            for conn in conns:
                with contextlib.suppress(OSError):
                    conn.shutdown(socket.SHUT_RDWR)
                conn.close()
            until = time.monotonic() + 2
            for worker in self.workers:
                worker.join(max(0, until - time.monotonic()))
            return not self.thread.is_alive() and not any(t.is_alive() for t in self.workers)



    def app_request(proxy, kind, host, port, req, reply, deadline, trace):
        with socket.create_connection((LO4, proxy), left(deadline)) as control:
            trace["socks_connected"] = True
            if kind == "tcp":
                trace["socks_bind_reported"] = socks_request(control, 1, host, port, deadline, trace)
                control.settimeout(left(deadline))
                control.sendall(req)
                trace["payload_sent"] = True
                received = bytearray()
                while len(received) < len(reply):
                    control.settimeout(left(deadline))
                    piece = control.recv(len(reply) - len(received))
                    if not piece:
                        raise EOFError(f"target response EOF after {len(received)}/{len(reply)}")
                    received.extend(piece)
                    trace["response_bytes"] = len(received)
                    trace["response_sha256"] = sha(received)
                return bytes(received)
            bound_host, bound_port = socks_request(control, 3, "0.0.0.0", 0, deadline, trace)
            trace["socks_bind_reported"] = [bound_host, bound_port]
            if bound_host == "0.0.0.0":
                bound_host = LO4  # SOCKS wildcard reply means the control peer address.
            if not ip_loopback(bound_host) or not bound_port:
                raise ValueError(f"UDP relay is not loopback: {bound_host}:{bound_port}")
            trace["udp_relay"] = [bound_host, bound_port]
            with listen("udp", bound_host) as app:
                frame = b"\0\0\0" + addr(host, port) + req
                trace["udp_target_header_hex"] = frame[:-len(req)].hex()
                app.settimeout(left(deadline))
                app.connect((bound_host, bound_port))
                app.send(frame)
                trace["payload_sent"] = True
                app.settimeout(left(deadline))
                frame = app.recv(65535)
                trace["udp_reply_frame_bytes"] = len(frame)
                source, response = udp_frame(frame)
                trace["udp_reported_source"] = source
                trace["response_bytes"], trace["response_sha256"] = len(response), sha(response)
                if source[1] != port or (host != DOMAIN and source[0] != host):
                    raise ValueError(f"incorrect UDP response source {source!r}")
                return response



    class Process:
        def __init__(self, cmd, name, args):
            self.cmd, self.name = cmd, name
            self.full = [str(cmd.bins[name]), *map(str, args)]
            self.log = cmd.path / "process.log"
            self.proc = None

        def start(self):
            with self.log.open("wb") as log:
                self.proc = subprocess.Popen(self.full, cwd=self.cmd.path, env=ENV,
                                             stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            put(self.cmd.path / "process.json", {"argv": self.full, "pid": self.proc.pid, "started_at": utc()})

        def alive(self):
            return self.proc is not None and self.proc.poll() is None

        def ready(self, pred):
            end = time.monotonic() + READY_SECS
            while time.monotonic() < end:
                if not self.alive():
                    raise ProcessExitedBeforeReady(f"{self.name} exited before ready; see {self.log}",
                                                   None if self.proc is None else self.proc.poll())
                if pred():
                    return
                time.sleep(.05)
            raise TimeoutError(f"{self.name} readiness timed out; see {self.log}")

        def cleanup(self, graceful=None):
            if self.proc is None:
                return {"started": False}
            details = {"started": True, "pid": self.proc.pid, "already_exited": not self.alive()}
            try:
                if self.alive() and graceful:
                    details["graceful_cli_exit"] = graceful()["returncode"]
                    try:
                        self.proc.wait(STOP_SECS)
                    except subprocess.TimeoutExpired:
                        details["graceful_timeout"] = True
            finally:
                if self.alive():
                    details["terminate"] = True
                    with contextlib.suppress(ProcessLookupError):
                        self.proc.terminate()
                    try:
                        self.proc.wait(STOP_SECS)
                    except subprocess.TimeoutExpired:
                        details["kill"] = True
                        with contextlib.suppress(ProcessLookupError):
                            self.proc.kill()
                        self.proc.wait(STOP_SECS)
                details["returncode"] = self.proc.poll()
            put(self.cmd.path / "process-stop.json", details)
            return details



    class Core:
        def __init__(self, commands, working):
            self.commands = commands
            self.config = commands.path / "bootstrap.yaml"
            # The control socket has a short, owner-only path (Linux sockaddr_un limit).
            with setup_track(commands, "private_directory"):
                private = Path(tempfile.mkdtemp(prefix="sp-", dir=working))
            self.private = private
            # Let the release CLI/core create each security-sensitive subdirectory,
            # atomically applying its own restrictive Windows DACL / Linux mode.
            key = private / "key" / "master.key"
            quote = lambda p: json.dumps(p.as_posix(), ensure_ascii=False)
            with setup_track(commands, "bootstrap_write"):
                self.config.write_text(f"schema: 1\nstate_directory: {quote(private / 'state')}\n"
                                       f"key_file: {quote(key)}\napi:\n  unix_socket: {quote(private / 'ctl' / 'core.sock')}\n",
                                       encoding="utf-8")
            self.process = Process(commands, SP, ["run", "--config", self.config])
            with setup_track(commands, "key_init"):
                commands.run(SP, ["key", "init", "--file", key])
            with setup_track(commands, "core_spawn"):
                self.process.start()
            with setup_track(commands, "core_ready"):
                self.process.ready(lambda: self.process.log.is_file() and b"Splicore ready" in self.process.log.read_bytes())
            with setup_track(commands, "core_status"):
                self.cli("status")

        def cli(self, *args, **kwargs):
            return self.commands.run(SP, [*args, "--config", self.config], **kwargs)

        def apply(self, name, doc, *args):
            with setup_track(self.commands, "inbound_write"):
                path = put(self.commands.path / (name + ".json"), doc)
            with setup_track(self.commands, "inbound_plan"):
                plan = self.cli(name, "plan", "--file", path, *args)
            plan_path = self.commands.path / (name + ".plan.json")
            with setup_track(self.commands, "plan_write"):
                plan_path.write_text(plan["stdout"], encoding="utf-8")
            with setup_track(self.commands, "inbound_apply"):
                applied = self.cli(name, "apply", "--file", path, "--plan", plan_path, *args)["stdout"]
            with setup_track(self.commands, "apply_json"):
                return json.loads(applied)

        def server(self, port, version, psk):
            result = self.apply("inbound", {"schema": 1, "name": "Fixture Snell", "account_name": "Synthetic",
                                           "listener": endpoint(port), "display_endpoint": endpoint(port),
                                           "settings": {"version": version}, "psk": psk}, "--protocol", "snell")
            self.cli("inbound", "get", "--id", result["inbound_id"])

        def client(self, relay, version, psk, proxy):
            node = self.apply("node", {"resource": "node", "action": "create", "node": {
                "name": "Fixture Snell", "protocol": {"protocol": "snell", "wire_version": str(version),
                                                       "feature_profile": "base"}, "endpoint": endpoint(relay),
                "transport": {"kind": "tcp"}, "security": {"kind": "none"},
                "options": {"schema_version": 1, "data": {"version": version}}},
                "credential": {"kind": "psk", "value": psk}})["id"]
            outbound = self.apply("outbound", {"resource": "outbound", "action": "create", "outbound": {
                "name": "Fixture Snell native only", "kind": "proxy", "engine": "native", "node_id": node}})["id"]
            self.apply("local-inbound", {"resource": "local-inbound", "action": "create", "local_inbound": {
                "name": "Fixture local SOCKS", "kind": "socks5", "listen": endpoint(proxy),
                "selected_outbound": outbound}})
            self.cli("client", "start")
            self.cli("client", "status")

        def close(self):
            return self.process.cleanup(lambda: self.cli("stop", check=False, timeout=STOP_SECS))



    def peer_config(name, role, local, version, psk, relay=None):
        if name == MH:
            common = {"allow-lan": False, "bind-address": LO4, "mode": "rule", "ipv6": True,
                      "log-level": "debug", "find-process-mode": "off", "geo-auto-update": False,
                      "dns": {"enable": False}, "hosts": {DOMAIN: LO4},
                      "tun": {"enable": False}, "profile": {"store-selected": False, "store-fake-ip": False}}
            if role == "server":
                return dict(common, listeners=[{"name": PEER_SNELL, "type": "snell", "listen": LO4,
                                                "port": str(local), "psk": psk, "version": version, "udp": True}],
                            rules=["MATCH,DIRECT"])
            return dict(common, **{"socks-port": local, "proxies": [{"name": PEER_SNELL, "type": "snell",
                "server": LO4, "port": relay, "psk": psk, "version": version, "udp": True}],
                "rules": [f"MATCH,{PEER_SNELL}", "MATCH,REJECT"]})
        if name != SB:
            raise ValueError(name)
        # hosts server is static and never consults a public resolver.
        common = {"log": {"level": "debug", "timestamp": True},
                  "dns": {"servers": [{"type": "hosts", "tag": "fixture-hosts", "path": [],
                                       "predefined": {DOMAIN: [LO4, LO6]}}], "final": "fixture-hosts"}}
        if role == "server":
            inbound = {"type": "snell", "tag": PEER_SNELL, "listen": LO4, "listen_port": local,
                       "version": version, "psk": psk}
            outbound = {"type": "direct", "tag": "fixture-echo-egress"}
        else:
            inbound = {"type": "socks", "tag": SOCKS, "listen": LO4, "listen_port": local}
            outbound = {"type": "snell", "tag": PEER_SNELL, "server": LO4, "server_port": relay,
                        "version": version, "psk": psk}
        return dict(common, inbounds=[inbound], outbounds=[outbound],
                    route={"final": outbound["tag"], "default_domain_resolver": "fixture-hosts"})



    def wait_tcp(process, port):
        def probe():
            try:
                with socket.create_connection((LO4, port), .12):
                    return True
            except OSError:
                return False
        process.ready(probe)



    def peer_start(cmd, name, role, port, version, psk, relay=None):
        config = put(cmd.path / "peer.json", peer_config(name, role, port, version, psk, relay))
        args = ["-d", cmd.path, "-f", config] if name == MH else ["run", "-c", config]
        check_args = ["-t", *args] if name == MH else ["check", "-c", config]
        cmd.run(name, check_args, label="config-check")
        return Process(cmd, name, args)



    def observe_trial(fixture, tap, cursor, start, auth, reply_matched):
        observe_until = None
        if auth == "wrong":
            time.sleep(max(0, start + NEGATIVE_OBSERVE_SECS - time.monotonic()))
        elif reply_matched:
            # Both the target and the relay record writes after send returns.
            # Share the existing observation window without extending the trial.
            observe_until = min(start + TRIAL_SECS, time.monotonic() + .1)
            fixture.sent.wait(max(0, observe_until - time.monotonic()))
        with fixture.lock:
            events = list(fixture.events)
        return events, tap.after(cursor, bidirectional_until=observe_until)


    def trial(proxy, tap, kind, label, host, case, auth, positive_ok, processes):
        result = {"case": ident(case), "auth": auth, "transport": kind, "address_kind": label,
                  "target_host": host, "started_at": utc(), "trace": {}}
        start = time.monotonic()
        try:
            request = b"splicore-fixture-request/" + kind.encode() + b"/" + secrets.token_hex(16).encode()
            reply = b"splicore-fixture-reply/" + kind.encode() + b"/" + secrets.token_hex(16).encode()
            fixture = Echo(kind, host, request, reply)
        except OSError as exc:
            return dict(result, outcome="NOT_EXECUTED", stage="target_bind", error=error(exc))
        received, defect = None, None
        cursor = tap.cursor()
        try:
            try:
                received = app_request(proxy, kind, host, fixture.port, request, reply,
                                       start + TRIAL_SECS, result["trace"])
            except (EOFError, OSError, ValueError) as exc:
                defect = error(exc)
            events, wires = observe_trial(fixture, tap, cursor, start, auth, received == reply)
            alive = all(p.alive() for p in processes)
            used_wire = any(w["backend_connected"] and w["c2s"] > 0 for w in wires)
            bidi_wire = bidirectional(wires)
            hits = [e for e in events if e["event"] in {"accept", "datagram"}]
            target_request = any(e.get("matches_request") for e in events)
            target_reply = any(e["event"] == "sent" and e["sha256"] == sha(reply) for e in events)
            if auth == "correct":
                passed = received == reply and target_request and target_reply and bidi_wire and alive
                reason = "request/reply and bidirectional selected Snell path" if passed else "data-path assertion failed"
            else:
                response = result["trace"].get("response_bytes", 0) or result["trace"].get("udp_reply_frame_bytes", 0)
                rejection = defect is not None and defect["type"] in {
                    "EOFError", "ConnectionResetError", "ConnectionAbortedError", "ConnectionRefusedError", "TimeoutError"}
                passed = positive_ok and used_wire and not hits and not response and rejection and alive
                reason = ("paired positive passed, wrong PSK travelled selected Snell path, no target ingress/reply"
                          if passed else "negative assertion failed or paired control not positive")
            if not passed:
                result["checks"] = dict(reply_matched=received == reply, target_request=target_request,
                                        target_reply=target_reply, wire_c2s=used_wire,
                                        wire_s2c=any(w["backend_connected"] and w["s2c"] > 0 for w in wires),
                                        wire_bidirectional=bidi_wire)
            result.update(outcome="PASS" if passed else "FAIL", reason=reason, app_error=defect,
                        required_positive_pass=positive_ok if auth == "wrong" else None,
                        target_port=fixture.port, target_addresses=fixture.addresses,
                        request_sha256=sha(request), expected_reply_sha256=sha(reply),
                        target_events=events, target_ingress=len(hits), target_errors=list(fixture.errors),
                        wire=wires, processes_alive=alive,
                        elapsed_ms=round((time.monotonic()-start)*1000))
            return result
        finally:
            result["target_threads_joined"] = fixture.close()
            result["target_rebind"] = [check_rebind(kind, ip, port) for ip, port in fixture.addresses]


    return SimpleNamespace(**locals())


B = shared_helpers()
SP, MH, SB = B.SP, B.MH, B.SB
SERVER_CASES = [c for c in B.MATRIX if c[2] == SP]
REVERSE_CASES = [c for c in B.MATRIX if c[0] == SP]
CORE_COUNTERS = ("upload_bytes", "download_bytes", "sessions_total", "sessions_active")
OPTIONAL_COUNTERS = ("tcp_sessions_total", "tcp_sessions_active", "udp_sessions_total", "udp_sessions_active")
SUMMARY_COUNTERS = ("upload_bytes", "download_bytes", "sessions_total")
SHAPES = {MH: "mihomo-node", SB: "sing-box-outbound"}
STAGES = ("export-correct", "manual-wrong", "restart-correct", "rotation-old", "rotation-new")
REVERSE_STAGES = ("native-correct", "native-wrong")


class SecurityStop(RuntimeError):
    pass


# Diagnostics expose these fixed codes, never stderr text, paths, credentials,
# environment values or exception arguments. See the bounded public projection.
CLI_ERROR_CODES = (
    "invalid", "revision_conflict", "not_found", "duplicate", "not_implemented",
    "unsupported_export", "unsupported_engine_for_protocol", "unsupported_policy_for_engine",
    "unsupported_engine_feature", "port_conflict", "unavailable", "corrupt_state",
    "storage_integrity_unverified",
)
SETUP_STEPS = (
    "case_credentials", "command_directories", "backend_lease", "wire_tap", "core_initialize",
    "private_directory", "bootstrap_write", "key_init", "core_spawn", "core_ready", "core_status",
    "managed_inbound", "inbound_write", "inbound_plan", "plan_write", "inbound_apply",
    "apply_json", "binding_shape", "backend_ready",
)
TRACE_FUNCTIONS = (
    "run_case", "run", "ready", "__init__", "managed", "apply", "cli", "listen", "put", "wait_tcp",
    "start", "close", "cleanup", "publish_process", "graceful", "check_rebind",
)


class CLICommandFailure(RuntimeError):
    def __init__(self, message, returncode, timed_out, cli_code):
        super().__init__(message)
        self.returncode, self.timed_out, self.cli_code = returncode, timed_out, cli_code


class ProcessExitedBeforeReady(RuntimeError):
    def __init__(self, message, returncode):
        super().__init__(message)
        self.returncode = returncode


def cli_domain_code(stderr):
    # The Go CLI prints only a single domain-error code line here; accept no
    # trailing lines, arbitrary paths, or unknown code tokens.
    match = re.fullmatch(r"([a-z_]+): [^\r\n]*", stderr.strip())
    return match[1] if match and match[1] in CLI_ERROR_CODES else None


def diagnostic_exception(exc):
    def frames(error):
        return [{"function": f.name, "line": f.lineno} for f in traceback.extract_tb(error.__traceback__)
                if Path(f.filename).resolve() == Path(__file__).resolve() and f.name in TRACE_FUNCTIONS][-8:]

    chain = []
    seen = set()
    while exc is not None and len(chain) < 4 and id(exc) not in seen:
        seen.add(id(exc))
        row = {"type": type(exc).__name__, "stack": frames(exc)}
        if isinstance(exc, CLICommandFailure):
            row.update(returncode=exc.returncode, timed_out=exc.timed_out, cli_code=exc.cli_code,
                       reason="command_timeout" if exc.timed_out else "command_exit")
        elif isinstance(exc, ProcessExitedBeforeReady):
            row.update(returncode=exc.returncode, reason="process_exited_before_ready")
        elif isinstance(exc, TimeoutError):
            row["reason"] = "timeout"
        elif isinstance(exc, OSError):
            row.update(errno=exc.errno, winerror=getattr(exc, "winerror", None), reason="os_error")
        else:
            row["reason"] = "operation_error"
        chain.append(row)
        exc = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
    return chain


class SetupTrace:
    def __init__(self):
        self.last_completed = self.failed_step = None

    @contextlib.contextmanager
    def track(self, name):
        previous = self.last_completed
        try:
            yield
        except Exception:
            if self.failed_step is None:
                self.failed_step = name
            raise
        else:
            if self.last_completed == previous:
                self.last_completed = name


@contextlib.contextmanager
def open_results(path):
    # Appended diagnostics share the one freshly created private stream. They
    # never open an existing leaf or update stage metadata independently.
    with path.open("x", encoding="utf-8") as raw:
        mode = os.fstat(raw.fileno())
        if (not stat.S_ISREG(mode.st_mode) or mode.st_nlink != 1 or
                getattr(mode, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise RuntimeError("unsafe results stream")
        yield raw


def setup_track(commands, name):
    trace = getattr(commands, "setup_trace", None)
    return trace.track(name) if trace is not None else contextlib.nullcontext()


def sanitize(value, psks):
    for psk in psks:
        value = value.replace(psk, "[REDACTED-SYNTHETIC]")
    return value


def strict_json(text):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate JSON property")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid JSON constant")))


def same(obj, key, wanted):
    got = obj.get(key)
    if type(got) is not type(wanted) or got != wanted:
        raise ValueError(f"unexpected {key} (type or value)")


class Commands:
    """Run in a private scratch directory; retain sanitized evidence separately."""
    def __init__(self, bins, scratch, published, psks=()):
        self.bins, self.path, self.published = bins, scratch, published
        self.psks, self.sequence = psks, 0
        for folder in (scratch, published):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)

    def run(self, binary, args, timeout=B.CLI_SECS, check=True, label=None):
        self.sequence += 1
        name = f"{self.sequence:02d}-{label or '-'.join(args[:2])}.json"
        full = [str(self.bins[binary]), *map(str, args)]
        export = binary == SP and args[:2] == ["inbound", "export"]
        result = {"argv": full, "timeout_seconds": timeout, "started_at": B.utc()}
        stamp = time.monotonic()
        try:
            proc = subprocess.run(full, cwd=self.path, env=B.ENV, timeout=timeout,
                                  stdin=subprocess.DEVNULL, capture_output=True)
            code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            code, stdout, stderr = None, exc.stdout or b"", exc.stderr or b""
            result["timed_out"] = True
        out, err = stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")
        leaked = any(psk in err or (not export and psk in out) for psk in self.psks)
        result.update(returncode=code, elapsed_ms=round((time.monotonic()-stamp)*1000), secret_leak_detected=leaked)
        if export:
            result["stdout"] = "[explicit secret export intentionally omitted]"
            result["stdout_sha256"] = B.sha(stdout)
            result["stdout_bytes"] = len(stdout)
        else:
            result["stdout"] = sanitize(out, self.psks)
        result["stderr"] = sanitize(err, self.psks)
        B.put(self.published / name, result)
        if leaked:
            raise SecurityStop(f"synthetic PSK exposed in ordinary process CLI output: {binary} {args[0]}")
        if check and code != 0:
            raise CLICommandFailure(f"{binary} {args[0]} returned {code}; see {self.published / name}",
                                    code, result.get("timed_out", False), cli_domain_code(err) if binary == SP else None)
        return dict(result, stdout=out, stderr=err)


def publish_process(proc):
    """Only sanitized text is copied from ephemeral process scratch."""
    if proc is None:
        return
    cmd = proc.cmd
    if proc.log.is_file():
        txt = proc.log.read_bytes().decode("utf-8", "replace")
        if proc.name == SP and any(s in txt for s in cmd.psks):
            raise SecurityStop("synthetic PSK exposed in ordinary Splicore process log")
        (cmd.published / "process.log").write_text(sanitize(txt, cmd.psks), encoding="utf-8")
    for name in ("process.json", "process-stop.json"):
        file = cmd.path / name
        if file.is_file():
            (cmd.published / name).write_text(sanitize(file.read_text(encoding="utf-8"), cmd.psks), encoding="utf-8")


class Core(B.Core):
    def launch(self, commands, config):
        self.commands, self.config = commands, config
        self.process = B.Process(commands, SP, ["run", "--config", config])
        self.process.start()
        self.process.ready(lambda: self.process.log.is_file() and b"Splicore ready" in self.process.log.read_bytes())
        self.cli("status")

    def managed(self, bind_port, advertised, version, psk):
        result = self.apply("inbound", {"schema": 1, "name": "Candidate Fixture Snell",
                            "account_name": "Synthetic", "listener": B.endpoint(bind_port),
                            "display_endpoint": B.endpoint(advertised), "settings": {"version": version},
                            "psk": psk}, "--protocol", "snell")
        with setup_track(self.commands, "binding_shape"):
            if len(result["bindings"]) != 1:
                raise ValueError("not a single managed binding")
            self.inbound_id = result["inbound_id"]
            self.binding_id = result["bindings"][0]["binding_id"]

    def stats(self, label):
        view = strict_json(self.cli("inbound", "get", "--id", self.inbound_id, label=label)["stdout"])
        same(view, "health", "healthy")
        same(view["inbound"], "id", self.inbound_id)
        if len(view["bindings"]) != 1:
            raise ValueError("expected a single binding in public inbound projection")
        binding = view["bindings"][0]
        same(binding, "binding_id", self.binding_id)
        same(binding, "enabled", True)
        listener = view["inbound"]["listeners"][0]
        return {"binding_id": self.binding_id, "binding_revision": binding["revision"],
                "listener": listener, "health": view["health"],
                "inbound": counters(view["stats"]), "binding": counters(binding["stats"])}

    def rotate(self, psk):
        snapshot = strict_json(self.cli("inbound", "list", label="rotation-snapshot")["stdout"])
        binding = self.stats("rotation-preflight")
        doc = B.put(self.commands.path / "rotation-private.json", {"action": "rotate", "binding_id": self.binding_id,
                    "revision": snapshot["snapshot_revision"], "resource_revision": binding["binding_revision"],
                    "credential": {"kind": "psk", "value": psk}})
        return strict_json(self.cli("inbound", "binding", "--id", self.inbound_id, "--file", doc)["stdout"])

    def export(self, peer, server_version, exported_port, psk, phase):
        raw = self.cli("inbound", "export", "--id", self.inbound_id, "--binding-id", self.binding_id,
                       "--format", peer, "--client-version", B.VERSIONS[peer], label=phase+"-cli-export")
        value = strict_json(raw["stdout"])
        description = {"format": peer, "client_version": B.VERSIONS[peer], "server_version": server_version,
                       "client_wire_version": 4 if server_version in (4, 5) else 6,
                       "compatibility": ("v4 TCP/UDP client to v5 server; QUIC Proxy Mode unavailable"
                                         if server_version == 5 else "exact"),
                       "content_shape": SHAPES[peer]}
        for key, want in description.items():
            same(value, key, want)
        if set(value) != {*description, "content"} or type(value.get("content")) is not str:
            raise ValueError("unexpected export envelope fields")
        fragment = value["content"]
        node = strict_json(fragment)
        name_key, port_key = ("name", "port") if peer == MH else ("tag", "server_port")
        expected = {name_key: "splicore-" + self.binding_id, "server": B.LO4, port_key: exported_port,
                    "type": "snell", "version": description["client_wire_version"]}
        if peer == MH:
            expected["udp"] = True
        if server_version == 4:
            expected["reuse"] = False
        for key, want in expected.items():
            same(node, key, want)
        if set(node) != {*expected, "psk"}:
            raise ValueError("unexpected exported node fields")
        if type(node.get("psk")) is not str or not hmac.compare_digest(node["psk"], psk):
            raise ValueError("exported PSK did not match the active synthetic binding")
        proof = dict(description=description, verified_fields=expected, psk_matches_binding=True,
                     sha256=B.sha(fragment.encode("utf-8")), fragment_bytes=len(fragment.encode("utf-8")))
        B.put(self.commands.published / (phase + "-export-proof.json"), proof)
        return fragment, node[name_key], proof


def counters(raw):
    data = {}
    for key in (*CORE_COUNTERS, *OPTIONAL_COUNTERS):
        value = raw[key] if key in CORE_COUNTERS else raw.get(key, "0")
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]+", value):
            raise ValueError("invalid stats counter " + key)
        data[key] = int(value)
    return data


def start_client(cmd, peer, local, cv, relay, psk, exported):
    wrapper = B.peer_config(peer, "client", local, cv, psk, relay)
    if exported is not None:
        fragment, node_name, proof = exported
        location = "proxies" if peer == MH else "outbounds"
        marker = "fixture-verbatim-node-placeholder"
        wrapper[location] = [marker]
        if peer == MH:
            wrapper["rules"] = [f"MATCH,{node_name}", "MATCH,REJECT"]
        else:
            wrapper["route"]["final"] = node_name
        config = json.dumps(wrapper, ensure_ascii=False, indent=2)
        token = json.dumps(marker)
        if config.count(token) != 1:
            raise ValueError("unique raw node embedding slot expected")
        config = config.replace(token, fragment, 1) + "\n"
        strict_json(config)
        B.put(cmd.published / "embedded-fragment-proof.json", {"fragment_sha256": proof["sha256"],
              "embedded_unchanged": True, "wrapper_config_sha256": B.sha(config.encode("utf-8")),
              "client_route": wrapper["rules"] if peer == MH else wrapper["route"]["final"]})
    else:
        config = json.dumps(wrapper, ensure_ascii=False, indent=2) + "\n"
    path = cmd.path / "peer-private.json"
    path.write_text(config, encoding="utf-8", newline="\n")
    args = ["-d", cmd.path, "-f", path] if peer == MH else ["run", "-c", path]
    cmd.run(peer, ["-t", *args] if peer == MH else ["check", "-c", path], label="config-check")
    return B.Process(cmd, peer, args)


def delta_check(before, after, rows, good):
    before, after = before["binding"], after["binding"]
    diff = {key: after[key] - before[key] for key in SUMMARY_COUNTERS}
    if not good:
        required = dict.fromkeys(SUMMARY_COUNTERS, 0)
        valid = diff == required
    else:
        passed = [r for r in rows if r["outcome"] == "PASS"]
        needed_upload = sum(e.get("bytes", 0) for r in passed for e in r["target_events"] if e.get("matches_request"))
        needed_download = sum(r["trace"].get("response_bytes", 0) for r in passed)
        required = {"upload_bytes": needed_upload, "download_bytes": needed_download, "sessions_total": len(passed)}
        valid = bool(passed) and all(diff[k] >= required[k] for k in diff)
    return {"counters": diff, "minimum_or_exact_for_negative": required, "pass": valid}


ACTIVE_COUNTERS = ("sessions_active", "tcp_sessions_active", "udp_sessions_active")


def fully_stopped(stop):
    return (stop.get("started") is True and stop.get("already_exited") is False
            and stop.get("graceful_cli_exit") == stop.get("returncode") == 0
            and not any(stop.get(key) for key in ("graceful_timeout", "terminate", "kill")))


def sessions_idle(snapshot):
    return all(snapshot[scope][name] == 0 for scope in ("inbound", "binding") for name in ACTIVE_COUNTERS)


def run_case(case, bins, pub, scratch, raw, lifecycle):
    peer, cv, _, sv = case
    cid = B.ident(case)
    trace, psks = SetupTrace(), []
    core = Core.__new__(Core)
    phases = STAGES if lifecycle else STAGES[:2]
    remaining = {(s, k, l) for s in phases for k, l, _ in B.TRIALS}
    counts = dict.fromkeys(("PASS", "FAIL", "NOT_EXECUTED"), 0)
    ports, control_pass = set(), set()
    all_ok, stopped, tap = True, None, None

    def event(phase, label, **fields):
        row = {"case": cid, "phase": phase, "kind": label, **fields}
        B.record(raw, row)

    def emit(phase, row):
        key = phase, row["transport"], row["address_kind"]
        remaining.remove(key)
        counts[row["outcome"]] += 1
        if row["outcome"] == "PASS" and row["auth"] == "correct":
            control_pass.add(key[1:])
        B.record(raw, dict(row, phase=phase))

    def mini(phase, psk_in, exported, good):
        nonlocal all_ok
        cp = None
        try:
            before = core.stats(phase+"-stats-before")
            ccmd = Commands(bins, scratch / phase, pub / phase, psks)
            with B.listen("tcp") as lease:
                port = lease.getsockname()[1]
                ports.add(("tcp", B.LO4, port))
                cp = start_client(ccmd, peer, port, cv, tap.port, psk_in, exported)
            cp.start()
            B.wait_tcp(cp, port)
            rows = []
            for kind, label, host in B.TRIALS:
                row = B.trial(port, tap, kind, label, host, case, "correct" if good else "wrong",
                              (kind, label) in control_pass, [cp, core.process])
                if row.get("trace", {}).get("udp_relay"):
                    ports.add(("udp", *row["trace"]["udp_relay"]))
                if not row.get("target_threads_joined", False) or not all(p["rebound"] for p in row.get("target_rebind", [])):
                    all_ok = False
                emit(phase, row)
                rows.append(row)
                if not good and row.get("target_ingress", 0):
                    raise SecurityStop(f"{phase}: wrong/old PSK reached {kind}/{label} target")
        finally:
            if cp is not None:
                clean = cp.cleanup()
                event(phase, "peer_cleanup", **clean)
                publish_process(cp)
        after = core.stats(phase+"-stats-after")
        delta = delta_check(before, after, rows, good)
        idle = sessions_idle(before) and sessions_idle(after)
        all_ok &= delta["pass"] and idle
        event(phase, "binding_stats", before=before, after=after, delta=delta, idle=idle)

    def graceful(phase):
        nonlocal all_ok
        try:
            stop = core.close()
        except SecurityStop:
            # A proven safety stop must not be masked by later evidence I/O.
            raise
        except Exception:
            # Inspect for leaks even after another shutdown/evidence failure.
            publish_process(core.process)
            raise
        publish_process(core.process)
        rebind = B.check_rebind("tcp", B.LO4, backend)
        check = fully_stopped(stop) and rebind["rebound"]
        event(phase, "core_cleanup", pass_check=check, process=stop, port_rebind=rebind)
        all_ok &= check
        return check

    def cleanup_failed(step, exc):
        nonlocal all_ok, stopped
        all_ok = False
        event("final", "cleanup_error", step=step, diagnostics=diagnostic_exception(exc))
        if stopped is None:
            # Unexpected cleanup exceptions were fatal before instrumentation.
            # Retain NOT_EXECUTED evidence, but do not start further probes.
            stopped = {"case": cid, "phase": "final", "category": "cleanup_error"}

    stage, step = "setup", "setup"
    try:
        with trace.track("case_credentials"):
            psks = ["Synthetic-Snell-" + secrets.token_hex(18) for _ in range(3)]
            psk, wrong, rotated = psks
        with trace.track("command_directories"):
            cmd = Commands(bins, scratch / "core", pub / "core", psks)
            cmd.setup_trace = trace
        # Keep the existing backend lease lifetime, probe and deadlines.
        with trace.track("backend_lease"), B.listen("tcp") as lease:
            backend = lease.getsockname()[1]
            trace.last_completed = "backend_lease"
            ports.add(("tcp", B.LO4, backend))
            with trace.track("wire_tap"):
                tap = B.WireTap(backend)
                ports.add(("tcp", B.LO4, tap.port))
            with trace.track("core_initialize"):
                Core.__init__(core, cmd, scratch)
        with trace.track("managed_inbound"):
            core.managed(backend, tap.port, sv, psk)
        with trace.track("backend_ready"):
            B.wait_tcp(core.process, backend)
        cmd.setup_trace = None
        event("setup", "setup_complete", step=trace.last_completed)
        stage, step = "export-correct", "export"
        old = core.export(peer, sv, tap.port, psk, stage)
        event(stage, "export", **old[2])
        step = "application"
        mini(stage, psk, old, True)
        stage, step = "manual-wrong", "application"
        mini(stage, wrong, None, False)
        if lifecycle:
            stage, step = "restart-correct", "stop_and_rebind"
            if not graceful(stage):
                raise RuntimeError("original process did not shut down normally and release its TCP listener")
            step = "restore_start"
            restore = Commands(bins, scratch / "core-restored", pub / "core-restored", psks)
            core.launch(restore, core.config)
            event(stage, "checkpoint", step=step)
            step = "restore_listener"
            B.wait_tcp(core.process, backend)
            event(stage, "checkpoint", step=step)
            step = "restore_export"
            current = core.export(peer, sv, tap.port, psk, stage)
            event(stage, "checkpoint", step=step)
            step = "restore_identity"
            if old[0] != current[0]:
                raise ValueError("restored unchanged binding produced different export fragment")
            event(stage, "same_state_restore", same_inbound_id=core.inbound_id, same_binding_id=core.binding_id,
                  same_export_sha256=current[2]["sha256"], same_listener_port=backend)
            step = "application"
            mini(stage, psk, current, True)
            stage, step = "rotation-old", "rotation_apply"
            tx = core.rotate(rotated)
            event(stage, "rotation_committed", transaction=tx)
            step = "application"
            mini(stage, psk, old, False)
            stage, step = "rotation-new", "export"
            new = core.export(peer, sv, tap.port, rotated, stage)
            if new[0] == old[0]:
                raise ValueError("rotation produced an unchanged secret fragment")
            event(stage, "export", **new[2])
            step = "application"
            mini(stage, rotated, new, True)
    except SecurityStop as exc:
        all_ok = False
        stopped = {"case": cid, "phase": stage, "message": sanitize(str(exc), psks)}
        if stage == "setup":
            event(stage, "stage_error", step=trace.failed_step or "setup", last_completed=trace.last_completed,
                  error={"type": type(exc).__name__}, diagnostics=diagnostic_exception(exc))
        event(stage, "security_stop", message=stopped["message"])
    except Exception as exc:
        all_ok = False
        if stage == "setup":
            event(stage, "stage_error", step=trace.failed_step or "setup", last_completed=trace.last_completed,
                  error={"type": type(exc).__name__}, diagnostics=diagnostic_exception(exc))
        else:
            event(stage, "stage_error", step=step,
                  error={"type": type(exc).__name__, "message": sanitize(str(exc), psks)})
    finally:
        try:
            if getattr(core, "process", None) is not None and core.process.alive():
                graceful("final")
            elif getattr(core, "process", None) is not None:
                all_ok = False
                event("final", "core_not_alive_before_shutdown")
                publish_process(core.process)
        except SecurityStop as exc:
            all_ok = False
            stopped = {"case": cid, "phase": "final", "message": sanitize(str(exc), psks)}
            event("final", "security_stop", message=stopped["message"])
        except Exception as exc:
            cleanup_failed("core_cleanup", exc)
        finally:
            if tap is not None:
                try:
                    joined = tap.close()
                    all_ok &= joined
                    event("final", "wire_tap_cleanup", joined=joined)
                    B.put(pub / "wire-all.json", tap.after(0))
                except Exception as exc:
                    cleanup_failed("wire_tap_cleanup", exc)
        try:
            port_rebind = [B.check_rebind(*key) for key in sorted(ports)]
            all_ok &= all(row["rebound"] for row in port_rebind)
            event("final", "port_rebind", checks=port_rebind)
        except Exception as exc:
            cleanup_failed("port_rebind", exc)
    for phase, kind, label in sorted(remaining):
        emit(phase, {"case": cid, "auth": "wrong" if phase in ("manual-wrong", "rotation-old") else "correct",
                     "transport": kind, "address_kind": label, "outcome": "NOT_EXECUTED",
                     "stage": ("cleanup_error" if stopped.get("category") == "cleanup_error" else "security_stop")
                     if stopped else "dependency"})
    return dict(counts, checks_pass=all_ok), stopped


def run_reverse(case, bins, pub, scratch, raw):
    _, cv, peer, sv = case
    cid = B.ident(case)
    psk, wrong = ["Synthetic-Snell-" + secrets.token_hex(18) for _ in range(2)]
    psks = [psk, wrong]
    phases = REVERSE_STAGES
    counts = dict.fromkeys(("PASS", "FAIL", "NOT_EXECUTED"), 0)
    remaining = {(ph, k, l) for ph in phases for k, l, _ in B.TRIALS}
    controls, ports = set(), set()
    good = True
    stopped, server, tap = None, None, None
    phase = "setup"

    def publish(label, **fields):
        B.record(raw, dict(case=cid, phase=phase, kind=label, **fields))

    def submit(ph, row):
        remaining.remove((ph, row["transport"], row["address_kind"]))
        counts[row["outcome"]] += 1
        B.record(raw, dict(row, case=cid, phase=ph))

    try:
        peer_cmd = Commands(bins, scratch / "peer", pub / "peer", psks)
        with B.listen("tcp") as lease:
            backend = lease.getsockname()[1]
            ports.add(("tcp", B.LO4, backend))
            server = B.peer_start(peer_cmd, peer, "server", backend, sv, psk)
        server.start()
        B.wait_tcp(server, backend)
        tap = B.WireTap(backend)
        ports.add(("tcp", B.LO4, tap.port))
        for phase, use in zip(phases, (psk, wrong)):
            is_good = phase == "native-correct"
            cmd = Commands(bins, scratch / phase, pub / phase, psks)
            core = Core.__new__(Core)
            try:
                with B.listen("tcp") as lease:
                    port = lease.getsockname()[1]
                    ports.add(("tcp", B.LO4, port))
                    Core.__init__(core, cmd, scratch)
                core.client(tap.port, cv, use, port)
                B.wait_tcp(core.process, port)
                for kind, label, host in B.TRIALS:
                    row = B.trial(port, tap, kind, label, host, case, "correct" if is_good else "wrong",
                                  (kind, label) in controls, [core.process, server])
                    if row.get("trace", {}).get("udp_relay"):
                        ports.add(("udp", *row["trace"]["udp_relay"]))
                    if not row.get("target_threads_joined", False) or not all(p["rebound"] for p in row.get("target_rebind", [])):
                        good = False
                    submit(phase, row)
                    if is_good and row["outcome"] == "PASS":
                        controls.add((kind, label))
                    if not is_good and row.get("target_ingress", 0):
                        raise SecurityStop(f"{phase}: wrong PSK reached {kind}/{label} target")
            finally:
                if hasattr(core, "process"):
                    clean = core.close()
                    good &= fully_stopped(clean)
                    publish("client_cleanup", **clean)
                    publish_process(core.process)
    except SecurityStop as exc:
        good = False
        stopped = {"case": cid, "phase": phase, "message": sanitize(str(exc), psks)}
        publish("security_stop", message=stopped["message"])
    except Exception as exc:
        good = False
        publish("stage_error", error={"type": type(exc).__name__, "message": sanitize(str(exc), psks)})
    finally:
        phase = "final"
        try:
            if server is not None:
                clean = server.cleanup()
                good &= clean.get("started", False) and not clean.get("already_exited", False)
                publish("peer_cleanup", **clean)
                publish_process(server)
        finally:
            if tap is not None:
                joined = tap.close()
                good &= joined
                publish("wire_tap_cleanup", joined=joined)
                B.put(pub / "wire-all.json", tap.after(0))
        port_rebind = [B.check_rebind(*key) for key in sorted(ports)]
        good &= all(row["rebound"] for row in port_rebind)
        publish("port_rebind", checks=port_rebind)
    for ph, kind, label in sorted(remaining):
        submit(ph, {"auth": "correct" if ph == "native-correct" else "wrong", "transport": kind,
                    "address_kind": label, "outcome": "NOT_EXECUTED",
                    "stage": "security_stop" if stopped else "dependency"})
    return dict(counts, checks_pass=good), stopped


def case_scratch(root, case):
    # Long public case IDs can exhaust Linux's 107-byte Unix socket path.
    # The full matrix index stays unique and stable even with --case filters.
    return root / f"c{B.MATRIX.index(case):02d}"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--splicore", type=Path)
    p.add_argument("--expect-splicore-sha256")
    p.add_argument("--expected-splicore-commit")
    p.add_argument("--mihomo", type=Path)
    p.add_argument("--sing-box", dest="sing_box", type=Path)
    p.add_argument("--out", type=Path)
    p.add_argument("--case", action="append", choices=[B.ident(c) for c in B.MATRIX])
    p.add_argument("--include-reverse", action="store_true", help="also test all native client directions")
    p.add_argument("--lifecycle", action="store_true", help="also perform same-SQLite restart and real binding rotation")
    p.add_argument("--list", action="store_true")
    a = p.parse_args()
    case_set = B.MATRIX if a.include_reverse else SERVER_CASES
    if a.list:
        print(*map(B.ident, case_set), sep="\n")
        return 0
    if not all((a.splicore, a.mihomo, a.sing_box, a.out)) or not a.out.is_absolute():
        p.error("--splicore, --mihomo, --sing-box and an absolute --out are required")
    sysname = platform.system()
    if sysname not in ("Windows", "Linux") or platform.machine().lower() not in ("amd64", "x86_64"):
        p.error("use Windows or Linux amd64")
    wsl = sysname == "Linux" and ("microsoft" in platform.release().lower() or "WSL_DISTRO_NAME" in os.environ)
    environment = "wsl-supplement" if wsl else "windows-native" if sysname == "Windows" else "linux-local"
    sys.path.insert(0, str(ROOT.parent))
    import release as release_tools
    try:
        outfile = release_tools.evidence_output(a.out)
    except RuntimeError:
        p.error("--out must not target a source checkout")
    ext = ".exe" if sysname == "Windows" else ""
    default = ROOT / "bin" / (sysname.lower() + "-amd64")
    bins = {SP: a.splicore.resolve(), MH: (a.mihomo or default / (MH + ext)).resolve(),
            SB: (a.sing_box or default / (SB + ext)).resolve()}
    if a.case and any(name not in {B.ident(c) for c in case_set} for name in a.case):
        p.error("reverse --case requires --include-reverse")
    cases = [c for c in case_set if not a.case or B.ident(c) in a.case]
    outfile.mkdir(mode=0o700, parents=True, exist_ok=False)
    stages = STAGES if a.lifecycle else STAGES[:2]
    stage_plan = {B.ident(c): stages if c[2] == SP else REVERSE_STAGES for c in cases}
    expected = sum(len(v) for v in stage_plan.values()) * len(B.TRIALS)
    plan = {"schema": 1, "registered_at": B.utc(), "candidate_fixture_sha256": B.fingerprint(Path(__file__)),
            "cases": list(map(B.ident, cases)), "case_phases": stage_plan,
            "environment": environment, "official_release_gate": False, "candidate_version_is_explicit": True,
            "expected_binary_sha256": a.expect_splicore_sha256, "expected_commit": a.expected_splicore_commit, "binaries": {k: str(v) for k, v in bins.items()},
            "peer_versions": {k: B.VERSIONS[k] for k in (MH, SB)},
            "attempts_per_cell": 1, "application_retries": 0, "expected_trials": expected,
            "targets": B.TARGETS, "trial_seconds": B.TRIAL_SECS, "stop_seconds": B.STOP_SECS,
            "cli_seconds": B.CLI_SECS, "startup_seconds": B.READY_SECS,
            "no_client_fallback": True, "snell_path": "loopback IPv4 TCP WireTap; no v5 QUIC Initial",
            "stop_condition": "wrong or old PSK reaching target; synthetic PSK leak from ordinary Splicore CLI/logs",
            "published_secrets": False}
    B.put(outfile / "plan.json", plan)
    summary = {"environment": environment, "expected_trials": expected, "cases": {}}
    with tempfile.TemporaryDirectory(prefix="spc-", dir=release_tools.local_paths.temporary(release_tools.ROOT)) as td, open_results(outfile / "results.jsonl") as raw:
        scratch = Path(td).resolve()
        cmd = Commands(bins, scratch / "preflight", outfile / "preflight-commands")
        preflight = {}
        for k, args in ((SP, ["version", "--json"]), (MH, ["-v"]), (SB, ["version"])):
            try:
                r = cmd.run(k, args)
                t = r["stdout"] + r["stderr"]
                digest = B.fingerprint(bins[k])
                if k == SP:
                    ver = strict_json(r["stdout"])
                    match = (isinstance(ver, dict) and ver.get("product") == "Splicore"
                             and ver.get("platform") == sysname.lower() + "/amd64")
                    if a.expected_splicore_commit:
                        match &= (ver.get("commit") == a.expected_splicore_commit and ver.get("dirty") is False)
                    if a.expect_splicore_sha256:
                        match &= hmac.compare_digest(digest, a.expect_splicore_sha256.lower())
                else:
                    match = re.search(r"(?<![0-9.])v?" + re.escape(B.VERSIONS[k]) + r"(?![0-9.])", t) is not None
                preflight[k] = {"match": match, "sha256": digest, "reported": t}
            except Exception as exc:
                preflight[k] = {"match": False, "error": B.error(exc)}
        try:
            ips = sorted({x[4][0] for x in socket.getaddrinfo(B.DOMAIN, 0, type=socket.SOCK_STREAM)})
            localhost = bool(ips) and all(B.ip_loopback(i) for i in ips)
        except OSError:
            ips, localhost = [], False
        B.put(outfile / "preflight.json", {"binaries": preflight, "localhost_ips": ips, "localhost_only": localhost})
        stopped = None
        for c in cases:
            cid = B.ident(c)
            peer = c[0] if c[2] == SP else c[2]
            if stopped or not (localhost and preflight[SP]["match"] and preflight[peer]["match"]):
                count = {"PASS": 0, "FAIL": 0, "NOT_EXECUTED": len(stage_plan[cid])*len(B.TRIALS), "checks_pass": False}
                for phase in stage_plan[cid]:
                    for kind, label, _ in B.TRIALS:
                        B.record(raw, {"case": cid, "phase": phase, "transport": kind, "address_kind": label,
                                       "outcome": "NOT_EXECUTED", "stage": ("cleanup_error" if stopped.get("category") == "cleanup_error"
                                       else "security_stop") if stopped else "preflight"})
            else:
                if c[2] == SP:
                    count, stopped = run_case(c, bins, outfile / cid, case_scratch(scratch, c), raw, a.lifecycle)
                else:
                    count, stopped = run_reverse(c, bins, outfile / cid, case_scratch(scratch, c), raw)
                if stopped:
                    summary["cleanup_stop" if stopped.get("category") == "cleanup_error" else "security_stop"] = stopped
            summary["cases"][cid] = count
            B.put(outfile / "summary.json", summary)
            print(cid, count, flush=True)
    summary["finished_at"] = B.utc()
    summary["total"] = {k: sum(n[k] for n in summary["cases"].values()) for k in ("PASS", "FAIL", "NOT_EXECUTED")}
    summary["passed"] = summary["total"]["PASS"] == expected and all(n["checks_pass"] for n in summary["cases"].values())
    B.put(outfile / "summary.json", summary)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
