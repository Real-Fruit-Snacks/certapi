#!/usr/bin/env python3
"""Runs every command of a built certapi.exe and checks what it answers.

    python scripts/check-exe.py aot-out/certapi.exe [--online]

The test suite runs certapi as ordinary .NET code. The released certapi.exe is compiled ahead of time
with unused parts of .NET left out (src/ApiTester.Cli/Unused.xml, NoEventPipe.xml), so a mistake there
shows only in the exe itself. Everything runs against servers on this machine, in a temporary folder,
with a workspace of its own; --online adds the few checks that need the internet. Python 3.9+, standard
library only. Exits 1 when a check fails, naming it with what the command printed.
"""
import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

EXE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else sys.exit(__doc__)
ONLINE = "--online" in sys.argv
ROOT = tempfile.mkdtemp(prefix="certapi-check-")
ENV = {k: v for k, v in os.environ.items() if not k.upper().startswith("CERTAPI")}
ENV.update(APPDATA=os.path.join(ROOT, "roaming"), LOCALAPPDATA=os.path.join(ROOT, "local"))
for folder in (ENV["APPDATA"], ENV["LOCALAPPDATA"]):
    os.makedirs(folder)

# certapi 3.3.2 and older ignore %APPDATA%, so the checks would write to this user's own workspace.
os.makedirs(os.path.join(ENV["APPDATA"], "CertApiTester"))
with open(os.path.join(ENV["APPDATA"], "CertApiTester", "state.json"), "w", encoding="utf-8") as f:
    json.dump({"TrustedServerCerts": [{"Host": "check.invalid", "Thumbprint": "0" * 40}]}, f)
if b"check.invalid" not in subprocess.run([EXE, "trust", "list"], capture_output=True, cwd=ROOT, env=ENV).stdout:
    sys.exit(f"{EXE} does not use the workspace in %APPDATA%: these checks would change your own.")

lock = threading.Lock()
failures, passed, skipped, covered, servers = [], [], [], set(), []


def path(name):
    return os.path.join(ROOT, name)


def write(name, text):
    with open(path(name), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return path(name)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def note(command, name, problem):
    with lock:
        covered.add(command)
        (failures if problem else passed).append((name, problem))


def run(args, expect="", code=0, stdin="", files=(), name=None, timeout=60):
    """Runs certapi and checks its exit code, a regular expression its output must match, and that
    each of `files` was written and holds something. Returns stdout."""
    name = name or " ".join(args[:3])
    codes = code if isinstance(code, tuple) else (code,)
    try:
        r = subprocess.run([EXE, *args], input=stdin.encode(), capture_output=True, cwd=ROOT, env=ENV, timeout=timeout)
    except subprocess.TimeoutExpired as ex:
        note(args[0], name, f"no end within {timeout} s\n{ex.stdout}\n{ex.stderr}")
        return ""
    out, err = r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    problem = None
    if r.returncode not in codes:
        problem = f"exit code {r.returncode}, not {code}"
    elif not re.search(expect, out + "\n" + err, re.S):
        problem = f"nothing matches /{expect}/"
    else:
        for f in files:
            if not os.path.isfile(path(f)) or os.path.getsize(path(f)) == 0:
                problem = f"{f} was not written"
    note(args[0], name, problem and f"{problem}\n{out[-1500:]}\n{err[-1500:]}")
    return out


def start(args, port):
    """Starts a certapi server and waits until its port answers."""
    log = open(path(f"{args[0]}-{port}.log"), "wb")
    p = subprocess.Popen([EXE, *args], stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=ROOT, env=ENV)
    servers.append(p)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            note(args[0], f"{args[0]} listens", None)
            return
        except OSError:
            if p.poll() is not None:
                break
            time.sleep(0.1)
    log.flush()
    with open(log.name, "rb") as f:
        note(args[0], f"{args[0]} listens", "no answer on its port\n" + f.read().decode("utf-8", "replace")[-1500:])


def get(url, proxy=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy} if proxy else {}))
    with opener.open(url, timeout=15) as r:
        return r.read().decode("utf-8", "replace")


def check(command, name, action):
    try:
        note(command, name, None if action() else "not the expected answer")
    except Exception as ex:
        note(command, name, repr(ex))


# ---- the site the commands talk to, for what `certapi mock` does not offer ----

BROTLI = bytes.fromhex("1B2700F805E486D7AB3DA7EF1487524A3E294986AA0450714C0D47B1E9AD1478")   # {"packed":"brotli brotli …"}
SCHEMA = {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": None, "subscriptionType": None, "directives": [], "types": [
    {"kind": "OBJECT", "name": "Query", "description": None, "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None,
     "fields": [{"name": "me", "description": None, "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                 "isDeprecated": False, "deprecationReason": None}]},
    {"kind": "SCALAR", "name": "String", "description": None, "fields": None, "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None}]}}}


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def answer(self, body, kind="application/json", **headers):
        data = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/hub"):
            return self.hub()
        if self.path == "/packed":
            return self.answer(BROTLI, Content_Encoding="br")
        if self.path == "/xml":
            return self.answer("<a><b x='1'>text</b><c/></a>", "application/xml")
        if self.path in ("/", "/page"):
            return self.answer("<html><head><title>Check page</title></head><body><a href='/page'>page</a>"
                               "<a href='/orders'>orders</a><script>fetch('/orders')</script></body></html>", "text/html")
        return self.answer({"orders": [{"id": 1, "total": 9.5}], "path": self.path})

    do_HEAD = do_OPTIONS = do_PUT = do_DELETE = do_GET

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path.startswith("/hub/negotiate"):
            return self.answer({"connectionId": "c1", "connectionToken": "t1", "negotiateVersion": 1,
                                "availableTransports": [{"transport": "WebSockets", "transferFormats": ["Text"]}]})
        if self.path == "/graphql":
            return self.answer(SCHEMA if "__schema" in body else {"data": {"me": "ann"}})
        return self.answer({"received": body})

    # A SignalR hub: shakes hands, and answers each invocation with its arguments.
    def hub(self):
        accept = base64.b64encode(hashlib.sha1((self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.wfile.write(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode())
        self.close_connection = True

        def send(record):
            data = (json.dumps(record) + "\x1e").encode()
            self.wfile.write(bytes([0x81, len(data)]) + data)

        while True:
            head = self.rfile.read(2)
            if len(head) < 2 or head[0] & 15 == 8:
                return
            length = head[1] & 127
            if length == 126:
                length = struct.unpack(">H", self.rfile.read(2))[0]
            mask = self.rfile.read(4)
            text = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(length))).decode()
            for record in filter(None, text.split("\x1e")):
                message = json.loads(record)
                if "protocol" in message:
                    send({})
                elif message.get("type") == 1:
                    send({"type": 3, "invocationId": message.get("invocationId"), "result": message["arguments"]})


# An MQTT 3.1.1 broker that sends each subscriber one message.
def broker(listener):
    def serve(s):
        def packet():
            kind = s.recv(1)
            if not kind:
                return None, b""
            length = shift = 0
            while True:
                b = s.recv(1)[0]
                length |= (b & 127) << shift
                shift += 7
                if b < 128:
                    break
            data = b""
            while len(data) < length:
                data += s.recv(length - len(data))
            return kind[0] >> 4, data

        with s:
            while True:
                kind, data = packet()
                if kind == 1:
                    s.sendall(b"\x20\x02\x00\x00")
                elif kind == 8:
                    topic, payload = b"sensors/1", b"21.5"
                    s.sendall(b"\x90\x03" + data[:2] + b"\x00")
                    s.sendall(bytes([0x30, 2 + len(topic) + len(payload), 0, len(topic)]) + topic + payload)
                elif kind in (None, 14):
                    return

    while True:
        try:
            s, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=serve, args=(s,), daemon=True).start()


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass   # a command that ended with its connection still open


site = Server(("127.0.0.1", 0), Site)
threading.Thread(target=site.serve_forever, daemon=True).start()
SITE = f"http://127.0.0.1:{site.server_port}"
mqtt = socket.create_server(("127.0.0.1", 0))
threading.Thread(target=broker, args=(mqtt,), daemon=True).start()

OPENAPI = write("api.json", json.dumps({
    "openapi": "3.0.0", "info": {"title": "Orders", "version": "1"}, "servers": [{"url": SITE}],
    "paths": {"/orders": {"get": {"operationId": "listOrders", "responses": {"200": {"description": "ok", "content": {"application/json": {
        "schema": {"type": "object", "properties": {"orders": {"type": "array", "items": {"type": "object", "properties": {
            "id": {"type": "integer"}, "total": {"type": "number"}}}}}}}}}}}}}}))
# Its document type is there on purpose: reading one is left out of the exe, and the file must still import.
WSDL = write("service.wsdl", f"""<?xml version="1.0"?>
<!DOCTYPE definitions [ <!ELEMENT definitions ANY> ]>
<definitions name="Quote" targetNamespace="urn:q" xmlns:tns="urn:q" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns="http://schemas.xmlsoap.org/wsdl/">
  <message name="In"><part name="symbol" element="tns:GetQuote"/></message>
  <portType name="QuotePort"><operation name="GetQuote"><input message="tns:In"/></operation></portType>
  <binding name="QuoteBinding" type="tns:QuotePort"><soap:binding transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetQuote"><soap:operation soapAction="urn:q/GetQuote"/></operation></binding>
  <service name="QuoteService"><port name="QuoteSoap" binding="tns:QuoteBinding"><soap:address location="{SITE}/soap"/></port></service>
</definitions>""")

# ---- the checks: each function is one sequence, and the sequences run side by side ----


def sending():
    port, secure = free_port(), free_port()
    start(["mock", "--port", str(port), "--quiet"], port)
    start(["mock", "--mtls", "--port", str(secure), "--cert-dir", path("certs"), "--quiet"], secure)
    mock, mtls = f"http://127.0.0.1:{port}", f"https://localhost:{secure}"
    client = ["--cert-file", path("certs/mock-client.pfx"), "--insecure"]
    run(["send", mock + "/ok", "-i"], r"200.*ok")
    run(["send", mtls + "/x", *client, "--json"], r'"status(Code)?":\s*200', name="send over mutual TLS")
    run(["send", mtls + "/x", "--insecure"], r"certificate", code=1, name="send without the certificate a server asks for")
    run(["send", mtls + "/x", *client, "--trace"], r"RequestStart.*Handshake", name="send --trace")
    run(["send", mtls + "/x", *client, "--write-out", "%{http_code} %{time_appconnect}"], r"200 0\.\d*[1-9]", name="send with timings")
    run(["send", SITE + "/packed"], r"brotli brotli", name="send reads a Brotli body")
    run(["send", SITE + "/xml", "--pretty"], r"<b x=\"1\">text</b>", name="send indents XML")
    run(["send", mock + "/x", "--har", "one.har", "-X", "POST", "-d", "a=1"], files=["one.har"], name="send --har")
    run(["curl", "-s", "-X", "PUT", "-d", "a=1", SITE + "/orders"], r"orders")
    run(["batch", "-", "--json", "--stats"], r'"statusCode":200.*"statusCode":200', stdin=f"{mock}/a\n{mock}/b\n")
    run(["bench", mtls + "/ok", *client, "-n", "40", "-c", "4", "--json"], r'"p50')
    run(["connections", mtls + "/ok", *client, "-n", "3", "--json"], r'"opened":\s*1|"connections"')
    run(["sse", mock + "/sse", "--max-events", "2"], r"data|event|tick|\d")
    run(["ws", f"ws://127.0.0.1:{port}/ws", "-m", "hello-ws", "--expect", "1"], r"hello-ws")
    run(["tls", f"localhost:{secure}", "--json"], r"TLS 1\.[23]", code=(0, 1))
    run(["tls", f"localhost:{secure}", "--ja4"], r"ja4s\s+t13", code=(0, 1))
    run(["cors", mock + "/ok", "--origin", "https://app.example"], r"Access-Control|blocked|CORS", code=(0, 1))
    run(["doctor", mtls + "/ok", *client, "--json"], r'"tls|handshake|"name"', code=(0, 1))
    run(["doctor", mock + "/ok", "--html-report", "doctor.html"], files=["doctor.html"], code=(0, 1), name="doctor --html-report")
    run(["audit", mtls + "/ok", *client, "--sarif", "audit.sarif"], r"Security Audit", files=["audit.sarif"])
    run(["fuzz", SITE, "--json", "-q"], r'"results"')
    run(["guard", mock + "/ok", "--once", "--json"], r"[Hh]ealthy")
    run(["token", "--token-url", mock + "/token", "--grant", "client_credentials", "--client-id", "a", "--client-secret", "b", "--json"], r"access_token|[Tt]oken")
    run(["trust", "add", "localhost", "--from-url", mtls + "/", *client[:2]], r"localhost")
    run(["trust", "list", "--json"], r"localhost")
    run(["send", mtls + "/x", *client[:2]], r"", name="send trusts the pinned certificate")
    run(["certs", "--inspect-file", path("certs/mock-client.pfx"), "--json"], r"[Tt]humbprint")

    pipe = f"certapi-check-{os.getpid()}"
    run(["daemon", "start", "--pipe", pipe, "--idle-timeout", "60"])
    run(["daemon", "status", "--pipe", pipe, "--json"], r'"pid"')
    run(["daemon", "stop", "--pipe", pipe])

    port = free_port()
    start(["serve", "--port", str(port), "--upstream", "a=" + SITE, "--upstream", f"m={mtls}", *client], port)
    check("serve", "serve forwards", lambda: "orders" in get(f"http://127.0.0.1:{port}/a/orders"))
    check("serve", "serve sends the certificate", lambda: get(f"http://127.0.0.1:{port}/m/x"))
    port = free_port()
    start(["mitm", "--port", str(port)], port)
    check("mitm", "mitm forwards", lambda: "orders" in get(SITE + "/orders", proxy=f"http://127.0.0.1:{port}"))


def collections():
    suite = ["--workspace", path("suite.json")]
    run(["import", "curl", f"curl {SITE}/orders -H 'X-A: 1'", *suite, "--into", "c"])
    run(["import", "openapi", OPENAPI, *suite, "--into", "o"])
    run(["import", "wsdl", WSDL, *suite, "--into", "w"], name="import wsdl with a document type")
    run(["import", "http", write("one.http", f"### one\nGET {SITE}/orders\n"), *suite, "--into", "h"])
    run(["run", "--all", *suite, "--json", "--junit", "run.xml", "--har", "run.har", "--html-report", "run.html", "--md", "run.md", "--parallel", "3", "--record"],
        r'"passed":\s*true', files=["run.xml", "run.har", "run.html", "run.md"])
    run(["send", SITE + "/orders", *suite, "--diff", "known-good"], r"no differences", name="send --diff known-good")
    run(["run", path("run.har")], r"PASS|200", name="run a HAR file")
    run(["export", "openapi", "-o", "out.json", *suite], files=["out.json"])
    run(["export", "workspace", "-o", "exported.json", *suite], files=["exported.json"])
    run(["export", "sdk", "typescript", "--from-openapi", OPENAPI, "-o", "client.ts"], files=["client.ts"])
    run(["export", "markdown", "-o", "vault", "--index", *suite], files=["vault/certapi/index.md"])
    run(["workspace", "export-dir", "folder", *suite], files=["folder/certapi-workspace.json"])
    run(["workspace", "status", "folder", "--json"], r"[Cc]ollections|requests")
    run(["run", "--all", "--workspace", path("folder"), "--no-record"], r"PASS", name="run a folder workspace")
    run(["cassette", "record", "a.certsnap", "--url", SITE + "/orders", "--url", SITE + "/packed"], files=["a.certsnap"])
    run(["cassette", "replay", "a.certsnap", "--diff", "--fail-on-diff"], r"")
    run(["cassette", "inspect", "a.certsnap", "--json"], r"orders")
    run(["diff-env", "--openapi", OPENAPI, "--left-url", SITE, "--right-url", SITE, "--junit", "drift.xml"], files=["drift.xml"])
    run(["call", OPENAPI, "listOrders"], r"orders")
    port = free_port()
    start(["twin", "--openapi", OPENAPI, "--port", str(port)], port)
    check("twin", "twin answers", lambda: get(f"http://127.0.0.1:{port}/orders"))


def crawling():
    run(["crawl", SITE + "/", "--json"], r"/orders")
    run(["map", SITE + "/", "--openapi", "map.json", "--docs", "map.md", "--json"], r"/orders", files=["map.json", "map.md"])
    run(["graphql", "introspect", SITE + "/graphql", "--sdl"], r"type Query")
    run(["graphql", "query", SITE + "/graphql", "{ me }"], r"ann")
    run(["signalr", SITE + "/hub", "--invoke", 'Echo ["from-hub"]'], r"from-hub")
    run(["mqtt", f"mqtt://127.0.0.1:{mqtt.getsockname()[1]}", "-t", "sensors/#", "--count", "1"], r"21\.5")
    run(["tui", SITE + "/orders", "--once"], r"orders")
    out = run(["browse", SITE + "/page", "--script", "document.title", "--screenshot", "page.png"], r"Check page|Runtime is not installed", code=(0, 1, 2, 3, 4), name="browse", timeout=90)
    if "Check page" not in out:
        skipped.append("browse rendered nothing: this machine has no WebView2 Runtime")


def offline():
    run(["--version"], r"certapi \d+\.\d+\.\d+", name="--version")
    run(["help"], r"Commands:")
    run(["selftest"], r"")
    run(["selftest", "--trace"], r"System\.Net\.Http\s+RequestStart")
    run(["certs", "--json"], r"^\s*\[")
    run(["config", "show"], r"")
    run(["proxy", SITE], r"")
    run(["completion", "powershell"], r"Register-ArgumentCompleter")
    run(["wiki", "search", "certificate"], r"")
    run(["wiki", "export", "-o", "handbook.html"], code=(0, 2), name="wiki export")
    run(["inspect", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbm4iLCJleHAiOjF9.c2ln", "--json"], r"ann")
    events = write("events.jsonl", json.dumps({"timestampUtc": "2026-01-01T00:00:00Z", "processId": 7, "provider": "Schannel", "eventName": "Handshake", "message": "handshake with api.corp", "level": "Info"}) + "\n")
    run(["trace", "--replay-events", events, "--json"], r"api\.corp")
    run(["pki", "init", "--dir", "pki"], files=[])
    run(["pki", "issue", "--dir", "pki", "--cn", "api.local", "--san", "localhost", "--client-auth", "--json"], r"[Ss]erial")
    run(["pki", "list", "--dir", "pki", "--json"], r"api\.local")
    port = free_port()
    start(["pki", "serve", "--dir", "pki", "--port", str(port)], port)
    requests = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "check", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "send_request", "arguments": {"url": SITE + "/orders"}}}]
    run(["mcp", "--allow", "127.0.0.1", "--redact-regex", r"secret-\d+"], r'"id":1.*"tools".*orders', stdin="".join(json.dumps(r) + "\n" for r in requests))
    run(["mcp", "--self-check"], r"", name="mcp --self-check")
    run(["update", "--version", "not-a-version"], r"", code=(1, 2, 3, 4), name="update refuses a bad version")
    if ONLINE:
        run(["update", "--check"], r"\d+\.\d+\.\d+", code=(0, 1))
        run(["send", "https://github.com/robots.txt", "-i"], r"200", name="send to a public site")
        run(["send", "https://cloudflare.com/cdn-cgi/trace", "--http3"], r"http=http/3", name="send --http3")


try:
    began = time.time()
    with ThreadPoolExecutor(4) as pool:
        for job in [pool.submit(f) for f in (sending, collections, crawling, offline)]:
            job.result()
    listed = re.findall(r"^  ([a-z][a-z-]+) ", subprocess.run([EXE, "help"], capture_output=True, env=ENV).stdout.decode().split("Global options")[0], re.M)
    missing = sorted(set(listed) - covered)
    if missing:
        failures.append(("commands with no check here", ", ".join(missing)))
finally:
    for p in servers:
        p.kill()
        p.wait()
    site.shutdown()
    mqtt.close()
    shutil.rmtree(ROOT, ignore_errors=True)

for name, problem in failures:
    print(f"FAILED  {name}: {problem}\n")
for reason in skipped:
    print("not checked: " + reason)
print(f"{len(passed)} checks passed, {len(failures)} failed, over {len(set(listed) & covered)} of {len(listed)} commands in {time.time() - began:.0f} s")
sys.exit(1 if failures else 0)
