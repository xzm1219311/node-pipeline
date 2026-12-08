#!/usr/bin/env python3
"""Node pipeline: fetch -> parse -> dedupe -> prefilter/verify -> classify -> publish.

Modes (env):
  MODE=prefilter  stage 1: TCP connect prefilter only (UDP protocols deferred)
  MODE=verify     stage 2+: mihomo real-forwarding delay test
  ENABLE_CHAINS=1 stage 3: category 3 gets dialer-proxy front group
Runs on a long-lived overseas host (Enzonic free server, US node);
latency and liveness are measured from that host. China-direct
reachability is NOT verified (stated honestly in meta.json and the
status page).
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import traceback
import urllib.request
import urllib.error
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, parse_qs, quote, unquote

import yaml

MODE = os.environ.get("MODE", "prefilter")
ENABLE_CHAINS = os.environ.get("ENABLE_CHAINS", "0") == "1"
MIHOMO_BIN = os.environ.get("MIHOMO_BIN", "")
DEADLINE = time.time() + int(os.environ.get("DEADLINE_MIN", "75")) * 60
TEST_URL = "http://www.gstatic.com/generate_204"
MAX_CANDIDATES = 6000
MAX_VERIFY = 2500
TCP_TYPES = {"ss", "vmess", "vless", "trojan", "socks5", "http", "anytls"}
UDP_TYPES = {"hysteria2", "tuic", "wireguard"}
SUPPORTED = TCP_TYPES | UDP_TYPES
LOG = []


def log(msg):
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    LOG.append(line)
    print(line, flush=True)


def time_left():
    return DEADLINE - time.time()


# ---------------------------------------------------------------- fetch/parse

def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) node-pipeline/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    return data.decode("utf-8", errors="replace")


def maybe_b64(text):
    """If the whole blob looks like base64 of URI text, decode it."""
    t = re.sub(r"\s+", "", text)
    if len(t) > 40 and re.fullmatch(r"[A-Za-z0-9+/=]+", t):
        try:
            dec = base64.b64decode(t + "=" * (-len(t) % 4)).decode("utf-8", "replace")
            if "://" in dec:
                return dec
        except Exception:
            pass
    return text


def b64d(s):
    s = re.sub(r"\s+", "", s)
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "replace")


def b64e(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def q1(qs, key, default=None):
    v = qs.get(key)
    return v[0] if v else default


def truthy(v):
    return str(v).lower() in ("1", "true", "yes")


# ------------------------------------------------------------- URI parsers

def parse_ss(line):
    body = line[5:]
    name = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        name = unquote(frag)
    plugin = None
    if "?" in body:
        body, qs = body.split("?", 1)
        plugin = q1(parse_qs(qs), "plugin")
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        try:
            userinfo = b64d(userinfo)
        except Exception:
            userinfo = unquote(userinfo)
    else:
        whole = b64d(body)
        userinfo, hostport = whole.rsplit("@", 1)
    method, password = userinfo.split(":", 1)
    server, port = hostport.rsplit(":", 1)
    node = {"name": name or f"ss-{server}", "type": "ss", "server": server,
            "port": int(port), "cipher": method, "password": password}
    if plugin:
        apply_ss_plugin(node, plugin)
    return node


def apply_ss_plugin(node, plugin):
    parts = plugin.split(";")
    kind = parts[0]
    opts = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            opts[k.strip()] = v.strip()
    if kind == "obfs-local":
        node["plugin"] = "obfs"
        node["plugin-opts"] = {"mode": opts.get("obfs", "tls"),
                               "host": opts.get("obfs-host", "")}
    elif kind == "v2ray-plugin":
        node["plugin"] = "v2ray-plugin"
        po = {"mode": opts.get("mode", "websocket"),
              "tls": truthy(opts.get("tls", "false")),
              "host": opts.get("host", ""), "path": opts.get("path", "/")}
        node["plugin-opts"] = po


def parse_vmess(line):
    data = json.loads(b64d(line[8:]))
    node = {"name": data.get("ps") or f"vmess-{data.get('add')}",
            "type": "vmess", "server": data["add"],
            "port": int(data["port"]), "uuid": data["id"],
            "alterId": int(data.get("aid") or 0), "cipher": "auto"}
    net = data.get("net") or "tcp"
    node["network"] = net
    if str(data.get("tls") or "") == "tls":
        node["tls"] = True
    sni = data.get("sni") or data.get("host")
    if sni:
        node["servername"] = sni
    if net == "ws":
        node["ws-opts"] = {"path": data.get("path") or "/",
                           "headers": {"Host": data.get("host") or ""}}
    elif net == "grpc":
        node["grpc-opts"] = {"grpc-service-name": data.get("path") or ""}
    return node


def parse_vless(line):
    u = urlparse(line)
    qs = parse_qs(u.query)
    node = {"name": unquote(u.fragment) or f"vless-{u.hostname}",
            "type": "vless", "server": u.hostname, "port": u.port,
            "uuid": unquote(u.username or "")}
    net = q1(qs, "type", "tcp")
    node["network"] = net
    sec = q1(qs, "security", "")
    if sec in ("tls", "reality"):
        node["tls"] = True
    sni = q1(qs, "sni")
    if sni:
        node["servername"] = sni
    flow = q1(qs, "flow")
    if flow:
        node["flow"] = flow
    fp = q1(qs, "fp")
    if fp:
        node["client-fingerprint"] = fp
    if sec == "reality":
        ro = {}
        if q1(qs, "pbk"):
            ro["public-key"] = q1(qs, "pbk")
        if q1(qs, "sid"):
            ro["short-id"] = q1(qs, "sid")
        node["reality-opts"] = ro
    if net == "ws":
        node["ws-opts"] = {"path": q1(qs, "path", "/"),
                           "headers": {"Host": q1(qs, "host", "")}}
    elif net == "grpc":
        node["grpc-opts"] = {"grpc-service-name": q1(qs, "serviceName", "")}
    return node


def parse_trojan(line):
    u = urlparse(line)
    qs = parse_qs(u.query)
    node = {"name": unquote(u.fragment) or f"trojan-{u.hostname}",
            "type": "trojan", "server": u.hostname, "port": u.port,
            "password": unquote(u.username or "")}
    sni = q1(qs, "sni") or q1(qs, "peer")
    if sni:
        node["sni"] = sni
    net = q1(qs, "type")
    if net and net != "tcp":
        node["network"] = net
        if net == "ws":
            node["ws-opts"] = {"path": q1(qs, "path", "/"),
                               "headers": {"Host": q1(qs, "host", "")}}
    if truthy(q1(qs, "allowInsecure", "0")):
        node["skip-cert-verify"] = True
    return node


def parse_hy2(line):
    u = urlparse(line)
    qs = parse_qs(u.query)
    node = {"name": unquote(u.fragment) or f"hy2-{u.hostname}",
            "type": "hysteria2", "server": u.hostname, "port": u.port,
            "password": unquote(u.username or "")}
    sni = q1(qs, "sni")
    if sni:
        node["sni"] = sni
    if truthy(q1(qs, "insecure", "0")):
        node["skip-cert-verify"] = True
    obfs = q1(qs, "obfs")
    if obfs:
        node["obfs"] = obfs
        node["obfs-password"] = q1(qs, "obfs-password", "")
    return node


def parse_tuic(line):
    u = urlparse(line)
    qs = parse_qs(u.query)
    userinfo = unquote(u.username or "")
    uuid, _, password = userinfo.partition(":")
    if not password and u.password:
        password = unquote(u.password)
    node = {"name": unquote(u.fragment) or f"tuic-{u.hostname}",
            "type": "tuic", "server": u.hostname, "port": u.port,
            "uuid": uuid, "password": password}
    sni = q1(qs, "sni")
    if sni:
        node["sni"] = sni
    alpn = q1(qs, "alpn")
    if alpn:
        node["alpn"] = [a for a in alpn.split(",") if a]
    cc = q1(qs, "congestion_control")
    if cc:
        node["congestion-controller"] = cc
    urm = q1(qs, "udp_relay_mode")
    if urm:
        node["udp-relay-mode"] = urm
    if truthy(q1(qs, "allow_insecure", "0")):
        node["skip-cert-verify"] = True
    return node


def parse_anytls(line):
    u = urlparse(line)
    qs = parse_qs(u.query)
    node = {"name": unquote(u.fragment) or f"anytls-{u.hostname}",
            "type": "anytls", "server": u.hostname, "port": u.port,
            "password": unquote(u.username or "")}
    sni = q1(qs, "sni")
    if sni:
        node["sni"] = sni
    if truthy(q1(qs, "insecure", "0")):
        node["skip-cert-verify"] = True
    return node


def parse_sock_http(line):
    u = urlparse(line)
    typ = "socks5" if u.scheme in ("socks5", "socks") else "http"
    node = {"name": unquote(u.fragment) or f"{typ}-{u.hostname}",
            "type": typ, "server": u.hostname, "port": u.port}
    if u.username:
        node["username"] = unquote(u.username)
    if u.password:
        node["password"] = unquote(u.password)
    if u.scheme == "https":
        node["tls"] = True
    return node


URI_PARSERS = (
    ("ss://", parse_ss), ("vmess://", parse_vmess), ("vless://", parse_vless),
    ("trojan://", parse_trojan), ("hysteria2://", parse_hy2),
    ("hy2://", parse_hy2), ("tuic://", parse_tuic),
    ("anytls://", parse_anytls), ("socks5://", parse_sock_http),
    ("socks://", parse_sock_http), ("http://", parse_sock_http),
    ("https://", parse_sock_http),
)


def parse_uri(line):
    for prefix, fn in URI_PARSERS:
        if line.startswith(prefix):
            node = fn(line)
            if node and node.get("server") and node.get("port"):
                node["_uri"] = line
                return node
            return None
    return None


def parse_content(text):
    """Return list of clash-style proxy dicts from any supported blob."""
    text = text.strip()
    if not text:
        return []
    # Clash YAML?
    try:
        data = yaml.safe_load(text)
        if isinstance(data, dict) and isinstance(data.get("proxies"), list):
            out = []
            for p in data["proxies"]:
                if isinstance(p, dict) and p.get("server") and p.get("type"):
                    try:
                        p = dict(p)
                        p["port"] = int(p["port"])
                        out.append(p)
                    except Exception:
                        pass
            if out:
                return out
    except Exception:
        pass
    # JSON with proxies (SIP008-ish / sing-box outbounds are not mapped here)
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict) and isinstance(data.get("proxies"), list):
                return [p for p in data["proxies"]
                        if isinstance(p, dict) and p.get("server")]
        except Exception:
            pass
    # URI list (possibly base64-wrapped)
    text = maybe_b64(text)
    out = []
    for line in text.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        try:
            node = parse_uri(line)
        except Exception:
            node = None
        if node:
            out.append(node)
    return out


# ---------------------------------------------------------------- dedupe

def identity(node):
    ident = node.get("uuid") or node.get("password") or node.get("username") or ""
    raw = f"{node.get('type')}|{str(node.get('server')).lower()}|{node.get('port')}|{ident}"
    return hashlib.md5(raw.encode("utf-8")).hexdigest()


def dedupe(nodes):
    seen = {}
    for n in nodes:
        if n.get("type") not in SUPPORTED:
            continue
        key = identity(n)
        if key not in seen:
            seen[key] = n
    return list(seen.values())


# ------------------------------------------------- resolve + TCP prefilter

async def resolve_all(nodes):
    loop = asyncio.get_running_loop()
    cache = {}

    async def resolve(host):
        if host in cache:
            return cache[host]
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, None, family=__import__("socket").AF_INET),
                timeout=6)
            ip = infos[0][4][0] if infos else None
        except Exception:
            ip = None
        cache[host] = ip
        return ip

    await asyncio.gather(*(resolve(str(n["server"])) for n in nodes))
    for n in nodes:
        n["_ip"] = cache.get(str(n["server"]))
    return cache


async def tcp_prefilter(nodes):
    sem = asyncio.Semaphore(250)

    async def check(node):
        if node["type"] in UDP_TYPES:
            node["_tcp_ms"] = None
            node["_alive"] = True  # deferred: decided by kernel test in verify mode
            node["_deferred"] = True
            return
        ip = node.get("_ip")
        if not ip:
            node["_alive"] = False
            return
        async with sem:
            t0 = time.time()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, int(node["port"])), timeout=3.5)
                node["_tcp_ms"] = int((time.time() - t0) * 1000)
                node["_alive"] = True
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
            except Exception:
                node["_alive"] = False

    await asyncio.gather(*(check(n) for n in nodes))


# ------------------------------------------------------------ classification

DC_KEYWORDS = (
    "digitalocean", "ovh", "psychz", "datacamp", "amazon", "aws", "google",
    "microsoft", "azure", "hetzner", "choopa", "vultr", "linode", "akamai",
    "oracle", "alibaba", "aliyun", "tencent", "cloudflare", "m247",
    "hostinger", "contabo", "leaseweb", "gcore", "aeza", "hosting",
    "datacenter", "data center", "vps", "server", "colocation", "colo",
    "dedicated", "webhost", "host", "cloud",
)
# words too generic alone are matched against org/isp/as strings; 'host' and
# 'cloud' appear in real ISP names rarely, acceptable bias toward caution:
# a false 'datacenter' only demotes a node to 1C/1D, never promotes to home.

IPAPI_FIELDS = "status,countryCode,isp,org,as,hosting,proxy,mobile,query"


def ipapi_batch(ips):
    """Query ip-api.com batch (free tier: 100/req, 15 req/min)."""
    info = {}
    chunks = [ips[i:i + 100] for i in range(0, len(ips), 100)]
    for idx, chunk in enumerate(chunks):
        if idx:
            time.sleep(4.3)  # stay under 15 req/min
        if time_left() < 600:
            log("ip-api: deadline near, stopping classification queries")
            break
        body = json.dumps([{"query": ip, "fields": IPAPI_FIELDS}
                           for ip in chunk]).encode("utf-8")
        req = urllib.request.Request(
            "http://ip-api.com/batch", data=body,
            headers={"Content-Type": "application/json",
                     "User-Agent": "node-pipeline/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                rows = json.loads(resp.read().decode("utf-8", "replace"))
            for row in rows:
                if row.get("status") == "success":
                    info[row["query"]] = row
        except Exception as e:
            log(f"ip-api batch {idx} failed: {e}")
    return info


def classify(node, info):
    """Attach _cc/_home/_dc/_proxyflag to a node from its ip-api record."""
    rec = info.get(node.get("_ip") or "")
    if not rec:
        node["_cc"] = None
        node["_home"] = False
        node["_dc"] = False
        node["_proxyflag"] = False
        node["_unknown_geo"] = True
        return
    node["_cc"] = rec.get("countryCode")
    node["_proxyflag"] = bool(rec.get("proxy"))
    haystack = " ".join(str(rec.get(k) or "") for k in ("isp", "org", "as")).lower()
    dc = bool(rec.get("hosting")) or any(k in haystack for k in DC_KEYWORDS)
    node["_dc"] = dc
    node["_home"] = (not dc) and (not rec.get("proxy"))
    node["_unknown_geo"] = False


# ------------------------------------------------------- mihomo verification

def valid_for_core(node):
    t = node["type"]
    if t in ("ss",):
        return bool(node.get("cipher") and node.get("password"))
    if t in ("vmess", "vless"):
        return bool(node.get("uuid"))
    if t in ("trojan", "hysteria2", "anytls"):
        return bool(node.get("password"))
    if t == "tuic":
        return bool(node.get("uuid") and node.get("password"))
    return bool(node.get("server") and node.get("port"))


def core_view(node, name):
    """A copy of the node safe to hand to mihomo (no _ private keys)."""
    out = {k: v for k, v in node.items() if not k.startswith("_")}
    out["name"] = name
    return out


async def mihomo_verify(nodes):
    """Real-forwarding test: mihomo delay API fetches TEST_URL through each
    proxy. Returns True if the kernel ran; nodes get _delay (ms) or None."""
    import aiohttp
    testable = [n for n in nodes if valid_for_core(n)]
    if len(testable) > MAX_VERIFY:
        testable.sort(key=lambda n: (n.get("_prio", 3),
                                     n.get("_tcp_ms") or 99999))
        log(f"verify: trimming {len(nodes)} -> {MAX_VERIFY} candidates")
        testable = testable[:MAX_VERIFY]
    keep_ids = {id(n) for n in testable}
    for n in nodes:
        if id(n) not in keep_ids:
            n["_delay"] = None
            n["_alive"] = False
    proxies = []
    for i, n in enumerate(testable):
        n["_tname"] = f"t{i}"
        proxies.append(core_view(n, f"t{i}"))
    cfg = {
        "mixed-port": 7890,
        "mode": "rule",
        "log-level": "warning",
        "external-controller": "127.0.0.1:9090",
        "dns": {"enable": True, "nameserver": ["8.8.8.8", "1.1.1.1"]},
        "proxies": proxies,
        "proxy-groups": [{"name": "G", "type": "select",
                          "proxies": [p["name"] for p in proxies]}],
        "rules": ["MATCH,G"],
    }
    with open("mihomo-test.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, allow_unicode=True)
    proc = subprocess.Popen([MIHOMO_BIN, "-f", "mihomo-test.yaml"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    base = "http://127.0.0.1:9090"
    up = False
    for _ in range(60):
        if proc.poll() is not None:
            break
        try:
            req = urllib.request.Request(base + "/version")
            with urllib.request.urlopen(req, timeout=2) as resp:
                if resp.status == 200:
                    up = True
                    break
        except Exception:
            time.sleep(0.5)
    if not up:
        log("mihomo failed to start; falling back to prefilter results")
        try:
            proc.terminate()
        except Exception:
            pass
        return False
    log(f"mihomo up, testing {len(testable)} proxies")
    sem = asyncio.Semaphore(40)
    timeout = aiohttp.ClientTimeout(total=12)

    async def test(session, node):
        async with sem:
            url = (f"{base}/proxies/{node['_tname']}/delay"
                   f"?timeout=6000&url={quote(TEST_URL, safe='')}")
            try:
                async with session.get(url) as resp:
                    data = await resp.json(content_type=None)
                    d = data.get("delay")
                    node["_delay"] = int(d) if d else None
            except Exception:
                node["_delay"] = None
            node["_alive"] = node.get("_delay") is not None

    async with aiohttp.ClientSession(timeout=timeout) as session:
        await asyncio.gather(*(test(session, n) for n in testable))
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    ok = sum(1 for n in testable if n.get("_delay") is not None)
    log(f"mihomo verify done: {ok}/{len(testable)} alive")
    return True


# ------------------------------------------------------------ URI exporters

def export_uri(node):
    if node.get("_uri"):
        return node["_uri"]
    t = node["type"]
    server, port = node["server"], node["port"]
    name = quote(node.get("name") or f"{t}-{server}", safe="")
    try:
        if t == "ss":
            ui = b64e(f"{node['cipher']}:{node['password']}")
            return f"ss://{ui}@{server}:{port}#{name}"
        if t == "vmess":
            d = {"v": "2", "ps": node.get("name") or "", "add": server,
                 "port": str(port), "id": node.get("uuid", ""),
                 "aid": str(node.get("alterId", 0)),
                 "net": node.get("network", "tcp"), "type": "none",
                 "host": "", "path": "", "tls": "tls" if node.get("tls") else "",
                 "sni": node.get("servername", "")}
            if node.get("ws-opts"):
                d["path"] = node["ws-opts"].get("path", "/")
                d["host"] = (node["ws-opts"].get("headers") or {}).get("Host", "")
            return "vmess://" + b64e(json.dumps(d, ensure_ascii=False))
        if t == "vless":
            q = {"type": node.get("network", "tcp")}
            if node.get("tls"):
                q["security"] = "reality" if node.get("reality-opts") else "tls"
            if node.get("servername"):
                q["sni"] = node["servername"]
            if node.get("flow"):
                q["flow"] = node["flow"]
            if node.get("client-fingerprint"):
                q["fp"] = node["client-fingerprint"]
            ro = node.get("reality-opts") or {}
            if ro.get("public-key"):
                q["pbk"] = ro["public-key"]
            if ro.get("short-id"):
                q["sid"] = ro["short-id"]
            if node.get("ws-opts"):
                q["path"] = node["ws-opts"].get("path", "/")
                q["host"] = (node["ws-opts"].get("headers") or {}).get("Host", "")
            if node.get("grpc-opts"):
                q["serviceName"] = node["grpc-opts"].get("grpc-service-name", "")
            qs = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in q.items())
            return f"vless://{node.get('uuid','')}@{server}:{port}?{qs}#{name}"
        if t == "trojan":
            q = {}
            if node.get("sni"):
                q["sni"] = node["sni"]
            if node.get("network"):
                q["type"] = node["network"]
            qs = ("?" + "&".join(f"{k}={quote(str(v), safe='')}"
                                 for k, v in q.items())) if q else ""
            return (f"trojan://{quote(str(node.get('password','')), safe='')}"
                    f"@{server}:{port}{qs}#{name}")
        if t == "hysteria2":
            q = {}
            if node.get("sni"):
                q["sni"] = node["sni"]
            if node.get("skip-cert-verify"):
                q["insecure"] = "1"
            if node.get("obfs"):
                q["obfs"] = node["obfs"]
                q["obfs-password"] = node.get("obfs-password", "")
            qs = ("?" + "&".join(f"{k}={quote(str(v), safe='')}"
                                 for k, v in q.items())) if q else ""
            return (f"hysteria2://{quote(str(node.get('password','')), safe='')}"
                    f"@{server}:{port}{qs}#{name}")
        if t == "tuic":
            q = {}
            if node.get("sni"):
                q["sni"] = node["sni"]
            if node.get("alpn"):
                q["alpn"] = ",".join(node["alpn"])
            if node.get("congestion-controller"):
                q["congestion_control"] = node["congestion-controller"]
            if node.get("udp-relay-mode"):
                q["udp_relay_mode"] = node["udp-relay-mode"]
            qs = ("?" + "&".join(f"{k}={quote(str(v), safe='')}"
                                 for k, v in q.items())) if q else ""
            return (f"tuic://{node.get('uuid','')}:{quote(str(node.get('password','')), safe='')}"
                    f"@{server}:{port}{qs}#{name}")
        if t == "anytls":
            q = {}
            if node.get("sni"):
                q["sni"] = node["sni"]
            if node.get("skip-cert-verify"):
                q["insecure"] = "1"
            qs = ("?" + "&".join(f"{k}={quote(str(v), safe='')}"
                                 for k, v in q.items())) if q else ""
            return (f"anytls://{quote(str(node.get('password','')), safe='')}"
                    f"@{server}:{port}{qs}#{name}")
        if t in ("socks5", "http"):
            scheme = "socks5" if t == "socks5" else "http"
            auth = ""
            if node.get("username"):
                auth = quote(str(node["username"]), safe="")
                if node.get("password"):
                    auth += ":" + quote(str(node["password"]), safe="")
                auth += "@"
            return f"{scheme}://{auth}{server}:{port}#{name}"
    except Exception:
        return None
    return None  # wireguard etc.: no reliable URI export


# ------------------------------------------------------------------ outputs

CATS = [
    ("1a-us-home", "1A 美国家宽+原生"),
    ("1b-other-home", "1B 其他国家家宽+原生"),
    ("1c-dc", "1C 干净机房"),
    ("1d-general", "1D 普通兜底"),
    ("2-fast", "2 高速稳定"),
    ("3a-us-home-chain", "3A 美国家宽硬骨头(链式)"),
    ("3b-other-home-chain", "3B 其他家宽硬骨头(链式)"),
]
FRONT_PREF = {"SG", "HK", "JP", "KR", "TW"}


def latency(node):
    d = node.get("_delay")
    if d is not None:
        return d
    t = node.get("_tcp_ms")
    return t if t is not None else 10 ** 9


def clean_name(node, used):
    raw = str(node.get("name") or "").replace("\n", " ").strip()
    raw = re.sub(r"\s+", " ", raw)[:48] or f"{node['type']}-{node['server']}"
    cc = node.get("_cc") or "??"
    base = f"{cc} | {raw}"
    name, i = base, 2
    while name in used:
        name = f"{base} #{i}"
        i += 1
    used.add(name)
    return name


def assign_categories(alive):
    cats = {k: [] for k, _ in CATS}
    for n in alive:
        if n.get("_home") and n.get("_cc") == "US":
            cats["1a-us-home"].append(n)
        elif n.get("_home") and n.get("_cc"):
            cats["1b-other-home"].append(n)
        elif n.get("_dc") and not n.get("_proxyflag"):
            cats["1c-dc"].append(n)
        else:
            cats["1d-general"].append(n)
    for k in ("1c-dc", "1d-general"):
        cats[k].sort(key=latency)
        cats[k] = cats[k][:300]
    fast = [n for n in alive if not n.get("_proxyflag")]
    fast.sort(key=latency)
    if MODE == "verify":
        fast = [n for n in fast if n.get("_delay") is not None and n["_delay"] <= 1000]
    else:
        fast = [n for n in fast if n.get("_tcp_ms") is not None]
    cats["2-fast"] = fast[:150]
    cats["3a-us-home-chain"] = list(cats["1a-us-home"])
    cats["3b-other-home-chain"] = list(cats["1b-other-home"])
    return cats


def write_category(slug, label, nodes, front=None):
    used = set()
    out_proxies = []
    front_names = []
    if front:
        for fn in front:
            nm = clean_name(fn, used)
            out_proxies.append(core_view(fn, nm))
            front_names.append(nm)
    names = []
    for n in nodes:
        nm = clean_name(n, used)
        view = core_view(n, nm)
        if front:
            view["dialer-proxy"] = "FRONT"
        out_proxies.append(view)
        names.append(nm)
    groups = []
    if front:
        groups.append({"name": "FRONT", "type": "url-test",
                       "url": TEST_URL, "interval": 300,
                       "proxies": front_names})
    groups.append({"name": label, "type": "select",
                   "proxies": names or ["DIRECT"]})
    doc = {"proxies": out_proxies, "proxy-groups": groups,
           "rules": [f"MATCH,{label}"]}
    with open(f"out/{slug}.yaml", "w", encoding="utf-8") as f:
        yaml.safe_dump(doc, f, allow_unicode=True, sort_keys=False)
    uris, skipped = [], 0
    for n in nodes:
        u = export_uri(n)
        if u:
            uris.append(u)
        else:
            skipped += 1
    with open(f"out/{slug}.txt", "w", encoding="utf-8") as f:
        f.write(b64e("\n".join(uris)))
    return skipped


def main():
    t_start = time.time()
    os.makedirs("out", exist_ok=True)
    os.makedirs("docs", exist_ok=True)
    with open("sources.json", encoding="utf-8") as f:
        sources = json.load(f)["sources"]
    all_nodes, src_stats = [], []
    for src in sources:
        try:
            text = fetch(src["url"])
            parsed = parse_content(text)
        except Exception as e:
            log(f"source {src['name']} FAILED: {e}")
            src_stats.append({"name": src["name"], "ok": False, "parsed": 0})
            continue
        for n in parsed:
            n["_src"] = src["name"]
            n["_prio"] = src.get("priority", 3)
        log(f"source {src['name']}: {len(parsed)} parsed")
        src_stats.append({"name": src["name"], "ok": True,
                          "parsed": len(parsed)})
        all_nodes.extend(parsed)
    raw_count = len(all_nodes)
    nodes = dedupe(all_nodes)
    nodes.sort(key=lambda n: n.get("_prio", 3))
    if len(nodes) > MAX_CANDIDATES:
        log(f"trimming candidates {len(nodes)} -> {MAX_CANDIDATES}")
        nodes = nodes[:MAX_CANDIDATES]
    log(f"raw={raw_count} deduped={len(nodes)}")
    asyncio.run(resolve_all(nodes))
    asyncio.run(tcp_prefilter(nodes))
    tcp_alive = [n for n in nodes if n.get("_alive")]
    log(f"tcp prefilter alive={len(tcp_alive)}")
    ips = sorted({n["_ip"] for n in nodes if n.get("_ip")})
    info = ipapi_batch(ips)
    log(f"ip-api records: {len(info)}/{len(ips)}")
    for n in nodes:
        classify(n, info)
    verified = None
    verify_ran = False
    if MODE == "verify" and MIHOMO_BIN:
        verify_ran = asyncio.run(mihomo_verify(nodes))
        if verify_ran:
            verified = sum(1 for n in nodes if n.get("_delay") is not None)
    alive = [n for n in nodes if n.get("_alive")]
    cats = assign_categories(alive)
    front = None
    if ENABLE_CHAINS:
        pool = sorted(cats["2-fast"], key=lambda n: (
            0 if n.get("_cc") in FRONT_PREF else 1, latency(n)))
        front = pool[:8]
        log(f"chain front pool: {len(front)} nodes")
    txt_skipped = 0
    counts = {}
    for slug, label in CATS:
        use_front = front if slug.startswith("3") and front else None
        txt_skipped += write_category(slug, label, cats[slug], use_front)
        counts[slug] = len(cats[slug])
        log(f"category {slug}: {counts[slug]}")
    now_utc = datetime.now(timezone.utc)
    meta = {
        "updated_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_cst": now_utc.astimezone(
            timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST"),
        "mode": MODE,
        "chain_enabled": bool(ENABLE_CHAINS and front),
        "verify_ran": verify_ran,
        "funnel": {
            "raw": raw_count,
            "deduped": len(nodes),
            "tcp_alive": len(tcp_alive),
            "verified_alive": verified,
            "published_total": sum(counts.values()),
        },
        "counts": counts,
        "txt_skipped_no_uri": txt_skipped,
        "sources": src_stats,
        "runtime_sec": int(time.time() - t_start),
        "notes": [
            "流水线运行在海外主机（Enzonic 免费服务器，美国节点）上：存活与延迟均为海外视角实测。",
            "国内直连可达性无法从海外实测，未做验证，请勿把本订阅当作已验证国内直连。",
            "家宽/原生判定 = ip-api 浅筛（hosting/proxy/ISP）+ ASN/机构关键词复核，宁缺毋滥；机房不会标成家宽。",
            "延迟为 runner 到节点再到测试页的真实转发延迟（verify 模式）；prefilter 模式下为 TCP 连接耗时。",
        ],
    }
    with open("out/meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    with open("docs/meta.json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1)
    log(f"done in {meta['runtime_sec']}s")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        LOG.append(traceback.format_exc())
        print(traceback.format_exc(), flush=True)
        try:
            os.makedirs("out", exist_ok=True)
            with open("out/meta.json", "w", encoding="utf-8") as f:
                json.dump({"error": "pipeline crashed; see runlog.txt",
                           "updated_utc": datetime.now(timezone.utc).strftime(
                               "%Y-%m-%dT%H:%M:%SZ")}, f, ensure_ascii=False)
        except Exception:
            pass
        sys.exit(1)
    finally:
        try:
            with open("out/runlog.txt", "w", encoding="utf-8") as f:
                f.write("\n".join(LOG[-400:]))
        except Exception:
            pass
