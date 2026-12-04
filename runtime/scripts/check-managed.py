#!/usr/bin/env python3
"""Real HTTPS/TUN/UDP check inside disposable, unprivileged network namespaces.

Build with cargo build --workspace, then run:
  unshare --user --map-root-user --net python3 runtime/scripts/check-managed.py
Requires Linux user namespaces, iproute2, nsenter, openssl and Python 3.
Set PORTAL_TEST_NAT=1 to exercise STUN and a stateful NAT.
Set PORTAL_TEST_RELAY=1 to exercise relay fallback, recovery and ACLs.
Both options require nft.
"""
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from system_checks import BIN, enable_loopback, require_isolated_user_namespace, stop, wait_for

PROCESSES = []
LOGS = []
os.umask(0o077)


def run(*args, prefix=()):
    return subprocess.check_output([*prefix, *map(str, args)], text=True, stderr=subprocess.PIPE).strip()


def spawn(label, args, directory, prefix=()):
    log = directory / (label + ".log")
    LOGS.append(log)
    with log.open("wb") as output:
        process = subprocess.Popen([*prefix, *map(str, args)], stdout=output, stderr=output)
    PROCESSES.append(process)
    return process


def write_json(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value))
    temp.replace(path)


def command(config, operation, **values):
    body = json.dumps(dict(operation=operation, **values))
    # Execute in the device's network namespace, keeping the parent client's
    # sockets and routes independent of the destination's local routing table.
    code = """import json,sys,urllib.request,urllib.error,pathlib
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
request=urllib.request.Request('http://127.0.0.1:51821/api/v1/command',sys.argv[2].encode(),headers={'Authorization':'Bearer '+pathlib.Path(sys.argv[1]).read_text().strip(),'Content-Type':'application/json'})
try:print(opener.open(request,timeout=50).read().decode())
except urllib.error.HTTPError as error:sys.exit(error.read().decode())
"""
    return json.loads(run("python3", "-c", code, config["api_token_file"], body, prefix=config.get("_namespace", ())))["message"]


def echo(address, port=8080, connection=None):
    if connection is None:
        connection = socket.create_connection((address, port), timeout=1)
    connection.sendall(b"portal\n")
    assert connection.recv(64) == b"portal\n"
    return connection


def check_remote_services(client, device_id, port, shared):
    base = "http://127.0.0.1:51821/api/v1"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {"Authorization": "Bearer " + Path(client["api_token_file"]).read_text().strip()}
    snapshot = urllib.request.Request(f"{base}/snapshot", headers=headers)
    def device_snapshot():
        with opener.open(snapshot, timeout=5) as response:
            return json.load(response)

    def files_port():
        peers = device_snapshot()["peers"]
        return next(peer["services"].get("files") for peer in peers if peer["device_id"] == device_id)

    assert device_snapshot()["files"] is None
    wait_for(lambda: files_port() == port, "remote file service announcement")
    terminal = urllib.request.Request(
        f"{base}/terminal/session",
        data=json.dumps({"device_id": device_id}).encode(),
        headers={**headers, "Content-Type": "application/json"},
    )
    try:
        opener.open(terminal, timeout=5)
    except urllib.error.HTTPError as error:
        assert error.code == 503
    else:
        raise AssertionError("an offline terminal issued a session ticket")

    url = f"{base}/files/{device_id}/"
    listing = urllib.request.Request(url, headers=dict(headers, Depth="1"), method="PROPFIND")
    with opener.open(listing, timeout=50) as response:
        assert response.status == 207
        assert b"/shared.txt" in response.read()
    download = urllib.request.Request(url + "shared.txt", headers=headers)
    with opener.open(download, timeout=50) as response:
        assert response.read() == b"Portal WebDAV\n"

    stopped = shared.with_name("shared-offline")
    shared.rename(stopped)
    try:
        wait_for(lambda: files_port() is None, "file service withdrawal")
        try:
            opener.open(listing, timeout=5)
        except urllib.error.HTTPError as error:
            assert error.code == 503
        else:
            raise AssertionError("an offline file service could still be opened")
    finally:
        stopped.rename(shared)
    wait_for(lambda: files_port() == port, "file service announcement after recovery")
    with opener.open(download, timeout=50) as response:
        assert response.read() == b"Portal WebDAV\n"


def denied(address, port=8080, connection=None):
    try:
        c = echo(address, port, connection)
    except (OSError, AssertionError):
        return True
    c.close()
    return False


def web_probe(config):
    code = """import json,pathlib,sys,urllib.request,urllib.error
base='http://127.0.0.1:51821'
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
token=pathlib.Path(sys.argv[1]).read_text().strip()
def request(path,headers={}):
 return opener.open(urllib.request.Request(base+path,headers=headers),timeout=5)
page=request('/')
assert page.status==200 and 'Portal' in page.read().decode()
assert page.headers['Cache-Control']=='no-store'
assert "frame-ancestors 'none'" in page.headers['Content-Security-Policy']
assert request('/app.js').headers['Content-Type'].startswith('text/javascript')
assert request('/style.css').headers['Content-Type'].startswith('text/css')
for headers,status in [({},401),({'Authorization':'Bearer '+token,'Origin':'http://untrusted.example'},403),({'Authorization':'Bearer '+token,'Host':'untrusted.example:51821'},403)]:
 try:request('/api/v1/snapshot',headers)
 except urllib.error.HTTPError as error:assert error.code==status
 else:raise AssertionError('unprotected snapshot')
# SSH forwarding changes the browser-facing Host and Origin ports, not the listener.
forwarded={'Host':'127.0.0.1:51822','Origin':'http://127.0.0.1:51822'}
assert request('/',forwarded).status==200
try:request('/api/v1/snapshot',forwarded)
except urllib.error.HTTPError as error:assert error.code==401
else:raise AssertionError('forwarded port bypassed token authentication')
assert request('/api/v1/snapshot',dict(forwarded,Authorization='Bearer '+token)).status==200
for origin in ['http://127.0.0.1:51821','http://localhost:51822','http://untrusted.example']:
 try:request('/api/v1/snapshot',dict(forwarded,Authorization='Bearer '+token,Origin=origin))
 except urllib.error.HTTPError as error:assert error.code==403
 else:raise AssertionError('forwarded port allowed cross-origin access')
response=request('/api/v1/snapshot',{'Authorization':'Bearer '+token})
raw=response.read().decode()
assert token not in raw and 'access_token' not in raw and 'credential_file' not in raw and 'private_key' not in raw
data=json.loads(raw)
assert data['healthy'] and data['mode']=='managed' and data['network']['lease_active']
assert len(data['peers'])==1 and data['peers'][0]['device_id']
assert data['peers'][0]['incoming_tcp']==[8080] or data['peers'][0]['outgoing_tcp']==[8080]
print(json.dumps(data['network']['device_id']))
"""
    return json.loads(run("python3", "-c", code, config["api_token_file"], prefix=config.get("_namespace", ())))


def setup_nat(directory, namespace):
    gateway = spawn("nat-namespace", ["unshare", "--net", "sleep", "infinity"], directory)
    gateway_ns = ("nsenter", "--target", str(gateway.pid), "--net", "--")
    wait_for(lambda: Path(f"/proc/{gateway.pid}/ns/net").readlink() != Path("/proc/self/ns/net").readlink(), "NAT namespace")
    run("ip", "link", "set", "pb", "netns", gateway.pid, prefix=namespace)
    run("ip", "addr", "add", "192.0.2.2/24", "dev", "pb", prefix=gateway_ns)
    run("ip", "link", "set", "lo", "up", prefix=gateway_ns)
    run("ip", "link", "set", "pb", "up", prefix=gateway_ns)
    run("ip", "link", "add", "lan", "type", "veth", "peer", "name", "client", prefix=gateway_ns)
    # Enter B via its persistent namespace process rather than a global netns mount.
    peer_pid = namespace[2]
    run("ip", "link", "set", "client", "netns", peer_pid, prefix=gateway_ns)
    # Keep the physical NAT LAN separate from the coordinator’s virtual pool.
    run("ip", "addr", "add", "172.30.50.1/24", "dev", "lan", prefix=gateway_ns)
    run("ip", "link", "set", "lan", "up", prefix=gateway_ns)
    run("ip", "addr", "add", "172.30.50.2/24", "dev", "client", prefix=namespace)
    run("ip", "link", "set", "client", "up", prefix=namespace)
    run("ip", "route", "add", "default", "via", "172.30.50.1", prefix=namespace)
    run("sysctl", "-qw", "net.ipv4.ip_forward=1", prefix=gateway_ns)
    rules = """table ip portal_test {
 chain forward {
  type filter hook forward priority 0; policy drop;
  ct state established,related accept
  iifname "lan" accept
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  oifname "pb" ip saddr 172.30.50.2 udp sport 51820 snat to 192.0.2.2:45678
  oifname "pb" ip saddr 172.30.50.2 masquerade
 }
}
"""
    subprocess.run([*gateway_ns, "nft", "-f", "-"], input=rules, text=True, check=True)
    return gateway_ns



def coordinator_namespace(directory):
    process = spawn("relay-namespace", ["unshare", "--net", "sleep", "infinity"], directory)
    prefix = ("nsenter", "--target", str(process.pid), "--net", "--")
    wait_for(lambda: Path(f"/proc/{process.pid}/ns/net").readlink() != Path("/proc/self/ns/net").readlink(), "coordinator namespace")
    run("ip", "link", "add", "pc", "type", "veth", "peer", "name", "co")
    run("ip", "link", "set", "co", "netns", process.pid)
    run("ip", "addr", "add", "198.51.100.1/24", "dev", "pc")
    run("ip", "link", "set", "pc", "up")
    run("ip", "link", "set", "lo", "up", prefix=prefix)
    run("ip", "addr", "add", "198.51.100.2/24", "dev", "co", prefix=prefix)
    run("ip", "link", "set", "co", "up", prefix=prefix)
    run("ip", "route", "add", "192.0.2.0/24", "via", "198.51.100.1", prefix=prefix)
    run("sysctl", "-qw", "net.ipv4.ip_forward=1")
    return prefix


def block_direct():
    subprocess.run(["nft", "-f", "-"], input="""table inet portal_block {
 chain input { type filter hook input priority -10; policy accept; iifname "pa" udp dport 51820 drop; }
 chain output { type filter hook output priority -10; policy accept; oifname "pa" udp sport 51820 drop; }
}
""", text=True, check=True)


def unblock_direct():
    run("nft", "delete", "table", "inet", "portal_block")


def agent_snapshot(config):
    code = """import json,pathlib,sys,urllib.request
token = pathlib.Path(sys.argv[1]).read_text().strip()
request = urllib.request.Request('http://127.0.0.1:51821/api/v1/snapshot',
                                 headers={'Authorization': 'Bearer ' + token})
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as response:
    print(response.read().decode())
"""
    return json.loads(run("python3", "-c", code, config["api_token_file"], prefix=config.get("_namespace", ())))


def check_relay_mtu(target, namespaces):
    def fragments(prefix):
        rows = [line.split()[1:] for line in run("cat", "/proc/net/snmp", prefix=prefix).splitlines()
                if line.startswith("Ip:")]
        return dict(zip(*rows))["FragCreates"]

    initial = [fragments(prefix) for prefix in namespaces]
    payload = bytes(range(256)) * 128
    for family in ("ipv4", "ipv6"):
        with socket.create_connection((target[family], 8080), timeout=5) as connection:
            connection.sendall(payload)
            received = bytearray()
            while len(received) < len(payload):
                chunk = connection.recv(len(payload) - len(received))
                assert chunk
                received.extend(chunk)
            assert received == payload
    assert [fragments(prefix) for prefix in namespaces] == initial
    print("PASS: IPv4 and IPv6 TCP transfers used the relay without outer IPv4 fragmentation", flush=True)


def check_partial_revocation(config, target, policy_file, grant, source_key):
    def ports():
        return next(peer["outgoing_tcp"] for peer in agent_snapshot(config)["peers"]
                    if peer["device_id"] == target["id"])

    expanded = {source_key: dict(grant[source_key], tcp=[8080, 8081])}
    write_json(policy_file, expanded)
    wait_for(lambda: ports() == [8080, 8081], "temporary TCP grant through relay")
    with echo(target["ipv4"]) as live, echo(target["ipv4"], 8081) as withdrawn:
        write_json(policy_file, grant)
        wait_for(lambda: ports() == [8080], "partial relay policy revocation")
        assert denied(target["ipv4"], 8081, connection=withdrawn)
        echo(target["ipv4"], connection=live)
    print("PASS: withdrawing one TCP grant closes its flow and preserves the other open socket", flush=True)


def check_relay_outage(config, target, server_namespace, health):
    with echo(target["ipv4"]) as live:
        subprocess.run([*server_namespace, "nft", "-f", "-"], input="""table inet portal_relay_outage {
 chain input { type filter hook input priority -10; policy accept; udp dport 3479 drop; }
}
""", text=True, check=True)
        try:
            wait_for(lambda: "path=relayed" not in command(config, "list"), "detect lost relay", seconds=25)
            snapshot = agent_snapshot(config)
            assert snapshot["network"]["lease_active"] and snapshot["network"]["coordinator_connected"]
            assert health()["status"] == "ok"
        finally:
            run("nft", "delete", "table", "inet", "portal_relay_outage", prefix=server_namespace)
        wait_for(lambda: "path=relayed" in command(config, "list"), "recover UDP relay", seconds=25)
        echo(target["ipv4"], connection=live)
    print("PASS: UDP-only outage expires the relay path while HTTPS remains up, and the same TCP socket recovers", flush=True)


def check_switching(config, target):
    with echo(target["ipv4"]) as live4, echo(target["ipv6"]) as live6:
        for path, change in [("direct", unblock_direct), ("relayed", block_direct)]:
            started = time.monotonic()
            change()
            wait_for(lambda: f"path={path}" in command(config, "list"), f"switch to {path}", seconds=45)
            elapsed = time.monotonic() - started
            echo(target["ipv4"], connection=live4)
            echo(target["ipv6"], connection=live6)
            print(f"PASS: existing IPv4 and IPv6 TCP sockets survived the switch to {path} in {elapsed:.2f} s", flush=True)


def main(directory):
    require_isolated_user_namespace()
    peer_namespace = spawn("namespace", ["unshare", "--net", "sleep", "infinity"], directory)
    namespace = ("nsenter", "--target", str(peer_namespace.pid), "--net", "--")
    wait_for(lambda: Path(f"/proc/{peer_namespace.pid}/ns/net").readlink() != Path("/proc/self/ns/net").readlink(), "peer namespace")
    enable_loopback()
    run("ip", "link", "add", "pa", "type", "veth", "peer", "name", "pb")
    run("ip", "link", "set", "pb", "netns", peer_namespace.pid)
    run("ip", "addr", "add", "192.0.2.1/24", "dev", "pa")
    run("ip", "link", "set", "pa", "up")
    run("ip", "link", "set", "lo", "up", prefix=namespace)
    run("ip", "addr", "add", "192.0.2.2/24", "dev", "pb", prefix=namespace)
    run("ip", "link", "set", "pb", "up", prefix=namespace)
    nat = os.environ.get("PORTAL_TEST_NAT") == "1"
    if nat:
        gateway_namespace = setup_nat(directory, namespace)
    relay = os.environ.get("PORTAL_TEST_RELAY") == "1"
    server_namespace = coordinator_namespace(directory) if relay else ()
    server_ip = "198.51.100.2" if relay else "192.0.2.1"
    if relay:
        run("ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.1",
            prefix=gateway_namespace if nat else namespace)
    origin = f"https://{server_ip}:8443"

    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=portal-test", "-addext", f"subjectAltName=IP:{server_ip}", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", directory / "tls.key", "-out", directory / "tls.pem")
    coordinator_config = directory / "coordinator.json"
    server_config = {"listen": "0.0.0.0:8443", "state_dir": str(directory / "coordinator"), "lease_seconds": 30, "tls": {"cert_file": str(directory / "tls.pem"), "key_file": str(directory / "tls.key")}}
    if relay:
        server_config["relay"] = {"enabled": True}
    write_json(coordinator_config, server_config)
    coordinator_args = [BIN / "portal-coordinator", "--config", coordinator_config]
    coordinator = spawn("coordinator", coordinator_args, directory, prefix=server_namespace)
    wait_for(lambda: (directory / "coordinator/admin.token").exists(), "coordinator bootstrap")
    context = ssl.create_default_context(cafile=str(directory / "tls.pem"))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    wait_for(lambda: opener.open(origin + "/health", timeout=1).status == 200, "HTTPS coordinator listener")
    owner_token = directory / "coordinator/admin.token"
    configs = []
    for name, endpoint in [("a", "192.0.2.1:51820"), ("b", "192.0.2.2:51820")]:
        state = directory / name
        state.mkdir(mode=0o700)
        run(BIN / "portal", "keygen", "--private-key-file", state / "device.key")
        write_json(state / "policy.json", {})
        config = {"tun_name": "portal0", "private_key_file": str(state / "device.key"), "listen": "0.0.0.0:51820", "workers": 2, "api_token_file": str(state / "api.token"), "coordinator": {"url": origin, "device_name": name, "credential_file": str(state / "device.json"), "policy_file": str(state / "policy.json"), "map_file": str(state / "map.json"), "ca_file": str(directory / "tls.pem"), "endpoints": [endpoint]}}
        config["terminal"] = {"enabled": False}
        config["files"] = {"enabled": False}
        if name == "b":
            shared = state / "shared"
            shared.mkdir(mode=0o700)
            (shared / "shared.txt").write_text("Portal WebDAV\n")
            config["files"] = {"enabled": True, "root_dir": str(shared), "listen_port": 32223}
            if nat:
                config["coordinator"]["endpoints"] = []

        write_json(state / "runtime.json", config)
        run(BIN / "portal", "enroll", "--config", state / "runtime.json", "--user-token-file", owner_token)
        config["_path"] = state / "runtime.json"
        configs.append(config)
    a, b = configs
    b["_namespace"] = namespace
    identity_a = json.loads(Path(a["coordinator"]["credential_file"]).read_text())["device"]
    identity_b = json.loads(Path(b["coordinator"]["credential_file"]).read_text())["device"]
    grant = {identity_a["public_key"]: {"tcp": [8080], "services": ["files", "terminal"]}}
    write_json(Path(b["coordinator"]["policy_file"]), grant)

    if nat or relay:
        block_direct()
    if relay:
        # Keep HTTPS and STUN on the main route while the relay path has a lower MTU.
        run("ip", "route", "add", server_ip + "/32", "dev", "pc", "mtu", "1350", "table", "247")
        run("ip", "rule", "add", "iif", "lo", "to", server_ip, "ipproto", "udp", "dport", "3479", "lookup", "247")
    agents = []
    for name, config in zip(("a", "b"), configs):
        agents.append(spawn("agent-" + name, [BIN / "portal", "run", "--config", config["_path"]], directory, prefix=config.get("_namespace", ())))
    wait_for(lambda: all("peers=1" in command(c, "status") for c in configs), "applied peer maps")
    assert web_probe(a) == identity_a["id"]
    assert web_probe(b) == identity_b["id"]
    print("PASS: embedded web panel, authenticated JSON snapshots, origin checks and private credentials omitted", flush=True)
    print("PASS: enrollment, policy publication and two managed agents", flush=True)

    echo_server = """import socket,threading,time
def serve(family,port):
 s=socket.socket(family);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 if family==socket.AF_INET6:s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
 s.bind(('::' if family==socket.AF_INET6 else '0.0.0.0',port));s.listen()
 def client(c):
  with c:
   while True:
    data=c.recv(4096)
    if not data:break
    c.sendall(data)
 while True:threading.Thread(target=client,args=(s.accept()[0],),daemon=True).start()
for family,port in [(socket.AF_INET,8080),(socket.AF_INET,8081),(socket.AF_INET6,8080)]:threading.Thread(target=serve,args=(family,port),daemon=True).start()
time.sleep(3600)
"""
    spawn("echo-b", ["python3", "-c", echo_server], directory, prefix=namespace)
    spawn("echo-a", ["python3", "-c", echo_server], directory)
    if nat:
        wait_for(lambda: "192.0.2.2:45678" in Path(b["coordinator"]["map_file"]).read_text(), "STUN-discovered external port")
    if nat and not relay:
        try:
            command(a, "connect", peer_device_id=identity_b["id"])
        except subprocess.CalledProcessError as error:
            assert "P2P direct path timed out" in error.stderr, error.stderr
        else:
            raise AssertionError("signaling ACK falsely reported a working blocked UDP path")
        unblock_direct()
        print("PASS: blocked UDP path times out despite signaling ACK", flush=True)
    expected_path = "relayed" if relay else "direct"
    if relay:
        wait_for(lambda: agent_snapshot(a)["network"].get("relay") == "mtu_probe_failed",
                 "relay reports the small outer MTU")
        run("ip", "rule", "del", "iif", "lo", "to", server_ip, "ipproto", "udp", "dport", "3479", "lookup", "247")
        run("ip", "route", "flush", "table", "247")
        print("PASS: relay registration detects a path below its required MTU", flush=True)
        try:
            wait_for(lambda: "path=relayed" in command(a, "list"), "background UDP relay fallback", seconds=35)
        except AssertionError:
            print("Relay health:", json.load(opener.open(origin + "/health", timeout=5))["relay"], flush=True)
            for config in configs:
                snapshot = agent_snapshot(config)
                print("Agent:", snapshot["network"], snapshot["peers"], snapshot["stats"], flush=True)
            raise
        assert json.loads(run("ip", "-j", "link", "show", "portal0"))[0]["mtu"] <= 1300
    assert f"path={expected_path}" in command(a, "connect", peer_device_id=identity_b["id"])
    assert f"path={expected_path}" in command(a, "list")
    if nat:
        print("PASS: integrated coordinator STUN discovered via HTTPS map and translated UDP port", flush=True)
    wait_for(lambda: echo(identity_b["ipv4"]).close() is None, "IPv4 TCP")
    wait_for(lambda: echo(identity_b["ipv6"]).close() is None, "IPv6 TCP")
    if relay:
        namespaces = [(), namespace, server_namespace]
        if nat:
            namespaces.append(gateway_namespace)
        check_relay_mtu(identity_b, namespaces)
    assert denied(identity_b["ipv4"], 8081), "ungranted port was reachable"
    reverse_probe = """import socket,sys
try:
 c=socket.create_connection((sys.argv[1],8080),timeout=1)
except OSError:
 print('denied')
else:
 c.close();raise SystemExit('unexpected reverse access')
"""
    assert run("python3", "-c", reverse_probe, identity_a["ipv4"], prefix=namespace) == "denied"
    print("PASS: P2P request/ACK, IPv4/IPv6 TCP, denied neighboring port and denied reverse access for the same owner", flush=True)
    check_remote_services(a, identity_b["id"], b["files"]["listen_port"], Path(b["files"]["root_dir"]))
    print("PASS: stopped terminal is rejected; WebDAV uses its advertised port and access follows service health", flush=True)
    try:
        command(a, "peer_remove", public_key=identity_b["public_key"])
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("manual API changed managed peers")

    if relay:
        check_partial_revocation(a, identity_b, Path(b["coordinator"]["policy_file"]),
                                 grant, identity_a["public_key"])
        check_switching(a, identity_b)
        check_relay_outage(a, identity_b, server_namespace,
                           lambda: json.load(opener.open(origin + "/health", timeout=5)))
        # Withdraw the last permission while the relay and HTTPS remain reachable.
        live = echo(identity_b["ipv4"])
        write_json(Path(b["coordinator"]["policy_file"]), {})
        wait_for(lambda: "peers=0" in command(a, "status"), "relay policy revocation")
        assert denied(identity_b["ipv4"], connection=live)
        live.close()
        write_json(Path(b["coordinator"]["policy_file"]), grant)
        wait_for(lambda: echo(identity_b["ipv4"]).close() is None, "relay regrant", seconds=35)
        print("PASS: relay permission revocation and recovery", flush=True)
        unblock_direct()
        wait_for(lambda: "path=direct" in command(a, "list"), "direct path before coordinator outage", seconds=45)

    live = echo(identity_b["ipv4"])
    stop(coordinator)
    write_json(Path(b["coordinator"]["policy_file"]), {})
    time.sleep(1.5)
    assert denied(identity_b["ipv4"], connection=live), "offline local revocation left established flow open"
    live.close()
    print("PASS: local revocation closes an established TCP flow while coordinator is offline", flush=True)
    write_json(Path(b["coordinator"]["policy_file"]), grant)
    wait_for(lambda: echo(identity_b["ipv4"]).close() is None, "offline regrant within confirmed map lease", seconds=5)
    wait_for(lambda: "lease_active=false" in command(a, "status") and "lease_active=false" in command(b, "status"), "monotonic lease expiration", seconds=35)
    assert denied(identity_b["ipv4"]), "expired map still allowed TCP"
    print("PASS: coordinator outage expires permissions on the packet path", flush=True)

    if relay:
        block_direct()
    coordinator = spawn("coordinator-restart", coordinator_args, directory, prefix=server_namespace)
    wait_for(lambda: "lease_active=true" in command(a, "status") and "lease_active=true" in command(b, "status"), "coordinator reconnection", seconds=15)
    wait_for(lambda: echo(identity_b["ipv4"]).close() is None, "TCP after coordinator restart", seconds=35)
    context = ssl.create_default_context(cafile=str(directory / "tls.pem"))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
    request = urllib.request.Request(origin + "/api/v1/devices/" + identity_b["id"], method="DELETE", headers={"Authorization": "Bearer " + owner_token.read_text().strip()})
    assert opener.open(request, timeout=5).status == 204
    wait_for(lambda: "peers=0" in command(a, "status") and agents[1].poll() is None and "lease_active=false" in command(b, "status"), "online device revocation")
    assert denied(identity_b["ipv4"])
    print("PASS: restart recovery and online device revocation", flush=True)


with tempfile.TemporaryDirectory(prefix="portal-managed-") as temp:
    directory = Path(temp)
    try:
        main(directory)
    except BaseException:
        for log in LOGS:
            print(f"--- {log.name} ---\n{log.read_text()[-12000:]}")
        raise
    finally:
        for process in reversed(PROCESSES):
            stop(process)
