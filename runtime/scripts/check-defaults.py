#!/usr/bin/env python3
"""Check zero-argument startup without changing the host's /etc, /run or network.

cargo build -p portal-cli
unshare --user --map-root-user --net --mount python3 runtime/scripts/check-defaults.py
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import urllib.request
from urllib.parse import urlsplit

from system_checks import BIN as BUILD_BIN, enable_loopback, mount_private_system_paths, stop, wait_for

# Copy only the application to prove startup needs no adjacent runtime binary.
application_directory = tempfile.TemporaryDirectory(prefix="portal-single-binary-")
BIN = Path(application_directory.name) / "portal"
shutil.copy2(BUILD_BIN / "portal", BIN)
CLI = BIN
mount_private_system_paths()
enable_loopback()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
key = Path("/etc/portal/device.key")


def start_and_check(arguments, interface="portal0", port=51821, executable=BIN):
    with tempfile.TemporaryFile(mode="w+") as log:
        process = subprocess.Popen([str(executable), *arguments], stdout=log, stderr=log)
        try:
            def readiness():
                assert process.poll() is None, "runtime exited before readiness"
                token = Path("/run/portal.token").read_text().strip()
                output = os.pread(log.fileno(), 65536, 0).decode()
                links = [line.removeprefix("web panel: ") for line in output.splitlines() if line.startswith("web panel: ")]
                if not links:
                    return None
                assert len(links) == 1, "startup printed multiple panel addresses"
                login = urlsplit(links[0])
                assert not login.fragment and token not in output, "runtime log must not contain the local API token"
                assert login.hostname == "127.0.0.1" and login.port and login.scheme == "http"
                if port:
                    assert login.port == port, "startup link uses a different port"
                base = f"http://{login.netloc}"
                request = urllib.request.Request(base + "/api/v1/snapshot", headers={"Authorization": "Bearer " + token})
                with opener.open(request, timeout=1) as response:
                    return token, login, base, json.load(response)

            token, login, base, data = wait_for(readiness, "runtime readiness", seconds=10, interval=0.05)
            assert data["healthy"] and data["mode"] == "manual"
            assert data["interface"]["name"] == interface
            assert data["interface"]["addresses"] == []
            assert opener.open(base + "/", timeout=1).status == 200
            assert key.stat().st_size == 32 and key.stat().st_mode & 0o777 == 0o600
            assert key.parent.stat().st_mode & 0o777 == 0o700
            assert Path("/run/portal.token").stat().st_mode & 0o777 == 0o600
            if port == 51821:
                link = subprocess.run([str(CLI), "web"], capture_output=True, text=True, timeout=5)
                assert link.returncode == 0, f"CLI did not reuse the running agent: {link.stderr}"
                exported = urlsplit(link.stdout.strip())
                assert exported.fragment == "token=" + token and exported.netloc == login.netloc
            return data
        except BaseException:
            log.seek(0)
            print(log.read())
            raise
        finally:
            stop(process)
            assert not Path("/run/portal.token").exists(), "API token was not cleaned up"


first = start_and_check([])
assert first["interface"]["listen"] == "0.0.0.0:51820"
fingerprint = hashlib.sha256(key.read_bytes()).digest()
second = start_and_check(["run"])
assert second["interface"]["public_key"] == first["interface"]["public_key"]
assert hashlib.sha256(key.read_bytes()).digest() == fingerprint
print("PASS: bare startup and run use default TUN, UDP, API and token paths; random private key survives restart", flush=True)

start_and_check(["web"], executable=CLI)
start_and_check([], executable=CLI)
start_and_check(["start"], executable=CLI)
print("PASS: portal web, portal and portal start launch runtime without a pre-existing token; a second web command reuses the agent", flush=True)

config = Path("/etc/portal/runtime.json")
config.write_text("{}")
failed = subprocess.run([str(BIN), "run"], capture_output=True, text=True, timeout=10)
assert failed.returncode != 0 and "/etc/portal/device.json" in failed.stderr
assert not Path("/sys/class/net/portal0").exists(), "managed configuration silently fell back to manual mode"
print("PASS: default JSON configuration is discovered and missing enrollment does not start an unprotected manual agent", flush=True)

failed = subprocess.run([str(CLI), "web"], capture_output=True, text=True, timeout=10)
assert failed.returncode != 0 and "/etc/portal/device.json" in failed.stderr
assert not Path("/sys/class/net/portal0").exists(), "CLI ignored managed configuration"
failed = subprocess.run([str(CLI), "web", "--api", "127.0.0.1:51999"], capture_output=True, text=True, timeout=5)
assert failed.returncode != 0 and "portal start" in failed.stderr
assert not Path("/sys/class/net/portal0").exists(), "custom web command launched an unintended agent"
print("PASS: CLI respects managed configuration and does not auto-start for explicit API options", flush=True)

overridden = start_and_check(["run", "--tun", "custom0", "--listen", "127.0.0.1:51900", "--api-listen", "127.0.0.1:51901"], "custom0", 51901)
assert overridden["interface"]["listen"] == "127.0.0.1:51900"
assert overridden["interface"]["public_key"] == first["interface"]["public_key"]
print("PASS: explicit manual options override startup defaults", flush=True)

start_and_check(["run", "--api-listen", "127.0.0.1:0"], port=0)
print("PASS: startup logs omit the token and use the actual bound port; explicit web export uses the current token", flush=True)

key.unlink()
failed = subprocess.run([str(BIN), "run"], capture_output=True, text=True, timeout=10)
assert failed.returncode != 0 and "device key" in failed.stderr and not key.exists()
generated = subprocess.run([str(BIN), "keygen"], capture_output=True, text=True, check=True)
assert key.exists() and "public key:" in generated.stdout
unchanged = key.read_bytes()
failed = subprocess.run([str(BIN), "keygen"], capture_output=True, text=True)
assert failed.returncode != 0 and key.read_bytes() == unchanged
print("PASS: missing managed key is preserved for recovery; keygen has a default path and never overwrites a key", flush=True)
