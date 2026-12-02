"""Shared helpers for the isolated Portal system checks."""
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"


def require_isolated_user_namespace():
    assert os.geteuid() == 0 and Path("/proc/self/uid_map").read_text().split()[2] == "1", (
        "run in an isolated user namespace with unshare --user --map-root-user"
    )


def mount_private_system_paths():
    require_isolated_user_namespace()
    # Abort before writing to /etc or /run if the caller lacks a private mount namespace.
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    for path in ["/etc", "/run"]:
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=755", "tmpfs", path], check=True)


def enable_loopback():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)


def wait_for(check, description, seconds=12, interval=0.1):
    deadline = time.monotonic() + seconds
    last_error = None
    while time.monotonic() < deadline:
        try:
            if result := check():
                return result
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            last_error = error
        time.sleep(interval)
    raise AssertionError(f"timeout: {description}; last error: {last_error}")


def stop(process, timeout=5):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
