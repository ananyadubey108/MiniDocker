
#!/usr/bin/env python3

import json
import os
import re
import secrets
import hmac
import subprocess
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

BASE = Path("/var/lib/minidocker")
CGROUP = Path("/sys/fs/cgroup/minidocker-test")
ROOT = Path(__file__).resolve().parent.parent
RUNTIME = ROOT / "mydocker"

HOST = "127.0.0.1"
PORT = 3000
TOKEN = secrets.token_urlsafe(32)

MAX_CONTAINERS = 20
MAX_BODY = 4096


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return None


def read_number(path):
    value = read_text(path)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def find_container_pid(container_id):
    target = f"/minidocker-test/container{container_id}"

    try:
        entries = os.scandir("/proc")
    except OSError:
        return None

    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue

            pid = int(entry.name)
            cgroup_text = read_text(f"/proc/{pid}/cgroup")

            if not cgroup_text:
                continue

            matches = any(
                line.split(":", 2)[-1].rstrip("/") == target
                for line in cgroup_text.splitlines()
            )

            if not matches:
                continue

            status = read_text(f"/proc/{pid}/status")

            if not status:
                continue

            for line in status.splitlines():
                if line.startswith("NSpid:"):
                    parts = line.split()[1:]

                    if len(parts) >= 2 and parts[-1] == "1":
                        return pid

    return None


def get_cpu_usage(container_id):
    content = read_text(
        CGROUP / f"container{container_id}" / "cpu.stat"
    )

    if content is None:
        return None

    for line in content.splitlines():
        parts = line.split()

        if len(parts) == 2 and parts[0] == "usage_usec":
            try:
                return int(parts[1])
            except ValueError:
                return None

    return None


def get_container(container_id):
    pid = find_container_pid(container_id)
    group = CGROUP / f"container{container_id}"

    layer = BASE / "layers" / f"container{container_id}"
    volume = BASE / "volumes" / f"container{container_id}"

    exists = (
        pid is not None
        or group.exists()
        or layer.exists()
        or volume.exists()
    )

    if not exists:
        return None

    cpu_limit = None
    memory_limit = None

    cpu_text = read_text(group / "cpu.max")

    if cpu_text:
        parts = cpu_text.split()

        if len(parts) == 2 and parts[0] != "max":
            try:
                cpu_limit = round(
                    int(parts[0]) * 100 / int(parts[1]), 2
                )
            except (ValueError, ZeroDivisionError):
                pass

    memory_text = read_text(group / "memory.max")

    if memory_text and memory_text != "max":
        try:
            memory_limit = round(
                int(memory_text) / (1024 * 1024), 2
            )
        except ValueError:
            pass

    memory_usage = read_number(group / "memory.current")
    process_count = read_number(group / "pids.current")

    return {
        "id": container_id,
        "name": f"container{container_id}",
        "status": "RUNNING" if pid else "STOPPED",
        "pid": pid,
        "ip": f"10.200.1.{container_id + 1}",
        "cpu_limit_percent": cpu_limit,
        "memory_limit_mib": memory_limit,
        "memory_usage_mib": (
            round(memory_usage / (1024 * 1024), 3)
            if memory_usage is not None else None
        ),
        "processes": process_count,
        "cpu_usage_usec": get_cpu_usage(container_id),
        "overlay_exists": (layer / "upper").is_dir(),
        "volume_exists": volume.is_dir(),
    }


def all_containers():
    results = []

    for container_id in range(1, MAX_CONTAINERS + 1):
        container = get_container(container_id)

        if container is not None:
            results.append(container)

    return results


def run_runtime(arguments):
    try:
        result = subprocess.run(
            [str(RUNTIME), *arguments],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )

        output = (result.stdout + result.stderr)[-6000:]

        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "output": output,
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "output": "Operation timed out.",
        }

    except OSError as exc:
        return {
            "success": False,
            "output": str(exc),
        }


class Handler(BaseHTTPRequestHandler):

    server_version = "MiniDockerDashboard/1.0"

    def log_message(self, fmt, *args):
        print(
            f"[{self.log_date_time_string()}] "
            f"{self.address_string()} {fmt % args}",
            flush=True,
        )

    def send_json(self, status, data):
        payload = json.dumps(data).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'")
        self.end_headers()
        self.wfile.write(payload)

    def allowed_host(self):
        host = self.headers.get("Host", "")
        return host in (
            f"127.0.0.1:{PORT}",
            f"localhost:{PORT}",
        )

    def allowed_origin(self):
        origin = self.headers.get("Origin")

        if origin is None:
            return True

        return origin in (
            f"http://127.0.0.1:{PORT}",
            f"http://localhost:{PORT}",
        )

    def authorized(self):
        supplied = self.headers.get("X-MiniDocker-Token", "")

        return (
            self.allowed_host()
            and self.allowed_origin()
            and hmac.compare_digest(supplied, TOKEN)
        )

    def do_GET(self):
        if not self.authorized():
            self.send_json(403, {"error": "Unauthorized"})
            return

        path = urlsplit(self.path).path

        if path == "/api/health":
            self.send_json(200, {
                "status": "ok",
                "service": "MiniDocker Dashboard",
            })

        elif path == "/api/containers":
            self.send_json(200, {
                "containers": all_containers(),
                "timestamp": time.time(),
            })

        elif re.fullmatch(r"/api/containers/\d+", path):
            container_id = int(path.rsplit("/", 1)[-1])

            if not 1 <= container_id <= MAX_CONTAINERS:
                self.send_json(400, {
                    "error": "Invalid container ID"
                })
                return

            container = get_container(container_id)

            if container is None:
                self.send_json(404, {
                    "error": "Container not found"
                })
                return

            self.send_json(200, container)

        else:
            self.send_json(404, {
                "error": "Endpoint not found"
            })

    def do_POST(self):
        if not self.authorized():
            self.send_json(403, {"error": "Unauthorized"})
            return

        path = urlsplit(self.path).path

        match = re.fullmatch(
            r"/api/containers/(\d+)/(update|start|stop|restart)",
            path,
        )

        if not match:
            self.send_json(404, {
                "error": "Endpoint not found"
            })
            return

        container_id = int(match.group(1))
        action = match.group(2)

        if not 1 <= container_id <= MAX_CONTAINERS:
            self.send_json(400, {
                "error": "Invalid container ID"
            })
            return

        length_header = self.headers.get("Content-Length")

        try:
            length = int(length_header)
        except (TypeError, ValueError):
            self.send_json(400, {
                "error": "Valid Content-Length required"
            })
            return

        if length < 0 or length > MAX_BODY:
            self.send_json(413, {
                "error": "Invalid request size"
            })
            return

        try:
            body = json.loads(
                self.rfile.read(length).decode("utf-8")
            )
        except (ValueError, UnicodeError):
            self.send_json(400, {
                "error": "Invalid JSON"
            })
            return

        if not isinstance(body, dict):
            self.send_json(400, {
                "error": "JSON object required"
            })
            return

        container = get_container(container_id)

        if container is None:
            self.send_json(404, {
                "error": "Container not found"
            })
            return

        if action == "update":
            if container["status"] != "RUNNING":
                self.send_json(409, {
                    "error": "Container must be running"
                })
                return

            if not body or any(
                key not in ("cpu", "memory")
                for key in body
            ):
                self.send_json(400, {
                    "error": "Use cpu and/or memory"
                })
                return

            args = ["update", str(container_id)]

            if "cpu" in body:
                cpu = body["cpu"]

                if type(cpu) is not int or not 1 <= cpu <= 100:
                    self.send_json(400, {
                        "error": "CPU must be 1-100"
                    })
                    return

                args += ["--cpu", str(cpu)]

            if "memory" in body:
                memory = body["memory"]

                if (
                    type(memory) is not int
                    or not 16 <= memory <= 4096
                ):
                    self.send_json(400, {
                        "error": "Memory must be 16-4096 MiB"
                    })
                    return

                args += ["--memory", f"{memory}M"]

        else:
            if body:
                self.send_json(400, {
                    "error": "No parameters expected"
                })
                return

            if action == "start" and container["status"] == "RUNNING":
                self.send_json(409, {
                    "error": "Container already running"
                })
                return

            if action == "stop" and container["status"] != "RUNNING":
                self.send_json(409, {
                    "error": "Container already stopped"
                })
                return

            args = [action, str(container_id)]

        result = run_runtime(args)

        self.send_json(
            200 if result["success"] else 500,
            result,
        )


def main():
    if os.geteuid() != 0:
        raise SystemExit(
            "Run using: sudo python3 dashboard/server.py"
        )

    if not RUNTIME.is_file():
        raise SystemExit(
            f"MiniDocker executable not found: {RUNTIME}"
        )

    print("\n========== MINIDOCKER DASHBOARD API ==========")
    print(f"Server : http://{HOST}:{PORT}")
    print(f"Token  : {TOKEN}")
    print("Use this token only on your local machine.")
    print("Press Ctrl+C to stop the server.\n", flush=True)

    server = ThreadingHTTPServer((HOST, PORT), Handler)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard backend...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
