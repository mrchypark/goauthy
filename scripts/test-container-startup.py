#!/usr/bin/env python3
"""Start a production image with fresh state and require /readyz to return 204."""

import base64
import http.client
import io
import json
import secrets
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import uuid


def docker(*args, check=True):
    return subprocess.run(
        ["docker", *args], check=check, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def random_secret():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def secret_archive():
    contents = {
        "secrets/master-keys/smoke": random_secret(),
        "secrets/oauth-hmac": random_secret(),
        "secrets/bootstrap-client": random_secret(),
    }
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name in ("secrets", "secrets/master-keys"):
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.uid = info.gid = 65532
            tar.addfile(info)
        for name, value in contents.items():
            data = (value + "\n").encode("ascii")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            info.uid = info.gid = 65532
            tar.addfile(info, io.BytesIO(data))
    return archive.getvalue()


def fail(message):
    raise RuntimeError(message)


def print_error_logs(container):
    result = docker("logs", container, check=False)
    for line in (result.stdout + result.stderr).splitlines():
        if "ERROR" in line:
            print(line, file=sys.stderr)


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} IMAGE", file=sys.stderr)
        return 2
    image = sys.argv[1]
    image_info = json.loads(docker("image", "inspect", image).stdout)[0]
    image_user = image_info["Config"].get("User", "")
    if not image_user or image_user.split(":", 1)[0] in {"0", "root"}:
        fail("image default user must be non-root")

    container = f"goauthy-startup-smoke-{uuid.uuid4().hex}"
    created = False
    try:
        docker(
            "create", "--name", container,
            "--tmpfs", "/data:rw,uid=65532,gid=65532,mode=0755",
            "-p", "127.0.0.1::8080",
            "--env", "GOAUTHY_RHIZA_PROFILE=standalone",
            "--env", "GOAUTHY_CLUSTER_ID=container-startup-smoke",
            "--env", "GOAUTHY_NODE_ID=container-startup-smoke-0",
            "--env", "GOAUTHY_DATA_DIR=/data",
            "--env", "GOAUTHY_MASTER_KEY_DIR=/secrets/master-keys",
            "--env", "GOAUTHY_ACTIVE_MASTER_KEY_ID=smoke",
            "--env", "GOAUTHY_OAUTH_HMAC_SECRET_FILE=/secrets/oauth-hmac",
            "--env", "GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE=/secrets/bootstrap-client",
            "--env", "GOAUTHY_ISSUER=http://localhost:8080",
            "--env", "GOAUTHY_LISTEN_ADDR=0.0.0.0:8080", image,
        )
        created = True
        subprocess.run(
            ["docker", "cp", "-a", "-", f"{container}:/"], input=secret_archive(),
            capture_output=True, check=True,
        )
        docker("start", container)

        details = json.loads(docker("inspect", container).stdout)[0]
        port = details["NetworkSettings"]["Ports"]["8080/tcp"][0]["HostPort"]
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            running = docker("inspect", "--format", "{{.State.Running}}", container).stdout.strip()
            if running != "true":
                print_error_logs(container)
                fail("container exited before readiness")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=1) as response:
                    if response.status == 204:
                        print("container startup smoke check passed")
                        return 0
            except (urllib.error.URLError, http.client.HTTPException, ConnectionError, TimeoutError):
                pass
            time.sleep(0.5)
        if docker("inspect", "--format", "{{.State.Running}}", container).stdout.strip() != "true":
            print_error_logs(container)
            fail("container exited before readiness")
        fail("container did not become ready within 60 seconds")
    finally:
        if created:
            docker("rm", "-f", container, check=False)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError:
        print("container startup smoke check failed: docker command failed", file=sys.stderr)
        sys.exit(1)
    except (RuntimeError, json.JSONDecodeError) as error:
        print(f"container startup smoke check failed: {error}", file=sys.stderr)
        sys.exit(1)
