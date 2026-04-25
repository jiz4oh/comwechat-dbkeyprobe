#!/usr/bin/env python3
"""Inject DbKeyProbe into running comwechat containers and collect DB key metadata."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent
PROBE_DLL = REPO_ROOT / "build" / "DbKeyProbe.dll"
PROBE_INJECTOR = REPO_ROOT / "build" / "DbKeyProbeInjector.exe"
STATE_DIR = REPO_ROOT / ".wxprobe"
CATALOG_PATH = STATE_DIR / "catalog.json"
WECHAT_FILES_LINUX = "/home/user/.wine/drive_c/users/user/My Documents/WeChat Files"
API_URL = "http://127.0.0.1:18888/api/"


def run(command: list[str], *, check: bool = True) -> str:
    completed = subprocess.run(
        command,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or f"exit code {completed.returncode}"
        raise RuntimeError(f"{' '.join(command)} failed: {detail}")
    return completed.stdout.strip()


def docker_json(command: list[str]) -> Any:
    output = run(command)
    try:
        return json.loads(output)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON from {' '.join(command)}: {output}") from exc


def discover_containers(prefix: str) -> list[str]:
    names = run(["docker", "ps", "--format", "{{.Names}}"]).splitlines()
    containers = sorted(name.strip() for name in names if name.strip().startswith(prefix))
    if not containers:
        raise RuntimeError(f"no running containers match prefix {prefix!r}")
    return containers


def ensure_probe_binaries() -> None:
    missing = [str(path) for path in (PROBE_DLL, PROBE_INJECTOR) if not path.exists()]
    if missing:
        joined = ", ".join(missing)
        raise RuntimeError(f"missing probe binaries: {joined}. Run ./build.sh first.")


def copy_probe_files(container: str) -> None:
    run(["docker", "exec", container, "mkdir", "-p", "/dbkeyprobe"])
    run(["docker", "cp", str(PROBE_DLL), f"{container}:/dbkeyprobe/DbKeyProbe.dll"])
    run(["docker", "cp", str(PROBE_INJECTOR), f"{container}:/dbkeyprobe/DbKeyProbeInjector.exe"])


def inject_probe(container: str, wait_ms: int) -> str:
    return run(
        [
            "docker",
            "exec",
            container,
            "wine",
            "/dbkeyprobe/DbKeyProbeInjector.exe",
            "--dll",
            "/dbkeyprobe/DbKeyProbe.dll",
            "--wait-ms",
            str(wait_ms),
        ]
    )


def inspect_mounts(container: str) -> list[dict[str, Any]]:
    payload = docker_json(["docker", "inspect", container])
    if not payload:
        raise RuntimeError(f"docker inspect returned no data for {container}")
    return payload[0].get("Mounts", [])


def container_path_to_host_path(container_path: str, mounts: list[dict[str, Any]]) -> Path:
    target = PurePosixPath(container_path)
    best_match: tuple[int, Path] | None = None
    for mount in mounts:
        destination = mount.get("Destination")
        source = mount.get("Source")
        if not destination or not source:
            continue
        destination_path = PurePosixPath(destination)
        try:
            relative = target.relative_to(destination_path)
        except ValueError:
            continue
        host_path = Path(source).joinpath(*relative.parts)
        rank = len(destination_path.parts)
        if best_match is None or rank > best_match[0]:
            best_match = (rank, host_path)
    if best_match is None:
        raise RuntimeError(f"cannot map container path to host path: {container_path}")
    return best_match[1]


def find_db_key_path(container: str) -> str:
    output = run(
        [
            "docker",
            "exec",
            container,
            "find",
            WECHAT_FILES_LINUX,
            "-maxdepth",
            "4",
            "-name",
            "db_key.json",
            "-print",
        ]
    )
    paths = [line.strip() for line in output.splitlines() if line.strip()]
    if not paths:
        raise RuntimeError(f"{container} has no db_key.json under {WECHAT_FILES_LINUX}")
    if len(paths) > 1:
        joined = ", ".join(paths)
        raise RuntimeError(f"{container} has multiple db_key.json files: {joined}")
    return paths[0]


def get_db_handles(container: str) -> list[dict[str, Any]]:
    payload = docker_json(
        [
            "docker",
            "exec",
            container,
            "curl",
            "-s",
            "--get",
            API_URL,
            "--data-urlencode",
            "type=32",
        ]
    )
    data = payload.get("data")
    if not isinstance(data, list):
        raise RuntimeError(f"unexpected handle payload from {container}: {payload}")
    return data


def list_disk_databases(host_msg_dir: Path) -> list[str]:
    databases: list[str] = []
    for path in sorted(host_msg_dir.rglob("*.db")):
        relative = path.relative_to(host_msg_dir).as_posix()
        if relative.startswith("exported/"):
            continue
        databases.append(relative)
    return databases


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def probe_container(container: str, wait_ms: int) -> dict[str, Any]:
    mounts = inspect_mounts(container)
    copy_probe_files(container)
    inject_output = inject_probe(container, wait_ms)

    db_key_linux_path = find_db_key_path(container)
    db_key_host_path = container_path_to_host_path(db_key_linux_path, mounts).resolve()
    db_key_data = json.loads(db_key_host_path.read_text(encoding="utf-8"))
    host_msg_dir = db_key_host_path.parent.resolve()

    handles = get_db_handles(container)
    handle_databases = sorted({str(item.get("db_name", "")).strip() for item in handles if str(item.get("db_name", "")).strip()})
    disk_databases = list_disk_databases(host_msg_dir)

    return {
        "container": container,
        "wxid": db_key_data.get("wxid"),
        "db_key_json": str(db_key_host_path),
        "key": db_key_data.get("key"),
        "host_msg_dir": str(host_msg_dir),
        "inject_output": inject_output.splitlines(),
        "handle_databases": handle_databases,
        "disk_databases": disk_databases,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inject DbKeyProbe into running comwechat containers and export db_key.json metadata."
    )
    parser.add_argument(
        "--prefix",
        default="comwechat",
        help="Container name prefix to scan.",
    )
    parser.add_argument(
        "--wait-ms",
        default=15000,
        type=int,
        help="Milliseconds to wait for WeChat after injection.",
    )
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    ensure_probe_binaries()
    containers = discover_containers(args.prefix)
    catalog = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "containers": {},
    }

    for container in containers:
        catalog["containers"][container] = probe_container(container, args.wait_ms)

    write_json(CATALOG_PATH, catalog)

    for container in containers:
        entry = catalog["containers"][container]
        print(f"{container}: {entry['wxid']} {entry['db_key_json']}", file=sys.stderr)
        print(f"  handles={len(entry['handle_databases'])} disk={len(entry['disk_databases'])}", file=sys.stderr)
    print(str(CATALOG_PATH))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
