"""Models/constants for P0-8 evidence capture (module:infra, non-production)."""

from __future__ import annotations

import hashlib
import json
import stat
import zipfile
from io import BytesIO
from pathlib import Path
from typing import Any

CAPTURE_SCHEMA = "p0-8-evidence-capture-v2"
LEGACY_CAPTURE_SCHEMA = "p0-8-evidence-capture-v1"
EXPECTED_REPOSITORY = "leesirleesirlee-star/Binary_Defect_Repairing_Engine"
EXPECTED_API_BASE = "https://api.github.com"
CAPTURE_TOOL_VERSION = "p0-8-capture-2"
REQUIRED_CONTEXTS = ("test", "modules")
REQUIRED_RAW_RESPONSES = (
    "raw/api/repo.json",
    "raw/api/run.json",
    "raw/api/jobs-1.json",
    "raw/api/artifacts-1.json",
    "raw/api/main-ref.json",
)
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_FILE_BYTES = 64 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ZIP_RATIO = 100.0
HEX40 = __import__("re").compile(r"^[0-9a-f]{40}$")
HEX64 = __import__("re").compile(r"^[0-9a-f]{64}$")
DIGEST_RE = __import__("re").compile(r"^sha256:[0-9a-f]{64}$")


class CaptureError(ValueError):
    pass


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_rel(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value.startswith("/") or "\\" in value:
        raise CaptureError(label + "_invalid")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CaptureError(label + "_invalid")
    return value


def parse_json_bytes(data: bytes, label: str) -> Any:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError(label + "_json_invalid") from exc


def extract_zip_safely(data: bytes, artifact_id: int, files_root: Path) -> list[dict[str, Any]]:
    """Extract regular files from an artifact zip with path/symlink/bomb checks."""
    files_root.mkdir(parents=True, exist_ok=True)
    try:
        archive = zipfile.ZipFile(BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise CaptureError("artifact_zip_invalid") from exc
    infos = archive.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise CaptureError("artifact_zip_too_many_entries")
    total = 0
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for info in infos:
        name = info.filename
        if info.flag_bits & 0x1:
            raise CaptureError("artifact_zip_encrypted")
        try:
            rel = safe_rel(name.rstrip("/") if info.is_dir() else name, "zip_entry")
        except CaptureError as exc:
            raise CaptureError("artifact_zip_path_invalid") from exc
        mode = (info.external_attr >> 16) & 0o170000
        if stat.S_ISLNK(mode):
            raise CaptureError("artifact_zip_symlink")
        if info.is_dir():
            continue
        if rel in seen:
            raise CaptureError("artifact_zip_duplicate_entry")
        seen.add(rel)
        if info.file_size > MAX_ZIP_FILE_BYTES:
            raise CaptureError("artifact_zip_file_too_large")
        if (
            info.compress_size > 0
            and info.file_size > 0
            and (info.file_size / info.compress_size) > MAX_ZIP_RATIO
        ):
            raise CaptureError("artifact_zip_ratio_too_high")
        total += info.file_size
        if total > MAX_ZIP_TOTAL_BYTES:
            raise CaptureError("artifact_zip_total_too_large")
        target_rel = "files/artifact-" + str(artifact_id) + "/" + rel
        target = files_root / target_rel.split("/", 1)[1]
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(info) as source, target.open("wb") as sink:
            written = 0
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_ZIP_FILE_BYTES:
                    raise CaptureError("artifact_zip_file_too_large")
                sink.write(chunk)
        out.append(
            {"path": target_rel, "bytes": target.stat().st_size, "sha256": sha256_file(target)}
        )
    return out
