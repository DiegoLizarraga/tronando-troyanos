import os
import json
import math
import hashlib
import threading
from pathlib import Path
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Optional


SIGNATURES_FILE = Path(__file__).parent / "signatures.json"


def _load_signatures() -> dict:
    with open(SIGNATURES_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def _md5(path: Path) -> str:
    h = hashlib.md5()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except (PermissionError, OSError):
        return ""
    return h.hexdigest()


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _read_sample(path: Path, size: int = 65536) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(size)
    except (PermissionError, OSError):
        return b""


@dataclass
class ScanResult:
    path: str
    status: str          # "clean", "suspicious", "threat"
    reasons: list[str] = field(default_factory=list)
    severity: int = 0    # 0=clean, 1=low, 2=medium, 3=high


class Scanner:
    def __init__(self):
        self.sigs = _load_signatures()
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def _is_stopped(self) -> bool:
        return self._stop_event.is_set()

    # ── signature checks ────────────────────────────────────────────────────

    def _check_hash(self, path: Path) -> Optional[str]:
        digest = _md5(path)
        if digest and digest in self.sigs.get("hashes", []):
            return f"Hash conocido de malware: {digest}"
        return None

    def _check_extension(self, path: Path) -> Optional[str]:
        ext = path.suffix.lower()
        if ext in self.sigs.get("extensions_suspicious", []):
            return f"Extensión potencialmente peligrosa: {ext}"
        return None

    # ── heuristic checks ────────────────────────────────────────────────────

    def _check_strings(self, data: bytes) -> list[str]:
        found = []
        try:
            text = data.decode("utf-8", errors="ignore").lower()
        except Exception:
            return found
        for pattern in self.sigs.get("strings_suspicious", []):
            if pattern.lower() in text:
                found.append(f"Cadena sospechosa: '{pattern}'")
        return found

    def _check_entropy(self, data: bytes) -> Optional[str]:
        threshold = self.sigs.get("entropy_threshold", 7.0)
        if len(data) < 256:
            return None
        entropy = _shannon_entropy(data)
        if entropy >= threshold:
            return f"Alta entropía ({entropy:.2f}) — posible cifrado o empaquetado"
        return None

    def _check_double_extension(self, path: Path) -> Optional[str]:
        name = path.name.lower()
        dangerous = self.sigs.get("extensions_suspicious", [])
        parts = name.split(".")
        if len(parts) >= 3:
            second_last = f".{parts[-2]}"
            if second_last in dangerous:
                return f"Doble extensión sospechosa: {path.name}"
        return None

    # ── main scan ────────────────────────────────────────────────────────────

    def scan_file(self, path: str | Path) -> ScanResult:
        path = Path(path)
        result = ScanResult(path=str(path), status="clean")

        if not path.is_file():
            result.status = "error"
            result.reasons.append("No es un archivo válido")
            return result

        # signature: hash
        if hit := self._check_hash(path):
            result.reasons.append(hit)
            result.severity = 3

        # signature: extension
        if hit := self._check_extension(path):
            result.reasons.append(hit)
            result.severity = max(result.severity, 1)

        # heuristic: double extension
        if hit := self._check_double_extension(path):
            result.reasons.append(hit)
            result.severity = max(result.severity, 2)

        # heuristic: strings + entropy on raw bytes
        data = _read_sample(path)
        if data:
            string_hits = self._check_strings(data)
            result.reasons.extend(string_hits)
            if string_hits:
                result.severity = max(result.severity, 2)

            if hit := self._check_entropy(data):
                result.reasons.append(hit)
                result.severity = max(result.severity, 1)

        if result.severity >= 3:
            result.status = "threat"
        elif result.severity >= 1:
            result.status = "suspicious"
        else:
            result.status = "clean"

        return result

    def scan_directory(
        self,
        directory: str | Path,
        callback: Callable[[ScanResult], None] | None = None,
        progress: Callable[[int, int], None] | None = None,
    ) -> list[ScanResult]:
        self._stop_event.clear()
        directory = Path(directory)
        files = [p for p in directory.rglob("*") if p.is_file()]
        results = []
        total = len(files)

        for i, file_path in enumerate(files):
            if self._is_stopped():
                break
            result = self.scan_file(file_path)
            results.append(result)
            if callback:
                callback(result)
            if progress:
                progress(i + 1, total)

        return results
