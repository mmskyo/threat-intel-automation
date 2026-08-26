"""파일 해시 계산 (Phase 1 — 구현 완료)."""
from __future__ import annotations

import hashlib
from pathlib import Path


def compute_hashes(path: str | Path) -> dict[str, str]:
    path = Path(path)
    data = path.read_bytes()
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }
