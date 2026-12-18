"""Audio / video / document similarity detection — REPORT ONLY.

This module never deletes, moves, or modifies any file. It groups files
that look similar (metadata, size, duration, content hash-prefix, and
for documents text-shingle Jaccard) so a human can review them. Any
removal elsewhere must still go through perf_plus's cross-check gate;
similarity alone is not proof of duplication (e.g. two exports of the
same song at different bitrates are similar, not identical).

Stdlib only, bounded reads: hash-prefix reads at most 64 KiB per file,
document text extraction at most 1 MiB, directory scans are capped.
Duration is parsed only where stdlib-feasible without external tools
(WAV via ``wave``, MP4/MOV/M4A via the ``mvhd`` box); otherwise it is
labelled unavailable rather than guessed.
"""

import hashlib
import os
import re
import struct
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

AUDIO_EXTS = {".mp3", ".m4a", ".aac", ".wav", ".flac", ".ogg", ".opus",
              ".aiff", ".aif", ".wma"}
VIDEO_EXTS = {".mp4", ".mov", ".m4v", ".mkv", ".avi", ".webm", ".wmv",
              ".mpg", ".mpeg"}
DOCUMENT_EXTS = {".txt", ".md", ".markdown", ".csv", ".log", ".json",
                 ".html", ".htm", ".rtf", ".pdf", ".docx", ".odt",
                 ".doc", ".pages", ".epub"}

HASH_PREFIX_BYTES = 64 * 1024
TEXT_READ_BYTES = 1024 * 1024
MAX_SHINGLES = 20000
DEFAULT_THRESHOLD = 0.8


def classify_kind(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in AUDIO_EXTS:
        return "audio"
    if ext in VIDEO_EXTS:
        return "video"
    if ext in DOCUMENT_EXTS:
        return "document"
    return "other"


def _hash_prefix(path: str, limit: int = HASH_PREFIX_BYTES) -> Optional[str]:
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
    except OSError:
        return None
    return hashlib.sha256(data).hexdigest()[:32]


def _wav_duration(path: str) -> Optional[float]:
    try:
        import wave  # lazy, WAV only

        with wave.open(path, "rb") as wf:
            rate = wf.getframerate()
            if rate:
                return wf.getnframes() / float(rate)
    except Exception:
        return None
    return None


def _mp4_duration(path: str) -> Optional[float]:
    """Duration from mvhd box (version 0/1); scans top-level/moov boxes."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(4 * 1024 * 1024)
    except OSError:
        return None
    idx = data.find(b"mvhd")
    if idx < 0 or idx + 4 >= len(data):
        return None
    version = data[idx + 4]
    try:
        if version == 1:
            timescale, duration = struct.unpack(">IQ", data[idx + 4 + 20: idx + 4 + 32])
        else:
            timescale, duration = struct.unpack(">II", data[idx + 4 + 12: idx + 4 + 20])
    except struct.error:
        return None
    if not timescale:
        return None
    return duration / float(timescale)


def media_duration(path: str) -> Tuple[Optional[float], str]:
    """(duration_sec, source) — source labels how honest the value is."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".wav":
        dur = _wav_duration(path)
        return dur, "wav_header" if dur is not None else "unavailable"
    if ext in (".mp4", ".mov", ".m4v", ".m4a"):
        dur = _mp4_duration(path)
        return dur, "mvhd_box" if dur is not None else "unavailable"
    return None, "unavailable"  # mp3/flac/mkv/... need external tools; not guessed


_WORD_RE = re.compile(r"[a-z0-9]+")


def _extract_text(path: str) -> Tuple[str, str]:
    """(text, source). Best-effort, bounded; binary formats labelled."""
    ext = os.path.splitext(path)[1].lower()
    try:
        if ext in (".docx", ".odt", ".epub"):
            import zipfile  # lazy

            with zipfile.ZipFile(path) as zf:
                names = [n for n in zf.namelist()
                         if n.endswith(("document.xml", "content.xml",
                                        ".xhtml", ".html"))]
                chunks = []
                total = 0
                for name in names[:20]:
                    raw = zf.read(name)[:TEXT_READ_BYTES]
                    chunks.append(re.sub(r"<[^>]+>", " ",
                                         raw.decode("utf-8", "replace")))
                    total += len(raw)
                    if total >= TEXT_READ_BYTES:
                        break
            return " ".join(chunks), "zip_xml"
        with open(path, "rb") as fh:
            raw = fh.read(TEXT_READ_BYTES)
    except Exception:
        return "", "unavailable"
    if ext == ".pdf":
        # Crude literal-string extraction; compressed streams yield little.
        # Labelled estimated so callers do not over-trust the score.
        parts = re.findall(rb"\((?:\\.|[^()\\]){2,}\)\s*Tj", raw)
        text = b" ".join(p[1:p.rfind(b")")] for p in parts)
        return text.decode("latin-1", "replace"), "pdf_literal_estimated"
    text = raw.decode("utf-8", "replace")
    if ext in (".html", ".htm"):
        text = re.sub(r"<[^>]+>", " ", text)
    if ext == ".rtf":
        text = re.sub(r"\\[a-zA-Z]+-?\d*\s?|[{}]", " ", text)
    return text, "plain_text"


def text_shingles(text: str, width: int = 5) -> Set[Tuple[str, ...]]:
    """Word n-gram shingles; short docs fall back to word unigrams."""
    words = _WORD_RE.findall((text or "").lower())
    if len(words) < width:
        return {(w,) for w in words[:MAX_SHINGLES]}
    shingles = {tuple(words[i:i + width])
                for i in range(len(words) - width + 1)}
    if len(shingles) > MAX_SHINGLES:  # deterministic cap
        shingles = set(sorted(shingles)[:MAX_SHINGLES])
    return shingles


def jaccard(a: Set, b: Set) -> float:
    if not a and not b:
        return 0.0  # two empty docs are not evidence of similarity
    union = a | b
    return len(a & b) / len(union) if union else 0.0


def _name_tokens(path: str) -> Set[str]:
    stem = os.path.splitext(os.path.basename(path))[0].lower()
    stem = re.sub(r"\b(copy|final|v\d+|\(\d+\)|-\d+)\b", " ", stem)
    return set(_WORD_RE.findall(stem))


def file_metadata(path: str) -> Dict[str, Any]:
    """Bounded metadata for one file; includes private ``_shingles``."""
    kind = classify_kind(path)
    try:
        size = os.path.getsize(path)
    except OSError:
        size = None
    meta: Dict[str, Any] = {
        "path": path, "kind": kind,
        "ext": os.path.splitext(path)[1].lower(),
        "size_bytes": size,
        "hash_prefix": _hash_prefix(path) if size else None,
        "duration_sec": None, "duration_source": "unavailable",
        "text_source": None, "_shingles": set(),
        "name_tokens": _name_tokens(path),
    }
    if kind in ("audio", "video"):
        dur, src = media_duration(path)
        meta["duration_sec"] = round(dur, 3) if dur is not None else None
        meta["duration_source"] = src
    elif kind == "document":
        text, src = _extract_text(path)
        meta["text_source"] = src
        meta["_shingles"] = text_shingles(text)
        meta["shingle_count"] = len(meta["_shingles"])
    return meta


def _closeness(a: Optional[float], b: Optional[float]) -> Optional[float]:
    if a is None or b is None:
        return None
    if a == 0 and b == 0:
        return 1.0
    return 1.0 - abs(a - b) / max(a, b)


def similarity_score(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Score two metadata dicts. Same-kind only; reasons are explicit."""
    if a["kind"] != b["kind"] or a["kind"] == "other":
        return {"score": 0.0, "reasons": ["different_kind"]}
    reasons: List[str] = []
    same_prefix = bool(a.get("hash_prefix")) and \
        a["hash_prefix"] == b.get("hash_prefix")
    same_size = a.get("size_bytes") is not None and \
        a["size_bytes"] == b.get("size_bytes")
    if same_prefix and same_size:
        return {"score": 1.0,
                "reasons": ["identical_size_and_hash_prefix_64k"]}
    name_sim = jaccard(a.get("name_tokens") or set(),
                       b.get("name_tokens") or set())
    size_sim = _closeness(a.get("size_bytes"), b.get("size_bytes")) or 0.0

    if a["kind"] == "document":
        text_sim = jaccard(a.get("_shingles") or set(),
                           b.get("_shingles") or set())
        if a.get("_shingles") and b.get("_shingles"):
            score = 0.85 * text_sim + 0.10 * size_sim + 0.05 * name_sim
            reasons.append("text_shingle_jaccard=%.3f" % text_sim)
        else:
            # No extractable text (e.g. scanned PDF): metadata only,
            # capped below default threshold so it never auto-groups
            # on size/name alone at 0.8.
            score = min(0.7, 0.6 * size_sim + 0.4 * name_sim)
            reasons.append("no_extractable_text_metadata_only")
    else:  # audio / video
        dur_sim = _closeness(a.get("duration_sec"), b.get("duration_sec"))
        if dur_sim is not None:
            score = 0.55 * dur_sim + 0.30 * size_sim + 0.15 * name_sim
            reasons.append("duration_closeness=%.3f" % dur_sim)
        else:
            score = min(0.7, 0.7 * size_sim + 0.3 * name_sim)
            reasons.append("duration_unavailable_metadata_only")
        reasons.append("size_closeness=%.3f" % size_sim)
    if same_prefix:
        score = max(score, 0.9)
        reasons.append("identical_hash_prefix_64k")
    if name_sim:
        reasons.append("name_token_jaccard=%.3f" % name_sim)
    return {"score": round(min(1.0, score), 4), "reasons": reasons}


def find_similar_groups(paths: Iterable[str],
                        threshold: float = DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Group similar files (union-find over pairs >= threshold).

    REPORT ONLY: ``auto_delete`` is always False and no file is touched.
    """
    metas = []
    skipped = 0
    for path in paths:
        if classify_kind(path) == "other" or not os.path.isfile(path):
            skipped += 1
            continue
        metas.append(file_metadata(path))

    parent = list(range(len(metas)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    pairs: List[Dict[str, Any]] = []
    for i in range(len(metas)):
        for j in range(i + 1, len(metas)):
            result = similarity_score(metas[i], metas[j])
            if result["score"] >= threshold:
                parent[find(i)] = find(j)
                pairs.append({"a": metas[i]["path"], "b": metas[j]["path"],
                              "score": result["score"],
                              "reasons": result["reasons"]})

    by_root: Dict[int, List[int]] = {}
    for i in range(len(metas)):
        by_root.setdefault(find(i), []).append(i)

    groups = []
    for members in by_root.values():
        if len(members) < 2:
            continue
        files = []
        for i in members:
            m = {k: v for k, v in metas[i].items()
                 if not k.startswith("_") and k != "name_tokens"}
            files.append(m)
        files.sort(key=lambda f: f["path"])
        sizes = [f["size_bytes"] or 0 for f in files]
        member_paths = {f["path"] for f in files}
        groups.append({
            "kind": files[0]["kind"],
            "files": files,
            "pairs": [p for p in pairs
                      if p["a"] in member_paths and p["b"] in member_paths],
            # Estimate only: keeping the largest, others *might* be
            # redundant. Similar != identical; human review required.
            "reclaimable_bytes_estimate": sum(sizes) - max(sizes) if sizes else 0,
            "action": "report_only",
            "auto_delete": False,
        })
    groups.sort(key=lambda g: (-len(g["files"]),
                               g["files"][0]["path"] if g["files"] else ""))
    return {
        "action": "report_only",
        "auto_delete": False,
        "threshold": threshold,
        "scanned": len(metas),
        "skipped": skipped,
        "groups": groups,
        "note": "Similarity is not proof of duplication; review before "
                "any removal. This report never deletes files.",
    }


def scan_directory(root: str, max_files: int = 5000,
                   threshold: float = DEFAULT_THRESHOLD) -> Dict[str, Any]:
    """Bounded recursive scan (no symlink-dir following), report only."""
    paths: List[str] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames
                             if not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            if classify_kind(name) == "other":
                continue
            if len(paths) >= max_files:
                truncated = True
                break
            paths.append(os.path.join(dirpath, name))
        if truncated:
            break
    report = find_similar_groups(paths, threshold=threshold)
    report["root"] = root
    report["truncated"] = truncated
    report["max_files"] = max_files
    return report
