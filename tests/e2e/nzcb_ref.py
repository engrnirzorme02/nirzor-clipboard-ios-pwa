#!/usr/bin/env python3
"""Independent Python oracle for NZCB v2 binary envelopes & SHA-256-JCS-V1 payloads.

Zero dependency on repository JS/TS source code. Uses Python stdlib + `cryptography`
(`PBKDF2HMAC(SHA256)` + `AESGCM`) to cross-verify interoperability with Web Crypto,
Node.js `node:crypto`, and future Android Kotlin (`javax.crypto`).
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import struct
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Envelope constants matching PROJECT.md / src/types.ts
NZCB_MAGIC = b"NZCB"
NZCB_VERSION = 0x02
NZCB_KDF_PBKDF2_SHA256 = 0x01
NZCB_KDF_ANDROID_KEYSTORE = 0x02
NZCB_DEFAULT_ITERATIONS = 600_000
NZCB_HEADER_BYTES = 38
NZCB_SALT_BYTES = 16
NZCB_IV_BYTES = 12
NZCB_TAG_BYTES = 16
NZCB_MIN_BYTES = NZCB_HEADER_BYTES + NZCB_TAG_BYTES  # 54 bytes
NZCB_MAX_BYTES = 25 * 1024 * 1024  # 25 MiB
NZCB_MIN_ITERATIONS = 100_000
NZCB_MAX_ITERATIONS = 2_000_000
LEGACY_ENC_MIN_BYTES = 28  # 12B IV + 16B tag

VALID_CLIP_SOURCES = frozenset({"KEYBOARD", "CLIPBOARD", "SHARE_INTENT", "ACCESSIBILITY"})
VALID_SENSITIVITY_LEVELS = frozenset({"NORMAL", "SENSITIVE", "EXCLUDED"})
VALID_SYNC_STATES = frozenset({"LOCAL_ONLY", "QUEUED", "SYNCED", "CONFLICT", "FAILED"})
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MAX_SAFE_INT = (1 << 53) - 1

# Verified 3-way deterministic vector (OpenJDK 21 / Node 22 Web Crypto / node:crypto)
# Source: explorer_survey_3/handoff.md §1.2
JAVA21_VECTOR_PASSPHRASE = "বাংলা-Passphrase-2026!@#"
JAVA21_VECTOR_SALT = bytes(range(1, 17))
JAVA21_VECTOR_IV = bytes(range(21, 33))
JAVA21_VECTOR_ITERATIONS = 600_000
JAVA21_VECTOR_PLAINTEXT = '{"schemaVersion":2,"clips":[{"content":"ওটিপি 123456"}]}'.encode("utf-8")
JAVA21_VECTOR_CT_AND_TAG_HEX = (
    "d25c831367d5accf6514759aeaf828644800311ac0d4a6fa02ba3db1723a9b48"
    "ecbaff4402a019b44d41f2ece2c1429363fdf5846e2c7d4054b5bd21032c49e8"
    "d1cf7d4d092c7c8619c5cf485215404675c1"
)
# Legacy PR #2 empty checksum vector: first 16 hex of SHA-256("[][]")
LEGACY_EMPTY_SHA256_PREFIX = "821bf06b4dcb406e"


class NzcbRefError(ValueError):
    """Typed oracle error aligned with src/types.ts `NzcbErrorCode`."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


@dataclass(frozen=True)
class ParsedHeader:
    magic: bytes
    version: int
    kdf_id: int
    iterations: int
    salt: bytes
    iv: bytes
    raw_header: bytes


@dataclass
class BackupCheckResult:
    valid: bool
    schema_version: int | None = None
    is_legacy_v1: bool = False
    checksum_valid: bool | None = None
    normalized_payload: dict[str, Any] | None = None
    warnings: list[str] | None = None
    error: str | None = None


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_nonneg_int(value: Any) -> bool:
    return _is_strict_int(value) and 0 <= value <= MAX_SAFE_INT


def _utf16_sort_key(key: str) -> bytes:
    """Sort key matching JS `Array.prototype.sort()` & Kotlin `String.compareTo()`."""
    return key.encode("utf-16-be")


def _encode_jcs_string(value: str) -> str:
    """RFC 8259 JSON string encoding without escaping '/' or non-ASCII chars."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0D:
            out.append("\\r")
        elif code == 0x09:
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        elif 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"Unpaired UTF-16 surrogate in string: U+{code:04X}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonicalize_json(value: Any) -> str:
    """Deterministic `SHA-256-JCS-V1` serializer (UTF-16 key sort, `/` unescaped)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise ValueError(f"Integer outside JS safe range: {value}")
        return str(value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"Non-finite float not permitted: {value}")
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) <= MAX_SAFE_INT:
            return str(int(value))
        raise ValueError(f"Non-integer float unsupported by strict JCS integer check: {value}")
    if isinstance(value, str):
        return _encode_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize_json(item) for item in value) + "]"
    if isinstance(value, dict):
        for k in value.keys():
            if not isinstance(k, str):
                raise ValueError(f"Object key must be str, got {type(k).__name__}")
        parts: list[str] = []
        for k in sorted(value.keys(), key=_utf16_sort_key):
            v = value[k]
            parts.append(f"{_encode_jcs_string(k)}:{canonicalize_json(v)}")
        return "{" + ",".join(parts) + "}"
    raise ValueError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def sha256_hex(data: str | bytes | bytearray) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    return hashlib.sha256(raw).hexdigest()


def compute_normalized_hash(text: str) -> str:
    normalized = unicodedata.normalize("NFC", text).strip()
    return sha256_hex(normalized)


def generate_short_code(uuid_str: str | None = None) -> str:
    uid = (uuid_str or str(uuid.uuid4())).replace("-", "")
    return f"CLP-{uid[:5].upper()}"


def normalize_tags(tags: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in tags:
        clean = unicodedata.normalize("NFC", raw).strip().lower()
        if clean and clean not in seen:
            seen.add(clean)
            result.append(clean)
    return result


def compute_payload_checksum(payload: dict[str, Any]) -> str:
    without_checksum = {k: v for k, v in payload.items() if k != "checksum"}
    return sha256_hex(canonicalize_json(without_checksum))


def build_header(iterations: int, salt: bytes, iv: bytes, kdf_id: int = NZCB_KDF_PBKDF2_SHA256, version: int = NZCB_VERSION) -> bytes:
    if len(salt) != NZCB_SALT_BYTES:
        raise ValueError(f"Salt must be {NZCB_SALT_BYTES} bytes, got {len(salt)}")
    if len(iv) != NZCB_IV_BYTES:
        raise ValueError(f"IV must be {NZCB_IV_BYTES} bytes, got {len(iv)}")
    if not (0 <= iterations <= 0xFFFFFFFF):
        raise NzcbRefError("invalid_iterations", f"Iterations out of uint32 range: {iterations}")
    return NZCB_MAGIC + bytes([version, kdf_id]) + struct.pack(">I", iterations) + salt + iv


def parse_header(data: bytes, *, min_iterations: int = NZCB_MIN_ITERATIONS, max_iterations: int = NZCB_MAX_ITERATIONS) -> ParsedHeader:
    size = len(data)
    if size > NZCB_MAX_BYTES:
        raise NzcbRefError("file_too_large", f"File size {size} exceeds max {NZCB_MAX_BYTES}")
    if size < NZCB_MIN_BYTES:
        if size >= LEGACY_ENC_MIN_BYTES and not data.startswith(NZCB_MAGIC):
            raise NzcbRefError("legacy_enc_unsupported", "Legacy .enc format without NZCB magic is unsupported in PWA")
        raise NzcbRefError("file_too_small", f"File size {size} < minimum {NZCB_MIN_BYTES} bytes")

    magic = data[0:4]
    if magic != NZCB_MAGIC:
        if size >= LEGACY_ENC_MIN_BYTES:
            raise NzcbRefError("legacy_enc_unsupported", "Missing NZCB magic (possible legacy .enc backup)")
        raise NzcbRefError("invalid_magic", f"Invalid magic bytes: {magic!r}")

    version = data[4]
    if version != NZCB_VERSION:
        raise NzcbRefError("unsupported_version", f"Unsupported NZCB version: 0x{version:02x}")

    kdf_id = data[5]
    if kdf_id == NZCB_KDF_ANDROID_KEYSTORE:
        raise NzcbRefError("keystore_backup_unsupported", "Device-bound Android Keystore backup (kdfId=0x02) cannot be opened in browser")
    if kdf_id != NZCB_KDF_PBKDF2_SHA256:
        raise NzcbRefError("unsupported_kdf", f"Unsupported KDF id: 0x{kdf_id:02x}")

    (iterations,) = struct.unpack(">I", data[6:10])
    if iterations < min_iterations or iterations > max_iterations:
        raise NzcbRefError(
            "invalid_iterations",
            f"Iterations {iterations} outside bounds [{min_iterations}, {max_iterations}]",
        )

    salt = data[10:26]
    iv = data[26:38]
    raw_header = data[0:38]
    return ParsedHeader(magic, version, kdf_id, iterations, salt, iv, raw_header)


def derive_key_pbkdf2_sha256(passphrase: str, salt: bytes, iterations: int) -> bytes:
    normalized = unicodedata.normalize("NFC", passphrase)
    if not normalized:
        raise NzcbRefError("empty_passphrase", "Passphrase must not be empty")
    pass_bytes = normalized.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(pass_bytes)


def encrypt_nzcb(
    plaintext: bytes,
    passphrase: str,
    *,
    iterations: int = NZCB_DEFAULT_ITERATIONS,
    salt: bytes | None = None,
    iv: bytes | None = None,
) -> bytes:
    if not unicodedata.normalize("NFC", passphrase):
        raise NzcbRefError("empty_passphrase", "Passphrase must not be empty")
    if iterations < 1 or iterations > 0xFFFFFFFF:
        raise NzcbRefError("invalid_iterations", f"Invalid iteration count: {iterations}")
    actual_salt = salt if salt is not None else os.urandom(NZCB_SALT_BYTES)
    actual_iv = iv if iv is not None else os.urandom(NZCB_IV_BYTES)
    header = build_header(iterations, actual_salt, actual_iv)
    key = derive_key_pbkdf2_sha256(passphrase, actual_salt, iterations)
    aesgcm = AESGCM(key)
    ct_and_tag = aesgcm.encrypt(actual_iv, plaintext, header)
    return header + ct_and_tag


def decrypt_nzcb(
    blob: bytes,
    passphrase: str,
    *,
    min_iterations: int = NZCB_MIN_ITERATIONS,
    max_iterations: int = NZCB_MAX_ITERATIONS,
) -> bytes:
    if not unicodedata.normalize("NFC", passphrase):
        raise NzcbRefError("empty_passphrase", "Passphrase must not be empty")
    header = parse_header(blob, min_iterations=min_iterations, max_iterations=max_iterations)
    key = derive_key_pbkdf2_sha256(passphrase, header.salt, header.iterations)
    aesgcm = AESGCM(key)
    ct_and_tag = blob[NZCB_HEADER_BYTES:]
    try:
        return aesgcm.decrypt(header.iv, ct_and_tag, header.raw_header)
    except InvalidTag as exc:
        raise NzcbRefError("wrong_passphrase_or_tampered", "AEAD tag verification failed") from exc


def build_backup_payload(
    *,
    clips: list[dict[str, Any]],
    notes: list[dict[str, Any]],
    tags: list[dict[str, Any]],
    categories: list[dict[str, Any]] | None = None,
    metadata: dict[str, Any] | None = None,
    exported_at: int = 1_766_631_600_000,
    app: str = "NIRZOR Clipboard Studio",
) -> dict[str, Any]:
    cats = categories if categories is not None else []
    meta = metadata if metadata is not None else {
        "platform": "python-e2e-oracle",
        "appVersion": "1.0.0",
        "encryptionEnvelope": "NZCB-v2-PBKDF2-SHA256-AES256GCM",
        "locale": "bn",
    }
    payload: dict[str, Any] = {
        "schemaVersion": 2,
        "app": app,
        "exportedAt": exported_at,
        "checksumAlgorithm": "SHA-256-JCS-V1",
        "clipCount": len(clips),
        "noteCount": len(notes),
        "tagCount": len(tags),
        "categoryCount": len(cats),
        "clips": clips,
        "notes": notes,
        "tags": tags,
        "categories": cats,
        "metadata": meta,
    }
    payload["checksum"] = compute_payload_checksum(payload)
    return payload


def verify_backup_payload(raw: Any) -> BackupCheckResult:
    warnings: list[str] = []
    if not isinstance(raw, dict):
        return BackupCheckResult(valid=False, warnings=warnings, error="Root payload must be a JSON object")

    sv = raw.get("schemaVersion")
    if not _is_strict_int(sv):
        return BackupCheckResult(valid=False, warnings=warnings, error="schemaVersion must be an integer")
    if sv == 1:
        return BackupCheckResult(
            valid=False,
            schema_version=1,
            is_legacy_v1=True,
            warnings=["Legacy schemaVersion 1 detected (read-only)"],
            error="Expected schemaVersion 2 for strict NZCB v2 oracle check",
        )
    if sv != 2:
        return BackupCheckResult(valid=False, warnings=warnings, error=f"Unsupported schemaVersion: {sv}")

    for arr_key in ("clips", "notes", "tags"):
        if arr_key not in raw or not isinstance(raw[arr_key], list):
            return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error=f"{arr_key} must be an array")

    clips: list[dict[str, Any]] = raw["clips"]
    notes: list[dict[str, Any]] = raw["notes"]
    tags: list[dict[str, Any]] = raw["tags"]
    categories = raw.get("categories", [])
    if not isinstance(categories, list):
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="categories must be an array")

    if raw.get("clipCount") != len(clips) or not _is_strict_int(raw.get("clipCount")):
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="clipCount mismatch")
    if raw.get("noteCount") != len(notes) or not _is_strict_int(raw.get("noteCount")):
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="noteCount mismatch")
    if raw.get("tagCount") != len(tags) or not _is_strict_int(raw.get("tagCount")):
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="tagCount mismatch")
    if "categoryCount" in raw and (not _is_strict_int(raw["categoryCount"]) or raw["categoryCount"] != len(categories)):
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="categoryCount mismatch")

    app_name = raw.get("app")
    if not isinstance(app_name, str) or not app_name.strip():
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="app must be non-empty string")
    if not _is_safe_nonneg_int(raw.get("exportedAt")):
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="exportedAt must be safe non-negative integer")
    if raw.get("checksumAlgorithm") != "SHA-256-JCS-V1":
        return BackupCheckResult(valid=False, schema_version=2, warnings=warnings, error="checksumAlgorithm must be SHA-256-JCS-V1")

    checksum = raw.get("checksum")
    if not isinstance(checksum, str) or not HEX64_RE.match(checksum):
        return BackupCheckResult(valid=False, schema_version=2, checksum_valid=False, warnings=warnings, error="checksum must be 64-char hex")

    try:
        expected = compute_payload_checksum(raw)
    except ValueError as exc:
        return BackupCheckResult(valid=False, schema_version=2, checksum_valid=False, warnings=warnings, error=f"Canonical JSON error: {exc}")

    if checksum.lower() != expected:
        return BackupCheckResult(
            valid=False,
            schema_version=2,
            checksum_valid=False,
            warnings=warnings,
            error=f"Checksum mismatch: got {checksum.lower()}, expected {expected}",
        )

    normalized_clips: list[dict[str, Any]] = []
    for idx, clip in enumerate(clips):
        if not isinstance(clip, dict):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}] must be object")
        for req_str in ("id", "shortCode", "text", "normalizedHash"):
            if not isinstance(clip.get(req_str), str):
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].{req_str} must be string")
        if not clip["id"].strip():
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].id must be non-empty")
        if not clip["shortCode"].strip():
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].shortCode must be non-empty")
        if not HEX64_RE.match(clip["normalizedHash"]):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].normalizedHash must be 64-char hex")
        if clip.get("title") is not None and not isinstance(clip.get("title"), str):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].title must be string or null")
        if clip.get("categoryId") is not None and not isinstance(clip.get("categoryId"), str):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].categoryId must be string or null")
        if not isinstance(clip.get("tags"), list) or not all(isinstance(t, str) for t in clip["tags"]):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].tags must be string[]")
        if not _is_safe_nonneg_int(clip.get("createdAt")) or not _is_safe_nonneg_int(clip.get("updatedAt")):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}] timestamps invalid")
        if not isinstance(clip.get("pinned"), bool) or not isinstance(clip.get("archived"), bool):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}] flags must be bool")
        expires_at = clip.get("expiresAt")
        if expires_at is not None and not _is_safe_nonneg_int(expires_at):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"clips[{idx}].expiresAt invalid")

        source = clip.get("source")
        if source not in VALID_CLIP_SOURCES:
            warnings.append(f"clips[{idx}].source={source!r} unknown -> KEYBOARD")
            source = "KEYBOARD"

        sensitivity = clip.get("sensitivity")
        if sensitivity not in VALID_SENSITIVITY_LEVELS:
            warnings.append(f"clips[{idx}].sensitivity={sensitivity!r} unknown -> SENSITIVE (fail-closed)")
            sensitivity = "SENSITIVE"

        sync_state = clip.get("syncState")
        if sync_state != "LOCAL_ONLY":
            warnings.append(f"clips[{idx}].syncState={sync_state!r} reset -> LOCAL_ONLY")
        sync_state = "LOCAL_ONLY"

        norm_clip = dict(clip)
        norm_clip["source"] = source
        norm_clip["sensitivity"] = sensitivity
        norm_clip["syncState"] = sync_state
        normalized_clips.append(norm_clip)

    for idx, note in enumerate(notes):
        if not isinstance(note, dict):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}] must be object")
        for req_str in ("id", "title", "content"):
            if not isinstance(note.get(req_str), str):
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}].{req_str} must be string")
        if not note["id"].strip():
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}].id must be non-empty")
        if not isinstance(note.get("tags"), list) or not all(isinstance(t, str) for t in note["tags"]):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}].tags must be string[]")
        if note.get("sourceClipId") is not None and not isinstance(note["sourceClipId"], str):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}].sourceClipId invalid")
        if not _is_safe_nonneg_int(note.get("createdAt")) or not _is_safe_nonneg_int(note.get("updatedAt")):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}] timestamps invalid")
        if not isinstance(note.get("pinned"), bool) or not isinstance(note.get("archived"), bool):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}] flags must be bool")
        if note.get("expiresAt") is not None and not _is_safe_nonneg_int(note["expiresAt"]):
            return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"notes[{idx}].expiresAt invalid")

    color_hex_re = re.compile(r"^#[0-9a-fA-F]{6}$")
    for field_name, items in (("tags", tags), ("categories", categories)):
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"{field_name}[{idx}] must be object")
            if not isinstance(item.get("id"), str) or not item["id"].strip():
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"{field_name}[{idx}].id must be non-empty string")
            if not isinstance(item.get("name"), str) or not item["name"].strip():
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"{field_name}[{idx}].name must be non-empty string")
            if not isinstance(item.get("colorHex"), str) or not color_hex_re.match(item["colorHex"]):
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"{field_name}[{idx}].colorHex must be #RRGGBB")
            if not _is_safe_nonneg_int(item.get("createdAt")):
                return BackupCheckResult(valid=False, schema_version=2, checksum_valid=True, warnings=warnings, error=f"{field_name}[{idx}].createdAt invalid")

    normalized = dict(raw)
    normalized["clips"] = normalized_clips
    normalized["categories"] = categories
    return BackupCheckResult(
        valid=True,
        schema_version=2,
        is_legacy_v1=False,
        checksum_valid=True,
        normalized_payload=normalized,
        warnings=warnings,
    )


def build_sample_clip(
    *,
    text: str,
    title: str | None = None,
    tags: list[str] | None = None,
    category_id: str | None = "general",
    source: str = "CLIPBOARD",
    pinned: bool = False,
    archived: bool = False,
    sensitivity: str = "NORMAL",
    sync_state: str = "LOCAL_ONLY",
    expires_at: int | None = None,
    clip_id: str | None = None,
    short_code: str | None = None,
    ts: int = 1_766_631_500_000,
) -> dict[str, Any]:
    nfc_text = unicodedata.normalize("NFC", text)
    uid = clip_id or str(uuid.uuid4())
    return {
        "id": uid,
        "shortCode": short_code or generate_short_code(uid),
        "text": nfc_text,
        "normalizedHash": compute_normalized_hash(nfc_text),
        "title": title,
        "tags": normalize_tags(tags or []),
        "categoryId": category_id,
        "source": source,
        "createdAt": ts,
        "updatedAt": ts,
        "pinned": pinned,
        "archived": archived,
        "sensitivity": sensitivity,
        "syncState": sync_state,
        "expiresAt": expires_at,
    }


def build_sample_note(
    *,
    title: str,
    content: str,
    tags: list[str] | None = None,
    source_clip_id: str | None = None,
    pinned: bool = False,
    archived: bool = False,
    expires_at: int | None = None,
    note_id: str | None = None,
    ts: int = 1_766_631_550_000,
) -> dict[str, Any]:
    return {
        "id": note_id or str(uuid.uuid4()),
        "title": unicodedata.normalize("NFC", title),
        "content": unicodedata.normalize("NFC", content),
        "tags": normalize_tags(tags or []),
        "sourceClipId": source_clip_id,
        "createdAt": ts,
        "updatedAt": ts,
        "pinned": pinned,
        "archived": archived,
        "expiresAt": expires_at,
    }


def build_synthetic_backup_payload(
    *,
    include_edge_cases: bool = False,
    unknown_sensitivity: bool = False,
    sync_state_synced: bool = False,
    fixed_ts: int = 1_766_631_600_000,
) -> dict[str, Any]:
    """Create a 100% synthetic Android PHASE_04 schemaVersion:2 backup payload."""
    clip_bn_id = "11111111-1111-4111-8111-111111111101"
    clip_otp_id = "11111111-1111-4111-8111-111111111102"
    clip_phone_id = "11111111-1111-4111-8111-111111111103"

    clips = [
        build_sample_clip(
            clip_id=clip_bn_id,
            short_code="CLP-A1B2C",
            text='বাংলা লেখা 🐟\n"quoted" \\ path https://example.com/a?b=1',
            title="বাংলা নমুনা",
            tags=["বাংলা", "test", "a|||b"] if include_edge_cases else ["বাংলা", "test"],
            category_id="link",
            source="SHARE_INTENT",
            pinned=True,
            sensitivity="TOP_SECRET" if unknown_sensitivity else "NORMAL",
            sync_state="SYNCED" if sync_state_synced else "LOCAL_ONLY",
            ts=fixed_ts - 30_000,
        ),
        build_sample_clip(
            clip_id=clip_otp_id,
            short_code="CLP-D3E4F",
            text="আপনার ওটিপি কোড ৪৮২৯১০",
            title="OTP",
            tags=["otp"],
            category_id="otp",
            source="CLIPBOARD",
            pinned=False,
            sensitivity="SENSITIVE",
            sync_state="LOCAL_ONLY",
            expires_at=fixed_ts + 600_000,
            ts=fixed_ts - 20_000,
        ),
        build_sample_clip(
            clip_id=clip_phone_id,
            short_code="CLP-01700",
            text="+8801700000000",
            title="Synthetic GP Number",
            tags=["phone", "bd"],
            category_id="phone",
            source="KEYBOARD",
            pinned=True,
            sensitivity="NORMAL",
            sync_state="LOCAL_ONLY",
            ts=fixed_ts - 10_000,
        ),
    ]
    notes = [
        build_sample_note(
            note_id="22222222-2222-4222-8222-222222222201",
            title="ভ্রমণ নোট",
            content="লিংক সংরক্ষণ ও বাংলা নোট পরীক্ষার জন্য সিন্থেটিক ডেটা।",
            tags=["বাংলা", "travel"],
            source_clip_id=clip_bn_id,
            pinned=True,
            ts=fixed_ts - 5_000,
        ),
    ]
    tags = [
        {"id": "33333333-3333-4333-8333-333333333301", "name": "বাংলা", "colorHex": "#0F766E", "createdAt": fixed_ts - 40_000},
        {"id": "33333333-3333-4333-8333-333333333302", "name": "test", "colorHex": "#0284C7", "createdAt": fixed_ts - 39_000},
    ]
    if include_edge_cases:
        tags.append({"id": "33333333-3333-4333-8333-333333333303", "name": "a|||b", "colorHex": "#D97706", "createdAt": fixed_ts - 38_000})
    categories = [
        {"id": "general", "name": "General", "colorHex": "#64748B", "createdAt": fixed_ts - 50_000},
        {"id": "otp", "name": "OTP", "colorHex": "#DC2626", "createdAt": fixed_ts - 50_000},
        {"id": "link", "name": "Link", "colorHex": "#0284C7", "createdAt": fixed_ts - 50_000},
        {"id": "phone", "name": "Phone", "colorHex": "#0F766E", "createdAt": fixed_ts - 50_000},
    ]
    return build_backup_payload(
        clips=clips,
        notes=notes,
        tags=tags,
        categories=categories,
        exported_at=fixed_ts,
    )


def _assert_raises_code(fn: Any, expected_code: str, label: str) -> None:
    try:
        fn()
    except NzcbRefError as exc:
        if exc.code != expected_code:
            raise AssertionError(f"{label}: expected code {expected_code!r}, got {exc.code!r} ({exc})") from exc
        return
    raise AssertionError(f"{label}: expected NzcbRefError({expected_code!r}), but succeeded")


def run_self_check() -> list[str]:
    """Verify NZCB v2 oracle independently (incl. Java 21 82B vector & all 38 AAD offsets)."""
    import json

    results: list[str] = []

    # 1. Exact Java 21 / Node 22 Web Crypto / node:crypto 82-byte vector
    vec_blob = encrypt_nzcb(
        JAVA21_VECTOR_PLAINTEXT,
        JAVA21_VECTOR_PASSPHRASE,
        iterations=JAVA21_VECTOR_ITERATIONS,
        salt=JAVA21_VECTOR_SALT,
        iv=JAVA21_VECTOR_IV,
    )
    assert vec_blob[0:4] == b"NZCB"
    assert vec_blob[4] == 0x02 and vec_blob[5] == 0x01
    assert vec_blob[6:10] == bytes.fromhex("000927c0")
    assert len(vec_blob) == NZCB_HEADER_BYTES + 82
    assert vec_blob[NZCB_HEADER_BYTES:].hex() == JAVA21_VECTOR_CT_AND_TAG_HEX, "Java 21 82B vector mismatch!"
    assert decrypt_nzcb(vec_blob, JAVA21_VECTOR_PASSPHRASE) == JAVA21_VECTOR_PLAINTEXT
    results.append("PASS [1] Java 21 / Web Crypto / node:crypto 82B Bengali vector exact byte match + decrypt")

    # 2. All 38 header byte offsets flipped -> rejected (checks magic/ver/kdf/iter/salt/iv AAD binding)
    for offset in range(NZCB_HEADER_BYTES):
        tampered = bytearray(vec_blob)
        tampered[offset] ^= 0x01
        try:
            decrypt_nzcb(bytes(tampered), JAVA21_VECTOR_PASSPHRASE)
            raise AssertionError(f"Header byte offset {offset} flip was NOT rejected!")
        except NzcbRefError:
            pass
    results.append("PASS [2] Bit-flip at every header offset 0..37 rejected (full 38B header AAD bound)")

    # 3. Ciphertext & 16B tag bit-flip rejected
    ct_tampered = bytearray(vec_blob)
    ct_tampered[NZCB_HEADER_BYTES + 5] ^= 0x80
    _assert_raises_code(lambda: decrypt_nzcb(bytes(ct_tampered), JAVA21_VECTOR_PASSPHRASE), "wrong_passphrase_or_tampered", "ct flip")
    tag_tampered = bytearray(vec_blob)
    tag_tampered[-1] ^= 0x01
    _assert_raises_code(lambda: decrypt_nzcb(bytes(tag_tampered), JAVA21_VECTOR_PASSPHRASE), "wrong_passphrase_or_tampered", "tag flip")
    results.append("PASS [3] Ciphertext & 16B GCM tag bit-flip rejected")

    # 4. Wrong passphrase & empty passphrase
    _assert_raises_code(lambda: decrypt_nzcb(vec_blob, "wrong-pass"), "wrong_passphrase_or_tampered", "wrong pass")
    _assert_raises_code(lambda: encrypt_nzcb(b"{}", ""), "empty_passphrase", "empty pass encrypt")
    _assert_raises_code(lambda: decrypt_nzcb(vec_blob, ""), "empty_passphrase", "empty pass decrypt")
    results.append("PASS [4] Wrong & empty passphrase rejected")

    # 5. Truncated inputs (< 54B) & legacy .enc (>= 28B without magic)
    for size in (0, 3, 27):
        _assert_raises_code(lambda s=size: parse_header(b"\x00" * s), "file_too_small", f"size={size}")
    for size in (37, 38, 53):
        _assert_raises_code(lambda s=size: parse_header(b"NZCB" + b"\x00" * (s - 4)), "file_too_small", f"nzcb_size={size}")
    _assert_raises_code(lambda: parse_header(b"\xAA" * 28), "legacy_enc_unsupported", "legacy_enc_28")
    _assert_raises_code(lambda: parse_header(b"\xAA" * 80), "legacy_enc_unsupported", "legacy_enc_80")
    results.append("PASS [5] Truncated (<54B) & legacy .enc (>=28B no magic) rejected pre-KDF")

    # 6. Version & KDF validation
    bad_ver_1 = bytearray(vec_blob)
    bad_ver_1[4] = 0x01
    _assert_raises_code(lambda: parse_header(bytes(bad_ver_1)), "unsupported_version", "ver=1")
    bad_ver_3 = bytearray(vec_blob)
    bad_ver_3[4] = 0x03
    _assert_raises_code(lambda: parse_header(bytes(bad_ver_3)), "unsupported_version", "ver=3")
    ks_kdf = bytearray(vec_blob)
    ks_kdf[5] = 0x02
    _assert_raises_code(lambda: parse_header(bytes(ks_kdf)), "keystore_backup_unsupported", "kdf=0x02")
    unk_kdf = bytearray(vec_blob)
    unk_kdf[5] = 0x99
    _assert_raises_code(lambda: parse_header(bytes(unk_kdf)), "unsupported_kdf", "kdf=0x99")
    results.append("PASS [6] Unsupported version (0x01/0x03) & KDF (0x02 Keystore / 0x99) rejected")

    # 7. Unsigned BE uint32 iteration DoS bounds (plus exact 100k/2M & 54B accepts)
    for bad_iter in (0, 99_999, 2_000_001, 0xFFFFFFFF):
        buf = bytearray(vec_blob)
        buf[6:10] = struct.pack(">I", bad_iter)
        _assert_raises_code(lambda b=bytes(buf): parse_header(b), "invalid_iterations", f"iter={bad_iter}")
    for ok_iter in (NZCB_MIN_ITERATIONS, NZCB_MAX_ITERATIONS):
        empty_54 = build_header(ok_iter, b"\x01" * 16, b"\x02" * 12) + b"\x00" * 16
        assert len(empty_54) == NZCB_MIN_BYTES
        assert parse_header(empty_54).iterations == ok_iter
    results.append("PASS [7] Unsigned BE uint32 iteration bounds (reject 0/99999/2000001/0xFFFFFFFF; accept 100k/2M & 54B)")

    # 8. Max file size guard (> 25 MiB)
    _assert_raises_code(lambda: parse_header(b"x" * (NZCB_MAX_BYTES + 1)), "file_too_large", "max_bytes+1")
    results.append("PASS [8] Max file size guard (>25 MiB) rejected pre-KDF")

    # 9. Bengali passphrase NFC vs NFD normalization parity (using 100k for fast check)
    # Include Bengali composite vowel 'ো' (U+09CB = U+09C7 + U+09BE in NFD)
    pass_nfc = unicodedata.normalize("NFC", "কোড-বাংলা-Pass-2026!")
    pass_nfd = unicodedata.normalize("NFD", "কোড-বাংলা-Pass-2026!")
    assert pass_nfc != pass_nfd, "Expected distinct NFC/NFD representations for Bengali vowel 'ো'"
    s_fixed = bytes(range(30, 46))
    iv_fixed = bytes(range(50, 62))
    blob_nfc = encrypt_nzcb(b'{"ok":true}', pass_nfc, iterations=100_000, salt=s_fixed, iv=iv_fixed)
    blob_nfd = encrypt_nzcb(b'{"ok":true}', pass_nfd, iterations=100_000, salt=s_fixed, iv=iv_fixed)
    assert blob_nfc == blob_nfd, "NFC and NFD Bengali passphrases produced different ciphertext!"
    assert decrypt_nzcb(blob_nfc, pass_nfd) == b'{"ok":true}'
    results.append("PASS [9] Bengali passphrase NFC vs NFD parity (byte-identical encrypt & cross-decrypt)")

    # 10. SHA-256-JCS-V1 canonicalizer (UTF-16 order, '/' unescaped, escapes, astral vs BMP)
    # Astral emoji U+1F600 encodes as D83D DE00 in UTF-16, which MUST sort BEFORE U+E000!
    obj_a = {"\uE000": 1, "😀": 2, "z": "https://example.com/a?b=1", "c": 'a"b\\c\b\f\n\r\t\x00\x1fবাংলা'}
    obj_b = {"c": 'a"b\\c\b\f\n\r\t\x00\x1fবাংলা', "z": "https://example.com/a?b=1", "😀": 2, "\uE000": 1}
    canon_a = canonicalize_json(obj_a)
    canon_b = canonicalize_json(obj_b)
    assert canon_a == canon_b
    assert "https://example.com/a?b=1" in canon_a and "\\/" not in canon_a
    assert canon_a.index('"😀"') < canon_a.index('"\uE000"'), "UTF-16 code-unit sort failed on astral vs BMP!"
    assert '\\b\\f\\n\\r\\t\\u0000\\u001fবাংলা' in canon_a
    assert sha256_hex(canon_a) == sha256_hex(canon_b)
    results.append("PASS [10] SHA-256-JCS-V1 UTF-16 sort (astral<BMP), unescaped '/', RFC 8259 escapes & raw UTF-8")

    # 11. JCS strict rejections (NaN, Infinity, non-string key)
    for bad_val in (float("nan"), float("inf"), float("-inf"), {1: "a"}):
        try:
            canonicalize_json(bad_val)
            raise AssertionError(f"Expected ValueError for {bad_val!r}")
        except ValueError:
            pass
    results.append("PASS [11] JCS rejects NaN, Infinity, -Infinity, and non-string keys")

    # 12. PR #2 legacy empty array checksum prefix
    assert sha256_hex("[][]")[:16] == LEGACY_EMPTY_SHA256_PREFIX
    results.append("PASS [12] Legacy PR #2 empty checksum prefix 821bf06b4dcb406e verified")

    # 13. Full v2 synthetic backup encrypt -> decrypt -> verify round-trip (incl. '|||' tag)
    sample = build_synthetic_backup_payload(include_edge_cases=True)
    pt_bytes = json.dumps(sample, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    enc_blob = encrypt_nzcb(pt_bytes, pass_nfc, iterations=100_000)
    dec_bytes = decrypt_nzcb(enc_blob, pass_nfd)
    parsed = json.loads(dec_bytes.decode("utf-8"))
    chk = verify_backup_payload(parsed)
    assert chk.valid and chk.checksum_valid, f"Round-trip payload invalid: {chk.error}"
    assert "a|||b" in parsed["clips"][0]["tags"]
    results.append("PASS [13] Full v2 synthetic backup NZCB round-trip + '|||' tag preserved")

    # 14. Negative schema validation + fail-closed sensitivity + syncState reset
    for bad_sv in (0, -1, 3, 2.5, "2", True, None):
        bad = dict(sample, schemaVersion=bad_sv)
        r = verify_backup_payload(bad)
        assert not r.valid, f"schemaVersion={bad_sv!r} should be rejected"
    assert verify_backup_payload(dict(sample, schemaVersion=1)).is_legacy_v1
    assert not verify_backup_payload(dict(sample, clipCount=999)).valid
    assert not verify_backup_payload(dict(sample, noteCount=999)).valid
    assert not verify_backup_payload(dict(sample, tagCount=999)).valid
    assert not verify_backup_payload(dict(sample, categoryCount=999)).valid
    assert not verify_backup_payload(dict(sample, clips="[]")).valid
    assert not verify_backup_payload(dict(sample, notes={})).valid
    assert not verify_backup_payload(dict(sample, tags=None)).valid
    assert not verify_backup_payload(dict(sample, checksum="0" * 64)).valid

    edge = build_synthetic_backup_payload(unknown_sensitivity=True, sync_state_synced=True)
    edge_chk = verify_backup_payload(edge)
    assert edge_chk.valid and edge_chk.normalized_payload is not None
    assert edge_chk.normalized_payload["clips"][0]["sensitivity"] == "SENSITIVE"
    assert edge_chk.normalized_payload["clips"][0]["syncState"] == "LOCAL_ONLY"
    results.append("PASS [14] Negative schema checks + fail-closed TOP_SECRET->SENSITIVE + SYNCED->LOCAL_ONLY")

    # 15. Cross-verify all 4 deterministic vectors in spec/test-vectors/nzcb-v2-vectors.json
    from pathlib import Path

    vectors_path = Path(__file__).resolve().parent.parent.parent / "spec" / "test-vectors" / "nzcb-v2-vectors.json"
    assert vectors_path.is_file(), f"Missing spec vectors file: {vectors_path}"
    spec_doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    vecs = spec_doc["vectors"]

    v1 = vecs["vector1_full_v2_ascii_600k"]
    v1_chk = verify_backup_payload(v1["payload"])
    assert v1_chk.valid and v1_chk.checksum_valid, f"vector1 payload invalid: {v1_chk.error}"
    v1_canon = canonicalize_json({k: v for k, v in v1["payload"].items() if k != "checksum"})
    assert v1_canon == v1["canonicalJson"], "vector1 canonicalJson mismatch"
    assert sha256_hex(v1_canon) == v1["checksum"], "vector1 checksum mismatch"
    v1_blob = encrypt_nzcb(
        v1["plaintextJson"].encode("utf-8"),
        v1["passphrase"],
        iterations=v1["iterations"],
        salt=bytes.fromhex(v1["saltHex"]),
        iv=bytes.fromhex(v1["ivHex"]),
    )
    assert v1_blob[:NZCB_HEADER_BYTES].hex() == v1["headerHex"], "vector1 headerHex mismatch"
    assert len(v1_blob) == v1["byteLength"] and v1_blob.hex() == v1["nzcbHex"], "vector1 nzcbHex mismatch"
    assert decrypt_nzcb(v1_blob, v1["passphrase"]).decode("utf-8") == v1["plaintextJson"]

    v2 = vecs["vector2_bengali_passphrase_nfc_nfd_600k"]
    assert v2["passphraseNfc"].encode("utf-8").hex() == v2["passphraseNfcUtf8Hex"]
    assert v2["passphraseNfd"].encode("utf-8").hex() == v2["passphraseNfdUtf8Hex"]
    assert v2["passphraseNfc"] != v2["passphraseNfd"]
    v2_nfc = encrypt_nzcb(
        v2["plaintextJson"].encode("utf-8"),
        v2["passphraseNfc"],
        iterations=v2["iterations"],
        salt=bytes.fromhex(v2["saltHex"]),
        iv=bytes.fromhex(v2["ivHex"]),
    )
    v2_nfd = encrypt_nzcb(
        v2["plaintextJson"].encode("utf-8"),
        v2["passphraseNfd"],
        iterations=v2["iterations"],
        salt=bytes.fromhex(v2["saltHex"]),
        iv=bytes.fromhex(v2["ivHex"]),
    )
    assert v2_nfc == v2_nfd and len(v2_nfc) == v2["byteLength"]
    assert v2_nfc[:NZCB_HEADER_BYTES].hex() == v2["headerHex"]
    assert v2_nfc.hex() == v2["nzcbHex"], "vector2 nzcbHex mismatch"
    assert decrypt_nzcb(v2_nfc, v2["passphraseNfd"]).decode("utf-8") == v2["plaintextJson"]

    v3 = vecs["vector3_empty_vault_v2_and_legacy_ref"]
    v3_chk = verify_backup_payload(v3["payload"])
    assert v3_chk.valid and v3_chk.checksum_valid, f"vector3 payload invalid: {v3_chk.error}"
    v3_canon = canonicalize_json({k: v for k, v in v3["payload"].items() if k != "checksum"})
    assert v3_canon == v3["canonicalJson"] and sha256_hex(v3_canon) == v3["checksum"]
    v3_blob = encrypt_nzcb(
        v3["plaintextJson"].encode("utf-8"),
        v3["passphrase"],
        iterations=v3["iterations"],
        salt=bytes.fromhex(v3["saltHex"]),
        iv=bytes.fromhex(v3["ivHex"]),
    )
    assert len(v3_blob) == v3["byteLength"] and v3_blob.hex() == v3["nzcbHex"], "vector3 nzcbHex mismatch"
    assert decrypt_nzcb(v3_blob, v3["passphrase"]).decode("utf-8") == v3["plaintextJson"]
    assert sha256_hex("[][]") == v3["legacyV1EmptyArraySha256Full"]
    assert sha256_hex("[][]")[:16] == v3["legacyV1EmptyArrayChecksum16"]

    v4 = vecs["vector4_key_order_equivalence"]
    v4_a = canonicalize_json(v4["inputA"])
    v4_b = canonicalize_json(v4["inputB"])
    assert v4_a == v4_b == v4["canonicalJson"], "vector4 canonicalJson mismatch"
    assert sha256_hex(v4_a) == v4["checksum"], "vector4 checksum mismatch"
    results.append("PASS [15] All 4 spec/test-vectors/nzcb-v2-vectors.json vectors byte-identical + cross-decrypted")

    return results
