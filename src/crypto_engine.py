"""Motor de cifrado autenticado (AEAD) basado en AES-256-GCM y Scrypt.

Implementa un formato binario versionado (`.aenc`) que garantiza:
- Confidencialidad mediante AES-256 en modo GCM (primitiva estándar de `cryptography`).
- Integridad y autenticidad mediante etiqueta GCM de 128 bits sobre texto cifrado y
  cabecera completa (Associated Data / AAD).
- Derivación de llaves resistente a fuerza bruta en GPU/ASIC mediante Scrypt con sal
  aleatoria única de 128 bits por archivo.
- Verificación de lotes de respaldos cifrados mediante manifiestos firmados con
  HMAC-SHA256 y comparación en tiempo constante (`hmac.compare_digest`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Especificación del contenedor binario `.aenc`
MAGIC_HEADER: bytes = b"AENC"
FORMAT_VERSION: int = 0x01
SALT_SIZE: int = 16       # 128 bits de sal aleatoria por archivo
NONCE_SIZE: int = 12      # 96 bits recomendados por NIST SP 800-38D para AES-GCM
KEY_SIZE: int = 32        # 256 bits para AES-256
GCM_TAG_SIZE: int = 16    # 128 bits de etiqueta de autenticación GHASH

# Parámetros Scrypt: memoria aproximada = 128 * r * N bytes
SCRYPT_R: int = 8
SCRYPT_P: int = 1
DEFAULT_SCRYPT_LOG_N: int = 15  # N = 32768 (~32 MiB) para uso estándar en CLI
TEST_SCRYPT_LOG_N: int = 14     # N = 16384 (~16 MiB) rápido para pruebas unitarias
MIN_SCRYPT_LOG_N: int = 10      # N = 1024 (límite inferior de seguridad)
MAX_SCRYPT_LOG_N: int = 18      # N = 262144 (~256 MiB, protección contra DoS de memoria)

# Cabecera fija de 36 bytes (big-endian):
#   4s : Magic ("AENC")
#   B  : Versión (0x01)
#   B  : Parámetro log2(N) de Scrypt
#   16s: Sal aleatoria
#   12s: Nonce (IV) de 96 bits para GCM
#   H  : Longitud de metadatos AAD en bytes (0..65535)
HEADER_STRUCT = struct.Struct(">4sBB16s12sH")
HEADER_FIXED_SIZE: int = HEADER_STRUCT.size  # 36 bytes
MAX_AAD_LENGTH: int = 65535


class CryptoEnvelopeError(Exception):
    """Excepción base para errores del motor criptográfico `.aenc`."""


class InvalidFormatError(CryptoEnvelopeError):
    """El contenedor `.aenc` está corrupto, truncado o usa un formato no soportado."""


class AuthenticationTamperError(CryptoEnvelopeError):
    """Fallo de verificación AEAD: contraseña incorrecta o alteración de datos/cabecera."""


@dataclass(frozen=True)
class ParsedEnvelope:
    """Representación interna de un contenedor `.aenc` analizado."""

    magic: bytes
    version: int
    scrypt_log_n: int
    salt: bytes
    nonce: bytes
    aad_bytes: bytes
    header_bytes: bytes
    ciphertext_with_tag: bytes


def _to_secret_bytes(material: str | bytes, label: str = "clave") -> bytes:
    """Normaliza una contraseña o llave a bytes no vacíos."""
    if isinstance(material, str):
        raw = material.encode("utf-8")
    elif isinstance(material, (bytes, bytearray)):
        raw = bytes(material)
    else:
        raise TypeError(f"La {label} debe ser str o bytes.")

    if not raw:
        raise ValueError(f"La {label} no puede estar vacía.")
    return raw


def _validate_scrypt_log_n(scrypt_log_n: int) -> None:
    """Valida que log2(N) esté en un rango seguro y resistente a DoS."""
    if not isinstance(scrypt_log_n, int) or isinstance(scrypt_log_n, bool):
        raise ValueError("scrypt_log_n debe ser un entero.")
    if not (MIN_SCRYPT_LOG_N <= scrypt_log_n <= MAX_SCRYPT_LOG_N):
        raise ValueError(
            f"scrypt_log_n={scrypt_log_n} fuera de rango permitido "
            f"[{MIN_SCRYPT_LOG_N}, {MAX_SCRYPT_LOG_N}]."
        )


def derive_key(
    passphrase: str | bytes,
    salt: bytes,
    scrypt_log_n: int = DEFAULT_SCRYPT_LOG_N,
) -> bytes:
    """Deriva una llave simétrica de 256 bits mediante Scrypt (KDF memory-hard)."""
    secret_bytes = _to_secret_bytes(passphrase, label="contraseña")
    if len(salt) != SALT_SIZE:
        raise ValueError(f"La sal debe tener exactamente {SALT_SIZE} bytes.")
    _validate_scrypt_log_n(scrypt_log_n)

    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=1 << scrypt_log_n,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )
    return kdf.derive(secret_bytes)


def _parse_envelope(envelope: bytes) -> ParsedEnvelope:
    """Deserializa la estructura binaria `.aenc` sin requerir la contraseña.

    Nota de seguridad: los metadatos AAD NO se decodifican antes de autenticar con GCM;
    esto evita excepciones de codificación antes de detectar manipulación de bits.
    """
    if not isinstance(envelope, (bytes, bytearray)):
        raise InvalidFormatError("El contenedor debe ser un objeto bytes.")

    raw = bytes(envelope)
    min_size = HEADER_FIXED_SIZE + GCM_TAG_SIZE
    if len(raw) < min_size:
        raise InvalidFormatError(
            f"Contenedor truncado: {len(raw)} bytes (mínimo requerido: {min_size} bytes)."
        )

    magic, version, scrypt_log_n, salt, nonce, aad_len = HEADER_STRUCT.unpack_from(raw, 0)

    if magic != MAGIC_HEADER:
        raise InvalidFormatError(
            f"Cabecera mágica inválida: se esperaba {MAGIC_HEADER!r}, se recibió {magic!r}."
        )
    if version != FORMAT_VERSION:
        raise InvalidFormatError(
            f"Versión de formato no soportada: 0x{version:02x} "
            f"(soportada: 0x{FORMAT_VERSION:02x})."
        )
    if not (MIN_SCRYPT_LOG_N <= scrypt_log_n <= MAX_SCRYPT_LOG_N):
        raise InvalidFormatError(
            f"Parámetro KDF log2(N)={scrypt_log_n} fuera del rango seguro "
            f"[{MIN_SCRYPT_LOG_N}, {MAX_SCRYPT_LOG_N}]."
        )

    header_end = HEADER_FIXED_SIZE + aad_len
    if len(raw) < header_end + GCM_TAG_SIZE:
        raise InvalidFormatError(
            "El contenedor está incompleto respecto a la longitud de AAD y la etiqueta GCM."
        )

    aad_bytes = raw[HEADER_FIXED_SIZE:header_end]
    header_bytes = raw[:header_end]
    ciphertext_with_tag = raw[header_end:]

    return ParsedEnvelope(
        magic=magic,
        version=version,
        scrypt_log_n=scrypt_log_n,
        salt=salt,
        nonce=nonce,
        aad_bytes=aad_bytes,
        header_bytes=header_bytes,
        ciphertext_with_tag=ciphertext_with_tag,
    )


def encrypt_bytes(
    plaintext: bytes,
    passphrase: str | bytes,
    *,
    aad: str | bytes = "",
    scrypt_log_n: int = DEFAULT_SCRYPT_LOG_N,
) -> bytes:
    """Cifra bytes en memoria usando AES-256-GCM + Scrypt y devuelve un contenedor `.aenc`.

    Toda la cabecera binaria (incluyendo magic, versión, parámetro KDF, sal, nonce,
    longitud y contenido AAD) se vincula como Associated Data en AES-256-GCM para que
    cualquier alteración de metadatos o degradación de parámetros KDF sea rechazada.
    """
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext debe ser bytes o bytearray.")
    _validate_scrypt_log_n(scrypt_log_n)

    if isinstance(aad, str):
        aad_bytes = aad.encode("utf-8")
    elif isinstance(aad, (bytes, bytearray)):
        aad_bytes = bytes(aad)
    else:
        raise TypeError("aad debe ser str o bytes.")

    if len(aad_bytes) > MAX_AAD_LENGTH:
        raise ValueError(f"AAD excede el máximo de {MAX_AAD_LENGTH} bytes.")

    # Entropía criptográficamente segura del sistema operativo (CSPRNG)
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)

    key = derive_key(passphrase, salt=salt, scrypt_log_n=scrypt_log_n)

    fixed_header = HEADER_STRUCT.pack(
        MAGIC_HEADER,
        FORMAT_VERSION,
        scrypt_log_n,
        salt,
        nonce,
        len(aad_bytes),
    )
    envelope_header = fixed_header + aad_bytes

    aesgcm = AESGCM(key)
    ciphertext_with_tag = aesgcm.encrypt(nonce, bytes(plaintext), envelope_header)
    return envelope_header + ciphertext_with_tag


def decrypt_bytes(envelope: bytes, passphrase: str | bytes) -> bytes:
    """Verifica autenticidad AEAD y descifra un contenedor `.aenc` en memoria.

    Lanza `InvalidFormatError` si la estructura del contenedor es inválida, o
    `AuthenticationTamperError` si la contraseña es incorrecta o si se alteró
    incluso un solo bit del texto cifrado, etiqueta GCM, cabecera o metadatos AAD.
    """
    parsed = _parse_envelope(envelope)
    key = derive_key(passphrase, salt=parsed.salt, scrypt_log_n=parsed.scrypt_log_n)

    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(parsed.nonce, parsed.ciphertext_with_tag, parsed.header_bytes)
    except InvalidTag as exc:
        raise AuthenticationTamperError(
            "Fallo de autenticación AES-256-GCM: contraseña incorrecta o "
            "alteración detectada en el texto cifrado/cabecera AAD."
        ) from exc


def sha256_bytes(data: bytes) -> str:
    """Calcula el resumen SHA-256 hexadecimal de una secuencia de bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Calcula el resumen SHA-256 hexadecimal de un archivo leyendo por bloques."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    passphrase: str | bytes,
    *,
    aad: str | None = None,
    scrypt_log_n: int = DEFAULT_SCRYPT_LOG_N,
) -> dict[str, Any]:
    """Cifra un archivo completo y escribe el contenedor `.aenc` autenticado."""
    src_path = Path(input_path)
    dst_path = Path(output_path)

    plaintext = src_path.read_bytes()
    aad_value = (
        aad
        if aad is not None
        else json.dumps(
            {"filename": src_path.name, "format": f"AENC-v{FORMAT_VERSION}"},
            sort_keys=True,
            separators=(",", ":"),
        )
    )

    envelope = encrypt_bytes(
        plaintext,
        passphrase,
        aad=aad_value,
        scrypt_log_n=scrypt_log_n,
    )

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(envelope)

    return {
        "input_file": str(src_path),
        "output_file": str(dst_path),
        "plaintext_bytes": len(plaintext),
        "envelope_bytes": len(envelope),
        "overhead_bytes": len(envelope) - len(plaintext),
        "scrypt_log_n": scrypt_log_n,
        "scrypt_n": 1 << scrypt_log_n,
        "aad": aad_value,
        "sha256_plaintext": sha256_bytes(plaintext),
        "sha256_envelope": sha256_bytes(envelope),
    }


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    passphrase: str | bytes,
) -> dict[str, Any]:
    """Verifica y descifra un archivo `.aenc`; solo escribe en disco tras validar GCM."""
    src_path = Path(input_path)
    dst_path = Path(output_path)

    envelope = src_path.read_bytes()
    parsed = _parse_envelope(envelope)
    plaintext = decrypt_bytes(envelope, passphrase)

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(plaintext)

    return {
        "input_file": str(src_path),
        "output_file": str(dst_path),
        "envelope_bytes": len(envelope),
        "plaintext_bytes": len(plaintext),
        "scrypt_log_n": parsed.scrypt_log_n,
        "scrypt_n": 1 << parsed.scrypt_log_n,
        "aad": parsed.aad_bytes.decode("utf-8", errors="replace"),
        "sha256_plaintext": sha256_bytes(plaintext),
    }


def inspect_envelope(source: str | Path | bytes) -> dict[str, Any]:
    """Lee la cabecera pública de un contenedor `.aenc` sin necesitar la contraseña."""
    raw = bytes(source) if isinstance(source, (bytes, bytearray)) else Path(source).read_bytes()
    parsed = _parse_envelope(raw)

    ciphertext_bytes = len(parsed.ciphertext_with_tag) - GCM_TAG_SIZE
    return {
        "magic": parsed.magic.decode("ascii"),
        "format_version": parsed.version,
        "cipher": "AES-256-GCM",
        "kdf": "Scrypt",
        "scrypt_log_n": parsed.scrypt_log_n,
        "scrypt_n": 1 << parsed.scrypt_log_n,
        "scrypt_r": SCRYPT_R,
        "scrypt_p": SCRYPT_P,
        "salt_hex": parsed.salt.hex(),
        "nonce_hex": parsed.nonce.hex(),
        "aad_length": len(parsed.aad_bytes),
        "aad_text": parsed.aad_bytes.decode("utf-8", errors="replace"),
        "header_total_bytes": len(parsed.header_bytes),
        "ciphertext_bytes": ciphertext_bytes,
        "auth_tag_bytes": GCM_TAG_SIZE,
        "total_envelope_bytes": len(raw),
    }


def _canonical_manifest_payload(manifest_body: dict[str, Any]) -> bytes:
    """Serializa el cuerpo de un manifiesto en JSON determinista para firma HMAC."""
    return json.dumps(manifest_body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(
    file_paths: Sequence[str | Path],
    hmac_key: str | bytes,
    *,
    base_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Genera un manifiesto de integridad firmado con HMAC-SHA256 para respaldos cifrados."""
    key_bytes = _to_secret_bytes(hmac_key, label="llave HMAC")
    resolved_base = Path(base_dir).resolve() if base_dir is not None else None

    entries: list[dict[str, Any]] = []
    for raw_path in file_paths:
        file_path = Path(raw_path).resolve()
        if not file_path.is_file():
            raise FileNotFoundError(f"Archivo no encontrado para manifiesto: {file_path}")

        if resolved_base is not None:
            display_name = file_path.relative_to(resolved_base).as_posix()
        else:
            display_name = file_path.name

        entries.append(
            {
                "file": display_name,
                "size_bytes": file_path.stat().st_size,
                "sha256": sha256_file(file_path),
            }
        )

    entries.sort(key=lambda item: item["file"])

    manifest_body = {
        "version": 1,
        "algorithm": "HMAC-SHA256",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "entries": entries,
    }
    signature = hmac.new(
        key_bytes,
        _canonical_manifest_payload(manifest_body),
        hashlib.sha256,
    ).hexdigest()

    return {
        **manifest_body,
        "hmac_sha256": signature,
    }


def verify_hmac_manifest(
    manifest: dict[str, Any],
    hmac_key: str | bytes,
    *,
    base_dir: str | Path | None = None,
) -> bool:
    """Verifica la firma HMAC-SHA256 de un manifiesto (y opcionalmente los archivos en disco).

    Utiliza comparación en tiempo constante (`hmac.compare_digest`) para evitar ataques
    de canal lateral por temporización.
    """
    if not isinstance(manifest, dict):
        return False

    try:
        key_bytes = _to_secret_bytes(hmac_key, label="llave HMAC")
    except (TypeError, ValueError):
        return False

    provided_mac = manifest.get("hmac_sha256")
    entries = manifest.get("entries")
    if not isinstance(provided_mac, str) or not isinstance(entries, list):
        return False

    manifest_body = {
        "version": manifest.get("version"),
        "algorithm": manifest.get("algorithm"),
        "created_utc": manifest.get("created_utc"),
        "entries": entries,
    }
    if manifest_body["version"] != 1 or manifest_body["algorithm"] != "HMAC-SHA256":
        return False

    try:
        expected_mac = hmac.new(
            key_bytes,
            _canonical_manifest_payload(manifest_body),
            hashlib.sha256,
        ).hexdigest()
    except TypeError:
        return False

    if not hmac.compare_digest(expected_mac, provided_mac):
        return False

    if base_dir is not None:
        resolved_base = Path(base_dir).resolve()
        for entry in entries:
            if not isinstance(entry, dict):
                return False
            rel_name = entry.get("file")
            expected_sha = entry.get("sha256")
            expected_size = entry.get("size_bytes")
            if (
                not isinstance(rel_name, str)
                or not isinstance(expected_sha, str)
                or not isinstance(expected_size, int)
            ):
                return False

            candidate = (resolved_base / rel_name).resolve()
            # Previene path traversal si un manifiesto intentara apuntar fuera de base_dir
            try:
                candidate.relative_to(resolved_base)
            except ValueError:
                return False

            if not candidate.is_file():
                return False
            if candidate.stat().st_size != expected_size:
                return False
            if not hmac.compare_digest(sha256_file(candidate), expected_sha):
                return False

    return True
