"""Pruebas unitarias para el motor criptográfico autenticado AES-256-GCM + Scrypt."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import pytest

from src.crypto_engine import (
    AuthenticationTamperError,
    HEADER_FIXED_SIZE,
    InvalidFormatError,
    TEST_SCRYPT_LOG_N,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
    inspect_envelope,
    sign_manifest,
    verify_hmac_manifest,
)


def test_roundtrip_encrypt_decrypt_preserves_binary_and_utf8() -> None:
    """1. Ida y vuelta en memoria preserva exactamente datos UTF-8 y binarios arbitrarios."""
    secret_phrase = secrets.token_urlsafe(16)
    utf8_payload = "Transacción Cartagena #2026 — ñ, áéíóú, €120.50 🔒".encode("utf-8")
    binary_payload = bytes(range(256)) + b"\x00\xff\x10\x7f" * 64

    for payload, aad in (
        (utf8_payload, "tipo=utf8;v=1"),
        (binary_payload, "tipo=binario;v=1"),
        (b"", "tipo=vacio;v=1"),
    ):
        envelope = encrypt_bytes(
            payload,
            secret_phrase,
            aad=aad,
            scrypt_log_n=TEST_SCRYPT_LOG_N,
        )
        recovered = decrypt_bytes(envelope, secret_phrase)
        assert recovered == payload


def test_semantic_security_unique_salt_nonce_and_ciphertext() -> None:
    """2. Seguridad semántica: cifrar el mismo texto dos veces produce sal, nonce y cifrado distintos."""
    secret_phrase = secrets.token_urlsafe(16)
    plaintext = b"Registro confidencial identico repetido para prueba IND-CPA."

    env_a = encrypt_bytes(
        plaintext,
        secret_phrase,
        aad="doc=identico",
        scrypt_log_n=TEST_SCRYPT_LOG_N,
    )
    env_b = encrypt_bytes(
        plaintext,
        secret_phrase,
        aad="doc=identico",
        scrypt_log_n=TEST_SCRYPT_LOG_N,
    )

    meta_a = inspect_envelope(env_a)
    meta_b = inspect_envelope(env_b)

    assert meta_a["salt_hex"] != meta_b["salt_hex"]
    assert meta_a["nonce_hex"] != meta_b["nonce_hex"]
    assert env_a != env_b
    assert env_a[meta_a["header_total_bytes"] :] != env_b[meta_b["header_total_bytes"] :]
    assert decrypt_bytes(env_a, secret_phrase) == plaintext
    assert decrypt_bytes(env_b, secret_phrase) == plaintext


def test_wrong_password_raises_authentication_tamper_error() -> None:
    """3. Una contraseña incorrecta debe fallar con AuthenticationTamperError."""
    correct_phrase = secrets.token_urlsafe(16)
    wrong_phrase = correct_phrase + "_incorrecta"
    envelope = encrypt_bytes(
        b"Datos protegidos con AES-256-GCM",
        correct_phrase,
        aad="origen=prueba-clave",
        scrypt_log_n=TEST_SCRYPT_LOG_N,
    )

    with pytest.raises(AuthenticationTamperError):
        decrypt_bytes(envelope, wrong_phrase)


def test_single_bit_flip_in_ciphertext_raises_authentication_tamper_error() -> None:
    """4. Alterar 1 solo bit en el texto cifrado debe ser rechazado por la etiqueta GCM."""
    secret_phrase = secrets.token_urlsafe(16)
    envelope = encrypt_bytes(
        b"Saldo verificado: 9850000 COP - cuenta protegida.",
        secret_phrase,
        aad="archivo=saldo.txt",
        scrypt_log_n=TEST_SCRYPT_LOG_N,
    )
    meta = inspect_envelope(envelope)

    tampered = bytearray(envelope)
    flip_index = meta["header_total_bytes"] + 5
    tampered[flip_index] ^= 0x01

    with pytest.raises(AuthenticationTamperError):
        decrypt_bytes(bytes(tampered), secret_phrase)


def test_single_bit_flip_in_header_or_aad_raises_authentication_tamper_error() -> None:
    """5. Alterar 1 solo bit en los metadatos AAD o campos de cabecera debe ser rechazado."""
    secret_phrase = secrets.token_urlsafe(16)
    envelope = encrypt_bytes(
        b"Contenido autenticado junto con su cabecera.",
        secret_phrase,
        aad='{"filename":"nomina_2026.csv","format":"AENC-v1"}',
        scrypt_log_n=TEST_SCRYPT_LOG_N,
    )

    # Caso A: 1 bit invertido en los metadatos AAD (incluido bit alto UTF-8)
    tampered_aad = bytearray(envelope)
    tampered_aad[HEADER_FIXED_SIZE + 3] ^= 0x80
    with pytest.raises(AuthenticationTamperError):
        decrypt_bytes(bytes(tampered_aad), secret_phrase)

    # Caso B: 1 bit invertido en el nonce almacenado en cabecera fija (offset 22..33)
    tampered_nonce = bytearray(envelope)
    tampered_nonce[25] ^= 0x01
    with pytest.raises(AuthenticationTamperError):
        decrypt_bytes(bytes(tampered_nonce), secret_phrase)


def test_encrypt_decrypt_file_and_inspect_envelope_end_to_end(tmp_path: Path) -> None:
    """6. Flujo completo de archivos (encrypt_file, inspect_envelope, decrypt_file)."""
    secret_phrase = secrets.token_urlsafe(16)
    source_file = tmp_path / "estado_cuenta.csv"
    encrypted_file = tmp_path / "estado_cuenta.aenc"
    decrypted_file = tmp_path / "estado_cuenta_restaurado.csv"

    original_content = (
        "id,cuenta,monto\n"
        "1,CO-1001,250000\n"
        "2,CO-1002,480500\n"
    ).encode("utf-8")
    source_file.write_bytes(original_content)

    enc_summary = encrypt_file(
        source_file,
        encrypted_file,
        secret_phrase,
        scrypt_log_n=TEST_SCRYPT_LOG_N,
    )
    assert encrypted_file.is_file()
    assert enc_summary["plaintext_bytes"] == len(original_content)

    # Inspección pública sin necesidad de la contraseña
    meta = inspect_envelope(encrypted_file)
    assert meta["magic"] == "AENC"
    assert meta["format_version"] == 1
    assert meta["cipher"] == "AES-256-GCM"
    assert meta["scrypt_log_n"] == TEST_SCRYPT_LOG_N
    assert meta["scrypt_n"] == 1 << TEST_SCRYPT_LOG_N
    assert meta["ciphertext_bytes"] == len(original_content)
    assert meta["auth_tag_bytes"] == 16
    assert "estado_cuenta.csv" in meta["aad_text"]

    dec_summary = decrypt_file(encrypted_file, decrypted_file, secret_phrase)
    assert decrypted_file.read_bytes() == original_content
    assert dec_summary["sha256_plaintext"] == enc_summary["sha256_plaintext"]

    # Validación adicional de formato inválido
    bad_file = tmp_path / "corrupto.aenc"
    bad_file.write_bytes(b"NOPE" + b"\x00" * 60)
    with pytest.raises(InvalidFormatError):
        inspect_envelope(bad_file)


def test_hmac_backup_manifest_generation_and_tamper_rejection(tmp_path: Path) -> None:
    """7. Generación de manifiesto HMAC-SHA256 para respaldos cifrados y rechazo de alteraciones."""
    secret_phrase = secrets.token_urlsafe(16)
    hmac_key = secrets.token_bytes(32)
    wrong_hmac_key = secrets.token_bytes(32)

    backup_1 = tmp_path / "respaldo_01.aenc"
    backup_2 = tmp_path / "respaldo_02.aenc"
    backup_1.write_bytes(
        encrypt_bytes(b"Respaldo diario 1", secret_phrase, scrypt_log_n=TEST_SCRYPT_LOG_N)
    )
    backup_2.write_bytes(
        encrypt_bytes(b"Respaldo diario 2", secret_phrase, scrypt_log_n=TEST_SCRYPT_LOG_N)
    )

    manifest = sign_manifest([backup_1, backup_2], hmac_key, base_dir=tmp_path)
    assert manifest["algorithm"] == "HMAC-SHA256"
    assert len(manifest["entries"]) == 2
    assert verify_hmac_manifest(manifest, hmac_key, base_dir=tmp_path) is True

    # Rechazo por llave HMAC incorrecta
    assert verify_hmac_manifest(manifest, wrong_hmac_key, base_dir=tmp_path) is False

    # Rechazo por alteración en el JSON del manifiesto
    altered_manifest = json.loads(json.dumps(manifest))
    altered_manifest["entries"][0]["sha256"] = "0" * 64
    assert verify_hmac_manifest(altered_manifest, hmac_key, base_dir=tmp_path) is False

    # Rechazo por alteración de 1 bit en uno de los archivos de respaldo en disco
    raw_b1 = bytearray(backup_1.read_bytes())
    raw_b1[-1] ^= 0x01
    backup_1.write_bytes(bytes(raw_b1))
    assert verify_hmac_manifest(manifest, hmac_key, base_dir=tmp_path) is False
