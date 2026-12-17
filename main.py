"""CLI de cifrado autenticado de archivos (AES-256-GCM + Scrypt + detección de alteraciones).

Subcomandos disponibles:
- encrypt : Cifra un archivo en formato binario autenticado `.aenc`.
- decrypt : Verifica integridad AEAD y descifra un archivo `.aenc`.
- inspect : Inspecciona metadatos públicos del encabezado `.aenc` sin contraseña.
- demo    : Ejecuta una demostración integral de seguridad, detección de alteraciones
            (1 bit) y benchmark, guardando métricas en `reports/resumen_cripto.json`.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import secrets
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.crypto_engine import (
    AuthenticationTamperError,
    DEFAULT_SCRYPT_LOG_N,
    HEADER_FIXED_SIZE,
    InvalidFormatError,
    NONCE_SIZE,
    SALT_SIZE,
    decrypt_bytes,
    decrypt_file,
    derive_key,
    encrypt_bytes,
    encrypt_file,
    inspect_envelope,
    sha256_bytes,
    sign_manifest,
    verify_hmac_manifest,
)


def _resolve_passphrase(env_var: str | None, *, confirm: bool = False) -> str:
    """Obtiene la frase secreta desde una variable de entorno o prompt interactivo `getpass`.

    Nunca acepta contraseñas como argumento CLI para evitar exponerlas en el historial
    de la terminal o en el listado de procesos del sistema operativo.
    """
    if env_var:
        value = os.environ.get(env_var)
        if not value:
            raise ValueError(
                f"La variable de entorno '{env_var}' no está definida o está vacía."
            )
        return value

    entered = getpass.getpass("Ingrese la frase secreta de cifrado: ")
    if not entered:
        raise ValueError("La frase secreta no puede estar vacía.")

    if confirm:
        repeated = getpass.getpass("Confirme la frase secreta: ")
        if not secrets.compare_digest(entered, repeated):
            raise ValueError("Las frases secretas ingresadas no coinciden.")

    return entered


def _generate_synthetic_ledger_csv(rows: int = 500) -> bytes:
    """Genera un libro contable bancario 100 % sintético para pruebas y demostraciones."""
    lines = ["id_tx,fecha_utc,cuenta_origen,cuenta_destino,monto_cop,estado,sucursal"]
    branches = ("CARTAGENA-BOCAGRANDE", "CARTAGENA-CENTRO", "BARRANQUILLA-NORTE", "BOGOTA-CHICO")
    statuses = ("APROBADA", "LIQUIDADA", "COMPENSADA")

    for idx in range(1, rows + 1):
        day = ((idx - 1) % 28) + 1
        hour = (idx * 7) % 24
        minute = (idx * 13) % 60
        origin = f"CO-CTA-{(100000 + idx * 17) % 999999:06d}"
        dest = f"CO-CTA-{(200000 + idx * 31) % 999999:06d}"
        amount = 15000 + ((idx * 97813) % 4850000)
        status = statuses[idx % len(statuses)]
        branch = branches[idx % len(branches)]
        lines.append(
            f"TX-{idx:05d},2026-03-{day:02d}T{hour:02d}:{minute:02d}:00Z,"
            f"{origin},{dest},{amount},{status},{branch}"
        )

    return ("\n".join(lines) + "\n").encode("utf-8")


def _cmd_encrypt(args: argparse.Namespace) -> int:
    """Ejecuta el subcomando `encrypt`."""
    try:
        passphrase = _resolve_passphrase(args.password_env, confirm=True)
        summary = encrypt_file(
            args.input,
            args.output,
            passphrase,
            aad=args.aad,
            scrypt_log_n=args.scrypt_log_n,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] No se pudo cifrar el archivo: {exc}", file=sys.stderr)
        return 1

    print("[OK] Archivo cifrado con AES-256-GCM + Scrypt.")
    print(f"  Entrada      : {summary['input_file']} ({summary['plaintext_bytes']} bytes)")
    print(f"  Salida       : {summary['output_file']} ({summary['envelope_bytes']} bytes)")
    print(f"  Sobrecarga   : {summary['overhead_bytes']} bytes (cabecera + AAD + tag GCM)")
    print(f"  Scrypt N     : 2^{summary['scrypt_log_n']} = {summary['scrypt_n']}")
    print(f"  SHA-256 orig : {summary['sha256_plaintext']}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    """Ejecuta el subcomando `decrypt`."""
    try:
        passphrase = _resolve_passphrase(args.password_env, confirm=False)
        summary = decrypt_file(args.input, args.output, passphrase)
    except AuthenticationTamperError as exc:
        print(f"[ALERTA DE SEGURIDAD] {exc}", file=sys.stderr)
        return 1
    except InvalidFormatError as exc:
        print(f"[ERROR DE FORMATO] {exc}", file=sys.stderr)
        return 1
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"[ERROR] No se pudo descifrar el archivo: {exc}", file=sys.stderr)
        return 1

    print("[OK] Autenticidad AEAD verificada y archivo descifrado.")
    print(f"  Entrada      : {summary['input_file']} ({summary['envelope_bytes']} bytes)")
    print(f"  Salida       : {summary['output_file']} ({summary['plaintext_bytes']} bytes)")
    print(f"  AAD validado : {summary['aad']}")
    print(f"  SHA-256 rec  : {summary['sha256_plaintext']}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    """Ejecuta el subcomando `inspect`."""
    try:
        meta = inspect_envelope(args.input)
    except (FileNotFoundError, InvalidFormatError, OSError) as exc:
        print(f"[ERROR] No se pudo inspeccionar el contenedor: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(meta, indent=2, ensure_ascii=False))
        return 0

    print("=== Inspección de Contenedor Criptográfico (.aenc) ===")
    print(f"  Magic / Versión : {meta['magic']} v{meta['format_version']}")
    print(f"  Cifrador AEAD   : {meta['cipher']}")
    print(
        f"  KDF             : {meta['kdf']} "
        f"(N=2^{meta['scrypt_log_n']}={meta['scrypt_n']}, r={meta['scrypt_r']}, p={meta['scrypt_p']})"
    )
    print(f"  Sal (16 B)      : {meta['salt_hex'][:16]}... ({meta['salt_hex']})")
    print(f"  Nonce (12 B)    : {meta['nonce_hex']}")
    print(f"  AAD ({meta['aad_length']} B)     : {meta['aad_text']}")
    print(f"  Texto cifrado   : {meta['ciphertext_bytes']} bytes")
    print(f"  Etiqueta GCM    : {meta['auth_tag_bytes']} bytes")
    print(f"  Tamaño total    : {meta['total_envelope_bytes']} bytes")
    return 0


def run_demo(
    report_path: str | Path = "reports/resumen_cripto.json",
    *,
    scrypt_log_n: int = DEFAULT_SCRYPT_LOG_N,
) -> dict[str, Any]:
    """Ejecuta la demostración integral de seguridad, detección de alteraciones y rendimiento."""
    ephemeral_passphrase = secrets.token_urlsafe(18)
    wrong_passphrase = secrets.token_urlsafe(18)
    while secrets.compare_digest(wrong_passphrase, ephemeral_passphrase):
        wrong_passphrase = secrets.token_urlsafe(18)
    ephemeral_hmac_key = secrets.token_bytes(32)

    ledger_bytes = _generate_synthetic_ledger_csv(rows=500)
    ledger_sha256 = sha256_bytes(ledger_bytes)

    with tempfile.TemporaryDirectory(prefix="aenc_demo_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        ledger_csv = tmp_dir / "libro_bancario_sintetico.csv"
        encrypted_aenc = tmp_dir / "libro_bancario_sintetico.aenc"
        encrypted_copy_aenc = tmp_dir / "libro_bancario_respaldo_2.aenc"
        decrypted_csv = tmp_dir / "libro_bancario_recuperado.csv"

        ledger_csv.write_bytes(ledger_bytes)

        # 1. Cifrado autenticado del archivo sintético
        t0 = time.perf_counter()
        enc_summary = encrypt_file(
            ledger_csv,
            encrypted_aenc,
            ephemeral_passphrase,
            scrypt_log_n=scrypt_log_n,
        )
        t_encrypt_ledger_ms = (time.perf_counter() - t0) * 1000.0

        # 2. Inspección pública de la cabecera `.aenc` sin contraseña
        header_info = inspect_envelope(encrypted_aenc)

        # 3. Descifrado y verificación SHA-256 ida y vuelta
        t1 = time.perf_counter()
        dec_summary = decrypt_file(encrypted_aenc, decrypted_csv, ephemeral_passphrase)
        t_decrypt_ledger_ms = (time.perf_counter() - t1) * 1000.0
        roundtrip_sha256_match = (
            dec_summary["sha256_plaintext"] == ledger_sha256
            and decrypted_csv.read_bytes() == ledger_bytes
        )

        # 4. Prueba de manipulación de 1 solo bit en el texto cifrado
        envelope_bytes = encrypted_aenc.read_bytes()
        tampered_ct = bytearray(envelope_bytes)
        ct_offset = header_info["header_total_bytes"] + 10
        tampered_ct[ct_offset] ^= 0x01
        tamper_ciphertext_rejected = False
        try:
            decrypt_bytes(bytes(tampered_ct), ephemeral_passphrase)
        except AuthenticationTamperError:
            tamper_ciphertext_rejected = True

        # 5. Prueba de manipulación de 1 solo bit en los metadatos AAD del encabezado
        tampered_aad = bytearray(envelope_bytes)
        aad_offset = HEADER_FIXED_SIZE + 2
        tampered_aad[aad_offset] ^= 0x01
        tamper_aad_rejected = False
        try:
            decrypt_bytes(bytes(tampered_aad), ephemeral_passphrase)
        except AuthenticationTamperError:
            tamper_aad_rejected = True

        # 6. Prueba de rechazo con contraseña incorrecta
        wrong_password_rejected = False
        try:
            decrypt_bytes(envelope_bytes, wrong_passphrase)
        except AuthenticationTamperError:
            wrong_password_rejected = True

        # 7. Seguridad semántica: unicidad de sal, nonce y texto cifrado ante entradas idénticas
        encrypt_file(
            ledger_csv,
            encrypted_copy_aenc,
            ephemeral_passphrase,
            scrypt_log_n=scrypt_log_n,
        )
        header_info_2 = inspect_envelope(encrypted_copy_aenc)
        envelope_bytes_2 = encrypted_copy_aenc.read_bytes()
        nonce_uniqueness_verified = (
            header_info["salt_hex"] != header_info_2["salt_hex"]
            and header_info["nonce_hex"] != header_info_2["nonce_hex"]
            and envelope_bytes != envelope_bytes_2
        )

        # 8. Manifiesto HMAC-SHA256 de respaldos cifrados + detección de alteración
        manifest = sign_manifest(
            [encrypted_aenc, encrypted_copy_aenc],
            ephemeral_hmac_key,
            base_dir=tmp_dir,
        )
        manifest_valid_ok = verify_hmac_manifest(manifest, ephemeral_hmac_key, base_dir=tmp_dir)

        tampered_manifest = json.loads(json.dumps(manifest))
        tampered_manifest["entries"][0]["size_bytes"] += 1
        manifest_tamper_rejected = not verify_hmac_manifest(
            tampered_manifest,
            ephemeral_hmac_key,
            base_dir=tmp_dir,
        )

        # 9. Benchmark de Scrypt + AES-256-GCM sobre 1 MiB sintético
        bench_size = 1024 * 1024  # 1 MiB
        bench_payload = os.urandom(bench_size)
        bench_salt = os.urandom(SALT_SIZE)
        bench_nonce = os.urandom(NONCE_SIZE)
        bench_aad = b"benchmark-1mib-aenc-v1"

        t_kdf_start = time.perf_counter()
        bench_key = derive_key(ephemeral_passphrase, salt=bench_salt, scrypt_log_n=scrypt_log_n)
        kdf_time_ms = (time.perf_counter() - t_kdf_start) * 1000.0

        aesgcm = AESGCM(bench_key)
        t_gcm_enc_start = time.perf_counter()
        bench_ct = aesgcm.encrypt(bench_nonce, bench_payload, bench_aad)
        gcm_encrypt_ms = (time.perf_counter() - t_gcm_enc_start) * 1000.0

        t_gcm_dec_start = time.perf_counter()
        bench_recovered = aesgcm.decrypt(bench_nonce, bench_ct, bench_aad)
        gcm_decrypt_ms = (time.perf_counter() - t_gcm_dec_start) * 1000.0

        t_full_enc_start = time.perf_counter()
        full_env = encrypt_bytes(
            bench_payload,
            ephemeral_passphrase,
            aad=bench_aad,
            scrypt_log_n=scrypt_log_n,
        )
        full_encrypt_ms = (time.perf_counter() - t_full_enc_start) * 1000.0

        t_full_dec_start = time.perf_counter()
        full_plain = decrypt_bytes(full_env, ephemeral_passphrase)
        full_decrypt_ms = (time.perf_counter() - t_full_dec_start) * 1000.0

        bench_mb = bench_size / (1024 * 1024)
        gcm_enc_mb_s = bench_mb / (gcm_encrypt_ms / 1000.0) if gcm_encrypt_ms > 0 else 0.0
        gcm_dec_mb_s = bench_mb / (gcm_decrypt_ms / 1000.0) if gcm_decrypt_ms > 0 else 0.0
        full_enc_mb_s = bench_mb / (full_encrypt_ms / 1000.0) if full_encrypt_ms > 0 else 0.0
        full_dec_mb_s = bench_mb / (full_decrypt_ms / 1000.0) if full_decrypt_ms > 0 else 0.0

        benchmark_integrity_ok = (bench_recovered == bench_payload) and (full_plain == bench_payload)

    report: dict[str, Any] = {
        "proyecto": "gestor-cifrado-archivos-aes",
        "ejecutado_utc": datetime.now(timezone.utc).isoformat(),
        "primitivas": {
            "cifrado_aead": "AES-256-GCM",
            "kdf": "Scrypt",
            "scrypt_log_n": scrypt_log_n,
            "scrypt_n": 1 << scrypt_log_n,
            "scrypt_r": header_info["scrypt_r"],
            "scrypt_p": header_info["scrypt_p"],
            "tamano_sal_bytes": SALT_SIZE,
            "tamano_nonce_bytes": NONCE_SIZE,
            "tamano_tag_gcm_bytes": header_info["auth_tag_bytes"],
            "manifiesto_integridad": "HMAC-SHA256",
        },
        "archivo_sintetico": {
            "nombre": "libro_bancario_sintetico.csv",
            "registros": 500,
            "tamano_original_bytes": enc_summary["plaintext_bytes"],
            "tamano_cifrado_bytes": enc_summary["envelope_bytes"],
            "sobrecarga_contenedor_bytes": enc_summary["overhead_bytes"],
            "sha256_original": ledger_sha256,
            "sha256_recuperado": dec_summary["sha256_plaintext"],
            "tiempo_cifrado_ms": round(t_encrypt_ledger_ms, 2),
            "tiempo_descifrado_ms": round(t_decrypt_ledger_ms, 2),
        },
        "inspeccion_cabecera": header_info,
        "verificaciones_seguridad": {
            "coincidencia_sha256_ida_vuelta": roundtrip_sha256_match,
            "rechazo_alteracion_1bit_ciphertext": tamper_ciphertext_rejected,
            "rechazo_alteracion_1bit_cabecera_aad": tamper_aad_rejected,
            "rechazo_contrasena_incorrecta": wrong_password_rejected,
            "unicidad_sal_y_nonce_mismo_plaintext": nonce_uniqueness_verified,
            "manifiesto_hmac_valido": manifest_valid_ok,
            "manifiesto_hmac_rechaza_alteracion": manifest_tamper_rejected,
            "benchmark_1mib_integro": benchmark_integrity_ok,
        },
        "benchmark_1mib": {
            "tamano_payload_bytes": bench_size,
            "scrypt_kdf_ms": round(kdf_time_ms, 2),
            "aes_gcm_cifrado_ms": round(gcm_encrypt_ms, 2),
            "aes_gcm_descifrado_ms": round(gcm_decrypt_ms, 2),
            "aes_gcm_cifrado_mb_s": round(gcm_enc_mb_s, 2),
            "aes_gcm_descifrado_mb_s": round(gcm_dec_mb_s, 2),
            "end_to_end_cifrado_ms": round(full_encrypt_ms, 2),
            "end_to_end_descifrado_ms": round(full_decrypt_ms, 2),
            "end_to_end_cifrado_mb_s": round(full_enc_mb_s, 2),
            "end_to_end_descifrado_mb_s": round(full_dec_mb_s, 2),
        },
    }

    out_path = Path(report_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def _cmd_demo(args: argparse.Namespace) -> int:
    """Ejecuta el subcomando `demo`."""
    report = run_demo(report_path=args.report, scrypt_log_n=args.scrypt_log_n)
    checks = report["verificaciones_seguridad"]
    bench = report["benchmark_1mib"]
    synth = report["archivo_sintetico"]

    print("=== Demostración de Cifrado Autenticado (AES-256-GCM + Scrypt) ===")
    print(
        f"  Archivo sintético : {synth['nombre']} "
        f"({synth['tamano_original_bytes']} B -> {synth['tamano_cifrado_bytes']} B, "
        f"+{synth['sobrecarga_contenedor_bytes']} B de cabecera+AAD+tag)"
    )
    print(
        f"  KDF Scrypt        : N=2^{report['primitivas']['scrypt_log_n']} "
        f"({report['primitivas']['scrypt_n']}), {bench['scrypt_kdf_ms']} ms"
    )
    print("  Verificaciones de seguridad:")
    for name, passed in checks.items():
        badge = "PASS" if passed else "FAIL"
        print(f"    [{badge}] {name}")
    print(
        f"  Rendimiento 1 MiB : AES-256-GCM cifrado {bench['aes_gcm_cifrado_mb_s']} MB/s | "
        f"descifrado {bench['aes_gcm_descifrado_mb_s']} MB/s"
    )
    print(
        f"  End-to-End 1 MiB  : cifrado {bench['end_to_end_cifrado_ms']} ms "
        f"({bench['end_to_end_cifrado_mb_s']} MB/s) | "
        f"descifrado {bench['end_to_end_descifrado_ms']} ms "
        f"({bench['end_to_end_descifrado_mb_s']} MB/s)"
    )
    print(f"  Reporte JSON      : {Path(args.report)}")

    if not all(checks.values()):
        print("[ERROR] Una o más verificaciones de seguridad fallaron.", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construye el analizador de argumentos CLI."""
    parser = argparse.ArgumentParser(
        prog="gestor-cifrado-archivos-aes",
        description="CLI de cifrado autenticado de archivos (AES-256-GCM + Scrypt + HMAC-SHA256).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_encrypt = subparsers.add_parser("encrypt", help="Cifra un archivo al formato .aenc")
    p_encrypt.add_argument("--input", required=True, help="Ruta del archivo de entrada")
    p_encrypt.add_argument("--output", required=True, help="Ruta del contenedor .aenc de salida")
    p_encrypt.add_argument(
        "--password-env",
        default=None,
        help="Nombre de variable de entorno con la frase secreta (si se omite, solicita por getpass)",
    )
    p_encrypt.add_argument(
        "--aad",
        default=None,
        help="Metadatos AAD opcionales (por defecto vincula nombre de archivo y versión)",
    )
    p_encrypt.add_argument(
        "--scrypt-log-n",
        type=int,
        default=DEFAULT_SCRYPT_LOG_N,
        help=f"Exponente log2(N) de Scrypt (por defecto: {DEFAULT_SCRYPT_LOG_N})",
    )
    p_encrypt.set_defaults(func=_cmd_encrypt)

    p_decrypt = subparsers.add_parser("decrypt", help="Autentica y descifra un archivo .aenc")
    p_decrypt.add_argument("--input", required=True, help="Ruta del contenedor .aenc")
    p_decrypt.add_argument("--output", required=True, help="Ruta del archivo descifrado")
    p_decrypt.add_argument(
        "--password-env",
        default=None,
        help="Nombre de variable de entorno con la frase secreta (si se omite, solicita por getpass)",
    )
    p_decrypt.set_defaults(func=_cmd_decrypt)

    p_inspect = subparsers.add_parser(
        "inspect",
        help="Inspecciona la cabecera pública de un contenedor .aenc sin contraseña",
    )
    p_inspect.add_argument("--input", required=True, help="Ruta del contenedor .aenc")
    p_inspect.add_argument(
        "--json",
        action="store_true",
        help="Imprime los metadatos en formato JSON",
    )
    p_inspect.set_defaults(func=_cmd_inspect)

    p_demo = subparsers.add_parser(
        "demo",
        help="Ejecuta una demostración de cifrado, detección de alteraciones y benchmark",
    )
    p_demo.add_argument(
        "--report",
        default="reports/resumen_cripto.json",
        help="Ruta de salida del resumen JSON (por defecto: reports/resumen_cripto.json)",
    )
    p_demo.add_argument(
        "--scrypt-log-n",
        type=int,
        default=DEFAULT_SCRYPT_LOG_N,
        help=f"Exponente log2(N) de Scrypt para la demo (por defecto: {DEFAULT_SCRYPT_LOG_N})",
    )
    p_demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Punto de entrada principal del CLI."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
