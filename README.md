# Gestor de Cifrado Autenticado de Archivos (AES-256-GCM + Scrypt)

[![CI](https://github.com/codeuserbelike/gestor-cifrado-archivos-aes/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/gestor-cifrado-archivos-aes/actions/workflows/ci.yml)
![Python 3.14](https://img.shields.io/badge/Python-3.14-blue)
![Criptografía](https://img.shields.io/badge/AEAD-AES--256--GCM%20%2B%20Scrypt-success)
![Licencia MIT](https://img.shields.io/badge/Licencia-MIT-lightgrey)

Herramienta CLI en Python orientada a **Criptografía Aplicada e Integridad de Datos** que protege archivos mediante **cifrado autenticado (AEAD) AES-256-GCM**, derivación de llaves resistente a memoria (**Scrypt**), un **formato contenedor binario versionado (`.aenc`)** con metadatos autenticados (**AAD**) y **manifiestos de respaldo firmados con HMAC-SHA256**.

> **Principio fundamental de diseño:** Nunca se implementa criptografía artesanal (*home-rolled crypto*). Todas las primitivas criptográficas provienen de la librería estándar auditada `cryptography` (respaldada por OpenSSL) y `hmac`/`hashlib`/`secrets` de la biblioteca estándar de Python.

---

## Arquitectura Criptográfica y Flujo del Contenedor `.aenc`

Cada operación de cifrado genera una **sal aleatoria de 128 bits** (`os.urandom(16)`) y un **nonce único de 96 bits** (`os.urandom(12)`), deriva una llave simétrica de 256 bits con **Scrypt** y cifra el contenido con **AES-256-GCM**, vinculando **toda la cabecera binaria + metadatos AAD** a la etiqueta de autenticación GHASH de 128 bits.

```mermaid
flowchart LR
    P["Archivo original\n(Plaintext)"] --> GCM["AES-256-GCM\n(AEAD)"]
    PW["Frase secreta\n(ENV o getpass)"] --> KDF["Scrypt KDF\nN=2^15, r=8, p=1"]
    SALT["Sal CSPRNG\n16 bytes"] --> KDF
    KDF -->|"Llave 256 bits"| GCM
    NONCE["Nonce CSPRNG\n12 bytes"] --> GCM
    HDR["Cabecera fija (36 B)\n+ Metadatos AAD (UTF-8)"] -->|"Associated Data (AAD)"| GCM
    HDR --> ENV["Contenedor .aenc"]
    GCM -->|"Ciphertext + Tag GCM (16 B)"| ENV
```

### Especificación Binaria del Formato `.aenc` (v1, Big-Endian)

| Offset (bytes) | Tamaño | Campo | Descripción | Autenticado en GCM |
| :--- | :---: | :--- | :--- | :---: |
| `0 .. 3` | 4 B | `MAGIC` | Identificador ASCII fijo `AENC` | Sí (AAD) |
| `4` | 1 B | `VERSION` | Versión del formato (`0x01`) | Sí (AAD) |
| `5` | 1 B | `SCRYPT_LOG_N` | Exponente `log2(N)` de Scrypt (por defecto `15` → `N = 32768`; rango permitido `[10, 18]`) | Sí (AAD) |
| `6 .. 21` | 16 B | `SALT` | Sal aleatoria única por archivo (`os.urandom(16)`) | Sí (AAD) |
| `22 .. 33` | 12 B | `NONCE` | Vector de inicialización único de 96 bits para GCM (`os.urandom(12)`) | Sí (AAD) |
| `34 .. 35` | 2 B | `AAD_LEN` | Longitud `uint16` big-endian de los metadatos AAD (`0 .. 65535`) | Sí (AAD) |
| `36 .. 36+L-1` | `L` B | `AAD_METADATA` | Metadatos UTF-8 (p. ej. `{"filename":"...","format":"AENC-v1"}`) | Sí (AAD) |
| `36+L .. fin-16` | `M` B | `CIPHERTEXT` | Contenido cifrado con AES-256-CTR interno de GCM | Sí (Cifrado + Tag) |
| `fin-16 .. fin` | 16 B | `GCM_TAG` | Etiqueta de autenticación GHASH de 128 bits | Verifica todo |

> La función `inspect_envelope()` permite auditar los primeros `36 + L` bytes (versión, parámetro KDF, sal, nonce, metadatos AAD y tamaño del texto cifrado) **sin necesidad de conocer la contraseña**.

---

## Resultados Reales de la Demostración (`python main.py demo`)

Ejecución real verificada con Python 3.14.3 y `cryptography==51.0.1` (reporte exportado automáticamente en [`reports/resumen_cripto.json`](reports/resumen_cripto.json)):

### 1. Verificaciones de Seguridad y Detección de Alteraciones

| Prueba de Seguridad | Escenario Evaluado | Resultado |
| :--- | :--- | :---: |
| Integridad ida y vuelta (SHA-256) | `libro_bancario_sintetico.csv` (500 registros, `46 708 B`) cifrado y descifrado | **PASS** |
| Alteración de 1 bit en texto cifrado | `ciphertext[10] ^= 0x01` → lanza `AuthenticationTamperError` | **PASS** |
| Alteración de 1 bit en cabecera / AAD | `aad[2] ^= 0x01` → lanza `AuthenticationTamperError` | **PASS** |
| Rechazo de contraseña incorrecta | Frase secreta distinta → lanza `AuthenticationTamperError` | **PASS** |
| Seguridad semántica (IND-CPA) | Dos cifrados del mismo archivo generan sal, nonce y texto cifrado distintos | **PASS** |
| Manifiesto HMAC-SHA256 válido | Verificación en tiempo constante (`hmac.compare_digest`) de lote `.aenc` | **PASS** |
| Rechazo de alteración en manifiesto | Cambio de 1 unidad en metadato del manifiesto → verificación `False` | **PASS** |

### 2. Métricas de Rendimiento y Sobrecarga (`Scrypt N=2^15`, `r=8`, `p=1`)

| Operación / Métrica | Valor Medido | Detalle Técnico |
| :--- | :---: | :--- |
| Sobrecarga del contenedor `.aenc` | `+114 bytes` | `36 B` cabecera fija + `62 B` AAD JSON + `16 B` etiqueta GCM |
| Cifrado archivo sintético (`46.7 KB`) | `145.40 ms` | Incluye derivación Scrypt (`~32 MiB` RAM) + AES-256-GCM |
| Descifrado archivo sintético (`46.7 KB`) | `144.59 ms` | Incluye derivación Scrypt + verificación GHASH + descifrado |
| Derivación KDF Scrypt (`N = 32 768`) | `135.73 ms` | Latencia intencional para frenar ataques offline en GPU/ASIC |
| Rendimiento puro AES-256-GCM (`1 MiB` cifrado) | `1 126.00 MB/s` | `0.89 ms` (aceleración por hardware AES-NI / PCLMULQDQ) |
| Rendimiento puro AES-256-GCM (`1 MiB` descifrado) | `1 707.65 MB/s` | `0.59 ms` incluyendo validación de etiqueta de 128 bits |
| End-to-End `1 MiB` (Scrypt + AES-256-GCM) | `7.45 MB/s` / `7.14 MB/s` | `134.31 ms` cifrado / `140.14 ms` descifrado |

---

## Decisiones de Diseño de Seguridad

1. **¿Por qué AES-256-GCM (AEAD) y no AES-CBC?**  
   AES-CBC por sí solo provee confidencialidad, pero **no detecta manipulación** (*ciphertext malleability*) y es vulnerable a ataques *Padding Oracle* (como POODLE/Vaudenay) si no se combina rigurosamente con *Encrypt-then-MAC*. **AES-256-GCM** es un modo AEAD que garantiza confidencialidad, integridad y autenticidad de forma atómica, sin relleno PKCS#7, y rechaza el descifrado completo antes de entregar un solo byte al disco si la etiqueta de 128 bits no coincide.
2. **¿Por qué Scrypt en lugar de SHA-256 directo?**  
   SHA-256 está diseñado para ser extremadamente rápido (miles de millones de hashes por segundo en GPU/ASIC), lo que vuelve trivial la fuerza bruta sobre contraseñas humanas. **Scrypt** es una KDF *memory-hard* (`~32 MiB` por intento con `N = 2^15, r = 8, p = 1`) combinada con una sal aleatoria de 128 bits por archivo, lo que impide tablas arcoíris y encarece masivamente los ataques paralelos en hardware especializado. Además, el motor limita `log2(N) ∈ [10, 18]` para evitar ataques de denegación de servicio (DoS) por consumo excesivo de RAM si un atacante manipula la cabecera.
3. **¿Por qué NUNCA reutilizar un nonce de 96 bits en AES-GCM?**  
   GCM deriva internamente un flujo de cifrado CTR a partir de `(llave, nonce)`. Reutilizar el mismo nonce bajo la misma llave permite hacer XOR de ambos textos cifrados (`C1 ⊕ C2 = P1 ⊕ P2`) revelando información del texto plano **y**, peor aún, permite recuperar la subllave de autenticación GHASH (`H`) para falsificar etiquetas válidas (*Forbidden Attack*). Por ello, este proyecto genera una **sal nueva (nueva llave derivada) y un nonce nuevo de 96 bits por cada cifrado**.
4. **¿Por qué autenticar toda la cabecera binaria como AAD?**  
   Al pasar `MAGIC || VERSION || SCRYPT_LOG_N || SALT || NONCE || AAD_LEN || AAD_METADATA` como *Associated Data* a GCM, cualquier intento de alterar el nombre de archivo original o degradar el costo KDF provoca un fallo inmediato (`AuthenticationTamperError`).
5. **¿Por qué no aceptar contraseñas como parámetro CLI (`--password`)?**  
   Los argumentos de línea de comandos quedan registrados en el historial de la shell y visibles en procesos del sistema (`ps`/`Get-Process`). El CLI exige leer la frase secreta desde una variable de entorno (`--password-env`) o por entrada oculta interactiva (`getpass`).

---

## Uso del CLI

### Instalación

```bash
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
source .venv/bin/activate

pip install -r requirements.txt
```

### Ejemplos de Comandos

#### 1. Ejecutar la demostración completa y generar el reporte JSON

```bash
python main.py demo
```

#### 2. Cifrar un archivo leyendo la frase secreta desde variable de entorno

```powershell
# PowerShell
$env:MI_CLAVE_RESPALDO = "Frase-Secreta-Fuerte-2026!"
python main.py encrypt --input datos.csv --output output/datos.aenc --password-env MI_CLAVE_RESPALDO
```

```bash
# Bash / Zsh
export MI_CLAVE_RESPALDO="Frase-Secreta-Fuerte-2026!"
python main.py encrypt --input datos.csv --output output/datos.aenc --password-env MI_CLAVE_RESPALDO
```

*(Si omites `--password-env`, el CLI solicitará la frase de forma segura mediante `getpass` sin mostrar caracteres en pantalla.)*

#### 3. Inspeccionar la cabecera pública sin contraseña

```bash
python main.py inspect --input output/datos.aenc
```

#### 4. Verificar integridad AEAD y descifrar

```bash
python main.py decrypt --input output/datos.aenc --output output/datos.dec --password-env MI_CLAVE_RESPALDO
```

---

## Pruebas Automatizadas y DevSecOps (CI)

El repositorio incluye 7 pruebas unitarias en `tests/test_crypto.py` y un flujo de integración continua en [`.github/workflows/ci.yml`](.github/workflows/ci.yml) que ejecuta en cada `push` y `pull_request`:

1. `python -m pytest -v` — verificación de cifrado/descifrado, seguridad semántica, contraseña incorrecta, alteración de 1 bit en texto cifrado, alteración de 1 bit en cabecera/AAD, flujo de archivos E2E y manifiesto HMAC-SHA256.
2. `python main.py demo` — ejecución integral del pipeline de demostración y generación del resumen JSON.
3. `bandit -r src main.py -ll` — análisis estático de seguridad (SAST) exigiendo **cero vulnerabilidades** de severidad media o alta.

---

## Estructura del Proyecto

```text
gestor-cifrado-archivos-aes/
├── .github/
│   ├── dependabot.yml          # Actualizaciones semanales de pip y GitHub Actions
│   └── workflows/
│       └── ci.yml              # CI DevSecOps: pytest + demo + Bandit SAST
├── reports/
│   └── resumen_cripto.json     # Métricas reales generadas por `python main.py demo`
├── src/
│   ├── __init__.py
│   └── crypto_engine.py        # Motor AEAD (AES-256-GCM + Scrypt + formato .aenc + HMAC-SHA256)
├── tests/
│   └── test_crypto.py          # 7 pruebas unitarias de seguridad e integridad
├── GUIA_APRENDIZAJE.md         # Guía técnica de estudio y 9 preguntas de entrevista
├── LICENSE                     # Licencia MIT (2026 Orlando Mo Chen)
├── main.py                     # Interfaz CLI (encrypt, decrypt, inspect, demo)
├── README.md                   # Documentación principal del proyecto
└── requirements.txt            # Dependencias mínimas (cryptography, pytest)
```

---

## Nota Educativa

Este proyecto forma parte del portafolio de ingeniería y ciberseguridad defensiva de **Orlando Mo Chen** (Ingeniería de Sistemas, Universidad de Cartagena). Todos los archivos de prueba generados por `demo` son **100 % sintéticos** y están diseñados exclusivamente con fines educativos y de ingeniería de software segura. Para entornos productivos con archivos muy grandes (multi-gigabyte), se recomienda extender el contenedor a cifrado por bloques (*chunked AEAD* con contador de bloque en el nonce/AAD) o utilizar herramientas consolidadas como `age` o AWS KMS / Envelope Encryption.
