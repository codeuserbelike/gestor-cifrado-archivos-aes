# Guía de Aprendizaje: Criptografía Aplicada e Integridad de Datos

Esta guía acompaña al proyecto **`gestor-cifrado-archivos-aes`** y resume los conceptos fundamentales de criptografía defensiva que debes dominar para explicar la arquitectura del repositorio y responder entrevistas técnicas en Ciberseguridad / AppSec / Ingeniería de Sistemas.

---

## 1. Criptografía Simétrica vs. Asimétrica

| Aspecto | Criptografía Simétrica (p. ej. AES-256-GCM, ChaCha20-Poly1305) | Criptografía Asimétrica (p. ej. RSA-OAEP, X25519, Ed25519) |
| :--- | :--- | :--- |
| **Llaves** | Una sola llave secreta compartida para cifrar y descifrar. | Par de llaves matemáticamente vinculadas: pública y privada. |
| **Velocidad** | Muy alta (GB/s gracias a instrucciones de CPU como AES-NI). | Mucho más lenta (operaciones sobre números grandes o curvas elípticas). |
| **Uso típico** | Cifrar archivos, bases de datos, tráfico TLS en volumen (*data at rest / in transit*). | Intercambio de llaves, firmas digitales, certificados X.509. |
| **Desafío principal** | Distribuir y resguardar de forma segura la llave secreta. | Gestión de infraestructura de clave pública (PKI) y verificación de identidad. |

> **Cifrado híbrido (en el mundo real):** Protocolos como TLS 1.3 o PGP usan criptografía asimétrica únicamente para negociar o envolver una llave simétrica temporal, y luego cifran los datos reales con un cifrador simétrico AEAD como **AES-256-GCM**. En este proyecto de cifrado local de archivos por contraseña, la llave simétrica de 256 bits se deriva directamente de una frase secreta mediante **Scrypt**.

---

## 2. Cifrado Autenticado (AEAD): AES-256-GCM vs. AES-CBC

Históricamente se utilizaba **AES-CBC** (*Cipher Block Chaining*), pero presenta tres riesgos críticos si se implementa sin extremo cuidado:

1. **Sin garantía de integridad:** Un atacante puede voltear bits en un bloque cifrado `C[i-1]` y controlar cambios predecibles en el texto plano `P[i]` (*bit-flipping / maleabilidad*) sin que AES-CBC lance error.
2. **Ataques *Padding Oracle*:** Como CBC opera en bloques fijos de 16 bytes, requiere relleno (PKCS#7). Si un servidor revela (directamente o por tiempo de respuesta) si el relleno fue válido o inválido, un atacante puede descifrar el mensaje completo byte por byte sin conocer la llave.
3. **Errores de composición MAC:** Al combinar cifrado + MAC manualmente, hacerlo en orden equivocado (*MAC-then-Encrypt* o *Encrypt-and-MAC*) puede dejar vulnerabilidades sutiles; el estándar seguro es *Encrypt-then-MAC*.

### Por qué este proyecto usa **AES-256-GCM** (*Galois/Counter Mode*)

- Es un esquema **AEAD** (*Authenticated Encryption with Associated Data*): en una sola primitiva estándar ofrece **confidencialidad + integridad + autenticidad**.
- Internamente cifra con **AES-256 en modo CTR** (no requiere *padding* PKCS#7 → elimina los *Padding Oracles*) y calcula una **etiqueta de autenticación GHASH de 128 bits** sobre el texto cifrado **y** los metadatos públicos adicionales (**AAD**).
- Al descifrar, `AESGCM.decrypt()` verifica la etiqueta completa antes de devolver el texto plano. Si cambia **1 solo bit** (o si la contraseña es incorrecta), lanza `InvalidTag` (que nuestro motor traduce a `AuthenticationTamperError`) y no escribe nada en disco.

---

## 3. KDFs (*Key Derivation Functions*): Scrypt / Argon2 / PBKDF2 vs. Hashes Crudos

Nunca debes hacer `llave = sha256(contraseña)` para derivar una llave de cifrado. ¿Por qué?

- **SHA-256 está optimizado para velocidad**, no para frenar adivinación de contraseñas: una GPU moderna puede probar miles de millones de contraseñas por segundo.
- Sin sal aleatoria, dos usuarios con la misma contraseña obtienen exactamente la misma llave (vulnerable a tablas precalculadas / *rainbow tables*).

### Comparación de KDFs modernos

| KDF | Tipo de Dureza | Resistencia a GPU/ASIC | Notas clave |
| :--- | :--- | :---: | :--- |
| **SHA-256 directo** | Ninguna (rápido) | Muy baja | **Incorrecto** para contraseñas. Solo sirve para integridad de archivos o HMAC. |
| **PBKDF2-HMAC-SHA256** | CPU (*compute-hard*) | Media | Estándar FIPS/NIST, pero una GPU o ASIC ejecuta iteraciones de SHA-256 muy rápido con poca RAM. |
| **Scrypt** *(usado aquí)* | Memoria + CPU (*memory-hard*) | Alta | Exige ~`128 * r * N` bytes de RAM por intento (`~32 MiB` con `N=2^15, r=8, p=1`), bloqueando el paralelismo masivo en GPU/ASIC. |
| **Argon2id** | Memoria + CPU + resistente a canal lateral | Muy alta | Ganador de la *Password Hashing Competition* (PHC) y recomendación OWASP prioritaria; `Scrypt` sigue siendo una excelente alternativa estándar incluida en OpenSSL y `cryptography`. |

> **Defensa contra DoS en `src/crypto_engine.py`:** Como el archivo `.aenc` guarda `scrypt_log_n` en la cabecera, nuestro analizador rechaza cualquier valor fuera de `[10, 18]` antes de invocar `Scrypt`. Así un atacante no puede enviar un archivo malicioso con `log2(N) = 30` para agotar la RAM del servidor.

---

## 4. Sal (*Salt*) vs. Nonce / IV

Es un error frecuente confundir sal y nonce. Ambos son valores públicos (se guardan en claro en la cabecera del contenedor `.aenc`), pero cumplen funciones distintas:

- **Sal (`salt`, 16 bytes = 128 bits):**
  - **Entrada de la KDF (`Scrypt`).**
  - Garantiza que la misma contraseña genere **llaves criptográficas distintas** en cada archivo.
  - Elimina ataques de diccionarios precalculados (*rainbow tables*) y evita que un atacante detecte si dos archivos comparten contraseña.
- **Nonce / IV (`nonce`, 12 bytes = 96 bits):**
  - **Entrada del cifrador (`AES-256-GCM`).**
  - Garantiza **seguridad semántica (IND-CPA)**: cifrar el mismo texto plano dos veces con la misma llave produce textos cifrados completamente distintos.
  - **Regla de oro en AES-GCM:** **Jamás** reutilizar el mismo par `(llave, nonce)`. Si se repite, ocurre el *Forbidden Attack*: el atacante puede hacer XOR entre ambos textos cifrados (`C1 ⊕ C2 = P1 ⊕ P2`) **y** resolver un polinomio en el campo finito $GF(2^{128})$ para recuperar la subllave de autenticación GHASH (`H`) y falsificar cualquier mensaje futuro bajo esa llave.

En este proyecto la protección es doble: cada cifrado genera tanto una **sal fresca de 16 bytes** (llave derivada distinta) como un **nonce fresco de 12 bytes** con `os.urandom`.

---

## 5. Datos Asociados Autenticados (AAD)

En un esquema AEAD, los **AAD** (*Additional Authenticated Data*) son datos que viajan **en texto claro** (porque el receptor necesita leerlos antes de descifrar, como la versión del formato, parámetros KDF o el nombre de archivo), pero que **sí están protegidos contra modificaciones** por la etiqueta GCM.

En `src/crypto_engine.py`, pasamos **toda la cabecera binaria serializada** (`MAGIC + VERSION + SCRYPT_LOG_N + SALT + NONCE + AAD_LEN + AAD_METADATA`) como `associated_data` a `AESGCM.encrypt()` y `AESGCM.decrypt()`.

- **Beneficio 1 (Integridad de contexto):** Si un atacante reemplaza un archivo cifrado `nomina_enero.aenc` por `nomina_febrero.aenc` o cambia el nombre en los metadatos AAD, GCM lo rechaza.
- **Beneficio 2 (Anti-downgrade):** Si un atacante intenta modificar la versión o el parámetro `log2(N)` en la cabecera, GCM detecta la discrepancia y lanza `AuthenticationTamperError`.
- **Principio de "autenticar antes de interpretar":** En `_parse_envelope()`, los bytes de `AAD_METADATA` no se decodifican a UTF-8 antes de autenticar con GCM; así, incluso voltear el bit más significativo de un carácter ASCII produce `AuthenticationTamperError` y nunca un error ambiguo de codificación.

---

## 6. Manifiestos de Integridad con HMAC-SHA256 y Comparación en Tiempo Constante

Cuando almacenas lotes de respaldos cifrados (`.aenc`) en disco o almacenamiento de objetos, un atacante podría borrar un archivo completo del respaldo o sustituir todo un archivo `.aenc` por una versión anterior válida (*rollback attack*).

Para mitigar esto, `sign_manifest()` y `verify_hmac_manifest()` implementan un **manifiesto firmado con HMAC-SHA256**:

1. Calcula el hash `SHA-256` y tamaño en bytes de cada archivo `.aenc`.
2. Serializa la lista en JSON canónico determinista (`sort_keys=True`, sin espacios variables).
3. Firma el manifiesto con `HMAC-SHA256(llave_hmac, payload_canonico)`.
4. Al verificar, recalcula el HMAC esperado y lo compara usando **`hmac.compare_digest(esperado, recibido)`**.

### ¿Por qué `hmac.compare_digest` y no `==`?

El operador estándar `==` en Python compara cadenas carácter por carácter y se detiene en la **primera diferencia**. Un atacante con acceso repetido a un endpoint de verificación puede medir microsegundos de latencia (*timing side-channel attack*) para adivinar el HMAC byte a byte. `hmac.compare_digest` recorre siempre toda la longitud en tiempo constante, cerrando esa fuga de información.

---

## 7. Recorrido Rápido por el Código del Proyecto

- [`src/crypto_engine.py`](src/crypto_engine.py): Define el contenedor binario `.aenc` (`HEADER_STRUCT`), las excepciones (`InvalidFormatError`, `AuthenticationTamperError`), la derivación `derive_key()`, el cifrado/descifrado en memoria y en archivo (`encrypt_bytes`, `decrypt_bytes`, `encrypt_file`, `decrypt_file`), la inspección pública (`inspect_envelope`) y los manifiestos HMAC (`sign_manifest`, `verify_hmac_manifest`).
- [`main.py`](main.py): Expone los subcomandos `encrypt`, `decrypt`, `inspect` y `demo`, leyendo credenciales de forma segura (`--password-env` o `getpass`) y generando contraseñas efímeras con `secrets.token_urlsafe(18)` en `demo` para mantener el código libre de secretos embebidos (0 alertas en Bandit).
- [`tests/test_crypto.py`](tests/test_crypto.py): Valida los 7 escenarios clave (ida y vuelta binario/UTF-8, seguridad semántica, contraseña errónea, 1 bit alterado en texto cifrado, 1 bit alterado en cabecera/AAD, flujo E2E de archivos y manifiesto HMAC).

---

## 8. Nueve Preguntas y Respuestas para Entrevistas de Ciberseguridad

### 1. ¿Cuál es la diferencia entre codificación, hashing y cifrado?
- **Codificación** (Base64, UTF-8): transforma formato para transporte/almacenamiento; es reversible sin ninguna llave (no brinda seguridad).
- **Hashing** (SHA-256): función unidireccional de tamaño fijo para verificar integridad; no se puede "descifrar".
- **Cifrado** (AES-256-GCM): transforma datos para proteger confidencialidad y solo es reversible con la llave correcta.

### 2. ¿Por qué elegiste AES-256-GCM en lugar de AES-CBC o AES-ECB?
- **AES-ECB** cifra bloques idénticos en salidas idénticas, filtrando patrones visuales y estructurales del texto plano (nunca debe usarse para datos arbitrarios).
- **AES-CBC** no autentica el texto cifrado y es susceptible a ataques *Padding Oracle* y maleabilidad si no se combina cuidadosamente con *Encrypt-then-MAC*.
- **AES-256-GCM** es AEAD: aporta confidencialidad, integridad y autenticidad de datos y metadatos (AAD) en una sola operación estándar y acelerada por hardware.

### 3. ¿Qué sucede exactamente si se reutiliza un nonce en AES-GCM con la misma llave?
Es catastrófico por dos razones: (1) rompe la confidencialidad porque el flujo CTR repetido hace que $C_1 \oplus C_2 = P_1 \oplus P_2$; y (2) rompe la autenticidad (*Forbidden Attack*), permitiendo al atacante deducir la subllave GHASH `H` y falsificar etiquetas válidas para cualquier texto cifrado arbitrario.

### 4. ¿Por qué no derivar la llave AES directamente con `hashlib.sha256(password)`?
Porque SHA-256 es rápido por diseño y carece de costo en memoria y sal única. Un atacante con GPUs podría probar miles de millones de contraseñas por segundo. Un KDF *memory-hard* como **Scrypt** o **Argon2id** obliga a consumir decenas de megabytes de RAM por intento y exige una sal única por archivo, multiplicando exponencialmente el costo del ataque.

### 5. ¿La sal y el nonce deben mantenerse secretos?
No. La seguridad de la criptografía moderna sigue el **Principio de Kerckhoffs**: el esquema debe seguir siendo seguro incluso si el atacante conoce el algoritmo y todos los parámetros públicos (sal, nonce, versión, parámetro `N` de Scrypt y metadatos AAD). Lo único que debe permanecer secreto es la contraseña/llave. Lo crucial de la sal y el nonce es su **unicidad y aleatoriedad criptográfica** (`os.urandom`).

### 6. ¿Qué protege exactamente el campo AAD (*Associated Data*)?
Protege la **integridad y autenticidad** de metadatos que necesitan viajar sin cifrar (por ejemplo, cabecera del contenedor, versión, parámetro KDF o nombre original del archivo). No cifra esos metadatos, pero si alguien modifica aunque sea 1 bit de ellos, la verificación de la etiqueta GCM falla inmediatamente.

### 7. ¿Por qué usar `hmac.compare_digest()` al verificar un HMAC-SHA256?
Porque una comparación estándar (`==`) retorna apenas encuentra el primer byte distinto, revelando información temporal sobre cuántos bytes iniciales del HMAC coincidieron (*timing attack*). `hmac.compare_digest()` ejecuta la comparación en tiempo constante independientemente de dónde esté la diferencia.

### 8. ¿Por qué tu CLI evita recibir contraseñas con un flag como `--password MiClave`?
Porque los argumentos CLI quedan guardados en texto claro en el historial de la shell (`~/.bash_history`, `ConsoleHost_history.txt`), pueden aparecer en logs de CI/CD y son visibles por otros procesos locales mediante `ps aux` o herramientas de monitoreo del sistema. Leer desde `getpass` o una variable de entorno controlada reduce esa superficie de exposición.

### 9. ¿Cómo escalarías este diseño si tuvieras que cifrar archivos de 50 GB en producción?
El diseño actual carga el archivo completo en memoria para simplicidad educativa (ideal para archivos de KB a decenas de MB). Para archivos multi-gigabyte, aplicaría **cifrado autenticado por fragmentos (*chunked AEAD*)**: dividiría el archivo en bloques de p. ej. 64 KiB, derivaría una llave por archivo, usaría un nonce determinista derivado de un contador de bloque + bandera de último bloque (para evitar truncamiento y reordenamiento de fragmentos) y procesaría en *streaming* con consumo constante de RAM.
