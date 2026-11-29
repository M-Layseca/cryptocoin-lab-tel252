"""
wallet.py - Módulo de Billeteras y Firmas Digitales (ECDSA sobre curva SECP256K1)
================================================================================
Curso: TEL252 - Criptografía y Seguridad de la Información (CryptoCoin Lab)

Primitivas criptográficas demostradas en este módulo:
1. Criptografía de Curva Elíptica (ECC): Generación de par de llaves (K_priv, K_pub)
   sobre la curva SECP256K1 (la misma utilizada por Bitcoin y Ethereum).
2. Funciones Hash (SHA-256): Derivación de una dirección pública compacta a partir
   del resumen SHA-256 truncado de la llave pública.
3. Firma Digital ECDSA (Hash-then-Sign en formato DER):
   - Firma:        (r, s) = SIGN(h(m), K_priv, k)   donde h(m) = SHA-256(m)
   - Verificación: VERIFY(h(m), (r, s), K_pub) -> True / False
4. Criptoanálisis educativo (Ataque por reutilización de nonce `k` en ECDSA):
   - Modo vulnerable (`k_fijo`): simula una billetera con RNG defectuoso que
     reutiliza el mismo nonce `k` usando matemática real sobre SECP256K1.
   - Recuperación algebraica de `k` y `K_priv` a partir de dos firmas públicas
     con la misma coordenada `r` (casos reales: Sony PS3 2010 / Android 2013).
5. Mitigación estándar RFC 6979 (Pornin, 2013):
   - Derivación determinista de nonce único `k = RFC6979(K_priv, SHA-256(m))`
     mediante HMAC-SHA256, eliminando por completo la dependencia de un RNG externo.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


# Longitud en caracteres hexadecimales de la dirección pública (40 hex = 160 bits = 20 bytes)
LONGITUD_DIRECCION_HEX = 40

# Parámetros oficiales de la curva elíptica SECP256K1: y^2 = x^3 + 7 (mod p)
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)


def sha256_bytes(datos: bytes) -> bytes:
    """Calcula el resumen binario SHA-256 (32 bytes / 256 bits) de los datos."""
    return hashlib.sha256(datos).digest()


def sha256_hex(datos: bytes) -> str:
    """Calcula el resumen hexadecimal SHA-256 (64 caracteres hex) de los datos."""
    return hashlib.sha256(datos).hexdigest()


# ==============================================================================
# Aritmética pura de curva elíptica SECP256K1 (para demostración real de k fijo)
# ==============================================================================
def _punto_sumar(
    p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    """Suma dos puntos sobre la curva SECP256K1 (a = 0, b = 7)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and (y1 + y2) % SECP256K1_P == 0:
        return None  # Punto en el infinito

    if p1 == p2:
        pendiente = (3 * x1 * x1) * pow(2 * y1, -1, SECP256K1_P) % SECP256K1_P
    else:
        pendiente = (y2 - y1) * pow(x2 - x1, -1, SECP256K1_P) % SECP256K1_P

    x3 = (pendiente * pendiente - x1 - x2) % SECP256K1_P
    y3 = (pendiente * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _punto_multiplicar(
    escalar: int, punto: Tuple[int, int]
) -> Optional[Tuple[int, int]]:
    """Multiplicación escalar `escalar * punto` mediante algoritmo double-and-add."""
    resultado: Optional[Tuple[int, int]] = None
    actual: Optional[Tuple[int, int]] = punto
    k = escalar % SECP256K1_N

    while k > 0:
        if k & 1:
            resultado = _punto_sumar(resultado, actual)
        actual = _punto_sumar(actual, actual)
        k >>= 1
    return resultado


def decodificar_firma_rs(firma_hex: str) -> Optional[Tuple[int, int]]:
    """Extrae la tupla entera (r, s) desde una firma ECDSA en formato DER hex."""
    try:
        return utils.decode_dss_signature(bytes.fromhex(firma_hex))
    except ValueError:
        return None


# ==============================================================================
# Estándar RFC 6979 (Sección 3.2): Generación determinista de nonce k (HMAC-SHA256)
# ==============================================================================
_Q_BITLEN = SECP256K1_N.bit_length()  # 256 bits
_Q_BYTELEN = (_Q_BITLEN + 7) // 8     # 32 bytes


def _int2octets(valor: int) -> bytes:
    """Codifica un entero en [0, n-1] como secuencia big-endian de 32 bytes."""
    return valor.to_bytes(_Q_BYTELEN, "big")


def _bits2int(b: bytes) -> int:
    """Convierte una secuencia de bits en entero truncando a qlen bits (RFC 6979 §2.3.2)."""
    blen = len(b) * 8
    v = int.from_bytes(b, "big")
    if blen > _Q_BITLEN:
        v >>= blen - _Q_BITLEN
    return v


def _bits2octets(b: bytes) -> bytes:
    """Reduce bits2int(b) módulo n y codifica en 32 bytes (RFC 6979 §2.3.4)."""
    z1 = _bits2int(b)
    z2 = z1 - SECP256K1_N if z1 >= SECP256K1_N else z1
    return _int2octets(z2)


def _hmac_sha256(clave: bytes, datos: bytes) -> bytes:
    return hmac.new(clave, datos, hashlib.sha256).digest()


def firmar_ecdsa_con_k(
    llave_privada_int: int, resumen_hash: bytes, k: int
) -> Optional[Tuple[int, int]]:
    """Calcula (r, s) de ECDSA sobre SECP256K1 para un nonce k dado."""
    if not (1 <= k < SECP256K1_N):
        return None
    punto_r = _punto_multiplicar(k, SECP256K1_G)
    if punto_r is None:
        return None
    r = punto_r[0] % SECP256K1_N
    if r == 0:
        return None
    z = _bits2int(resumen_hash)
    s = (pow(k, -1, SECP256K1_N) * (z + r * llave_privada_int)) % SECP256K1_N
    if s == 0:
        return None
    return r, s


def firmar_ecdsa_rfc6979(
    llave_privada_int: int, resumen_hash: bytes
) -> Tuple[int, int, int]:
    """
    Genera el nonce determinista k y la firma (r, s) según RFC 6979 (§3.2) con
    HMAC-SHA256 sobre SECP256K1 en una única multiplicación escalar k * G.
    Retorna (k, r, s).
    """
    x_octets = _int2octets(llave_privada_int)
    h1_octets = _bits2octets(resumen_hash)

    # Pasos b y c: V = 0x01 * 32, K = 0x00 * 32
    v = b"\x01" * 32
    k_hmac = b"\x00" * 32

    # Pasos d y e
    k_hmac = _hmac_sha256(k_hmac, v + b"\x00" + x_octets + h1_octets)
    v = _hmac_sha256(k_hmac, v)

    # Pasos f y g
    k_hmac = _hmac_sha256(k_hmac, v + b"\x01" + x_octets + h1_octets)
    v = _hmac_sha256(k_hmac, v)

    # Paso h: iterar hasta obtener un candidato k válido en [1, n-1] con r != 0 y s != 0
    while True:
        t = b""
        while len(t) < _Q_BYTELEN:
            v = _hmac_sha256(k_hmac, v)
            t += v

        k_candidato = _bits2int(t)
        if 1 <= k_candidato < SECP256K1_N:
            rs = firmar_ecdsa_con_k(llave_privada_int, resumen_hash, k_candidato)
            if rs is not None:
                return k_candidato, rs[0], rs[1]

        k_hmac = _hmac_sha256(k_hmac, v + b"\x00")
        v = _hmac_sha256(k_hmac, v)


def generar_nonce_rfc6979(llave_privada_int: int, resumen_hash: bytes) -> int:
    """Retorna únicamente el nonce determinista k generado según RFC 6979 (§3.2)."""
    k, _, _ = firmar_ecdsa_rfc6979(llave_privada_int, resumen_hash)
    return k


def recuperar_llave_privada_por_k_repetido(
    hash_payload_1_hex: str,
    firma_1_hex: str,
    hash_payload_2_hex: str,
    firma_2_hex: str,
    llave_publica_hex: str,
) -> Dict[str, Any]:
    """
    Ejecuta el criptoanálisis matemático real sobre SECP256K1 cuando dos firmas
    distintas reutilizaron el mismo nonce `k` (y por tanto comparten la misma `r`):

      s1 = k^(-1) * (z1 + r * d)  (mod n)
      s2 = k^(-1) * (z2 + r * d)  (mod n)

    Despejando:
      k = (z1 - z2) * (s1 - s2)^(-1)  (mod n)
      d = (s1 * k - z1) * r^(-1)      (mod n)
    """
    inicio = time.perf_counter()

    rs1 = decodificar_firma_rs(firma_1_hex)
    rs2 = decodificar_firma_rs(firma_2_hex)
    if rs1 is None or rs2 is None:
        raise ValueError("No se pudieron decodificar los valores (r, s) en DER.")

    r1, s1 = rs1
    r2, s2 = rs2
    if r1 != r2:
        raise ValueError(
            "Las dos firmas no comparten el mismo valor r; no hubo reutilización de nonce k."
        )

    z1 = int(hash_payload_1_hex, 16)
    z2 = int(hash_payload_2_hex, 16)
    if z1 == z2:
        raise ValueError(
            "Las dos transacciones tienen el mismo hash z; se requieren dos mensajes distintos."
        )

    r = r1
    r_inv = pow(r, -1, SECP256K1_N)

    # Probamos (s1 - s2) y signos alternativos por si alguna firma hubiera normalizado s -> n - s
    candidatos_s2 = [s2, (-s2) % SECP256K1_N]
    for s2_cand in candidatos_s2:
        delta_s = (s1 - s2_cand) % SECP256K1_N
        if delta_s == 0:
            continue
        k_recuperado = ((z1 - z2) * pow(delta_s, -1, SECP256K1_N)) % SECP256K1_N
        d_recuperado = ((s1 * k_recuperado - z1) * r_inv) % SECP256K1_N
        if d_recuperado == 0:
            continue

        # Verificación exacta: derivamos K_pub desde d_recuperado y comparamos con la víctima
        priv_obj = ec.derive_private_key(d_recuperado, ec.SECP256K1())
        pub_hex = priv_obj.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        ).hex()

        if pub_hex == llave_publica_hex:
            tiempo_ms = round((time.perf_counter() - inicio) * 1000, 4)
            return {
                "exito": True,
                "r_hex": f"{r:064x}",
                "s1_hex": f"{s1:064x}",
                "s2_hex": f"{s2:064x}",
                "z1_hex": f"{z1:064x}",
                "z2_hex": f"{z2:064x}",
                "k_recuperado_hex": f"{k_recuperado:064x}",
                "llave_privada_int": d_recuperado,
                "llave_privada_hex": f"{d_recuperado:064x}",
                "direccion_verificada": Billetera.derivar_direccion(pub_hex),
                "tiempo_ms": tiempo_ms,
            }

    raise ValueError(
        "No se pudo verificar una llave privada coincidente con la llave pública objetivo."
    )


class Billetera:
    """
    Representa la billetera criptográfica de un usuario en CryptoCoin Lab.

    Modos educativos de generación del nonce `k`:
    - Vulnerable (`modo_nonce="k_fijo"` o `rng_roto=True`): simula una billetera con
      RNG defectuoso que reutiliza siempre el mismo `k` (bug real PS3 2010 / Android 2013).
    - Parcheado (`modo_nonce="rfc6979"`, por defecto cuando `rng_roto=False`): usa
      derivación determinista estándar RFC 6979 (HMAC-SHA256), segura incluso sin RNG.
    - Estándar (`modo_nonce="csprng"`): usa ECDSA con CSPRNG de la librería `cryptography`.
    """

    def __init__(
        self,
        nombre: str,
        rng_roto: bool = False,
        llave_privada_int: Optional[int] = None,
        es_robada: bool = False,
        modo_nonce: Optional[str] = None,
    ) -> None:
        self.nombre: str = nombre
        if modo_nonce is None:
            self.modo_nonce: str = "k_fijo" if rng_roto else "rfc6979"
        else:
            if modo_nonce not in {"k_fijo", "rfc6979", "csprng"}:
                raise ValueError(f"Modo de nonce no soportado: {modo_nonce}")
            self.modo_nonce = modo_nonce
        self.rng_roto: bool = self.modo_nonce == "k_fijo"
        self.es_robada: bool = es_robada

        # 1. Generación o importación de la llave privada sobre SECP256K1
        if llave_privada_int is not None:
            self._llave_privada: ec.EllipticCurvePrivateKey = ec.derive_private_key(
                llave_privada_int, ec.SECP256K1()
            )
        else:
            self._llave_privada = ec.generate_private_key(ec.SECP256K1())

        # Si el RNG está roto, fijamos un único nonce k reutilizable en todas las firmas
        self._k_fijo: Optional[int] = (
            secrets.randbelow(SECP256K1_N - 2) + 1 if self.rng_roto else None
        )

        # 2. Derivación matemática de la llave pública: K_pub = K_priv * G
        self._llave_publica: ec.EllipticCurvePublicKey = (
            self._llave_privada.public_key()
        )

        # 3. Serialización de la llave pública en formato X9.62 sin comprimir (65 bytes: 0x04 || X || Y)
        self.llave_publica_hex: str = self._llave_publica.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        ).hex()

        # 4. Dirección pública = SHA-256(K_pub) truncado a 160 bits (40 caracteres hex)
        self.direccion: str = self.derivar_direccion(self.llave_publica_hex)

    @classmethod
    def desde_llave_privada(
        cls, nombre: str, llave_privada_int: int, es_robada: bool = True
    ) -> "Billetera":
        """Crea una billetera funcional a partir de una llave privada entera recuperada."""
        return cls(
            nombre=nombre,
            rng_roto=False,
            llave_privada_int=llave_privada_int,
            es_robada=es_robada,
            modo_nonce="rfc6979",
        )

    @staticmethod
    def derivar_direccion(llave_publica_hex: str) -> str:
        """
        Deriva la dirección pública de una billetera aplicando SHA-256 sobre los
        bytes de su llave pública y truncando el resultado a 40 caracteres hex (160 bits).
        """
        llave_bytes = bytes.fromhex(llave_publica_hex)
        return sha256_hex(llave_bytes)[:LONGITUD_DIRECCION_HEX]

    def obtener_llave_privada_resumen(self) -> str:
        """Vista resumida de K_priv (si fue robada, la muestra revelada para evidenciar el compromiso)."""
        valor_entero = self._llave_privada.private_numbers().private_value
        hex_priv = f"{valor_entero:064x}"
        if self.es_robada:
            return f"{hex_priv[:16]}...{hex_priv[-8:]} (COMPROMETIDA)"
        return f"{hex_priv[:8]}...{hex_priv[-8:]} (OCULTA)"

    def firmar(self, mensaje: bytes) -> str:
        """
        Firma un mensaje siguiendo el esquema explícito Hash-then-Sign:
          1. Calcula h(m) = SHA-256(mensaje)
          2. Obtiene nonce `k` según el modo configurado (`k_fijo`, `rfc6979`, `csprng`)
          3. Firma el digest con K_priv usando ECDSA-SECP256K1 en formato DER.
        """
        resumen_hash = sha256_bytes(mensaje)
        d = self._llave_privada.private_numbers().private_value

        if self.modo_nonce == "k_fijo" and self._k_fijo is not None:
            rs = firmar_ecdsa_con_k(d, resumen_hash, self._k_fijo)
            if rs is None:
                raise RuntimeError("El nonce fijo generó una firma degenerada (r=0 o s=0).")
            firma_bytes = utils.encode_dss_signature(rs[0], rs[1])
            return firma_bytes.hex()

        if self.modo_nonce == "rfc6979":
            _, r, s = firmar_ecdsa_rfc6979(d, resumen_hash)
            firma_bytes = utils.encode_dss_signature(r, s)
            return firma_bytes.hex()

        # Modo estándar CSPRNG delegado a OpenSSL / cryptography
        firma_bytes = self._llave_privada.sign(
            resumen_hash,
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
        return firma_bytes.hex()

    @staticmethod
    def verificar_firma(
        llave_publica_hex: str, mensaje: bytes, firma_hex: str
    ) -> bool:
        """
        Verifica si una firma digital ECDSA es válida para el mensaje y llave pública dados:
          1. Reconstruye K_pub desde su representación hexadecimal X9.62.
          2. Calcula h(m) = SHA-256(mensaje).
          3. Ejecuta VERIFY(h(m), firma, K_pub).
        """
        try:
            llave_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), bytes.fromhex(llave_publica_hex)
            )
            resumen_hash = sha256_bytes(mensaje)
            firma_bytes = bytes.fromhex(firma_hex)

            llave_pub.verify(
                firma_bytes,
                resumen_hash,
                ec.ECDSA(utils.Prehashed(hashes.SHA256())),
            )
            return True
        except (InvalidSignature, ValueError):
            return False

    def a_diccionario(self) -> Dict[str, Any]:
        """Serializa los datos públicos de la billetera para la API/interfaz web."""
        return {
            "nombre": self.nombre,
            "direccion": self.direccion,
            "llave_publica": self.llave_publica_hex,
            "llave_privada_vista": self.obtener_llave_privada_resumen(),
            "curva": "SECP256K1 (ECDSA + SHA-256)",
            "rng_roto": self.rng_roto,
            "modo_nonce": self.modo_nonce,
            "es_robada": self.es_robada,
        }
