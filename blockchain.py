"""
blockchain.py - Núcleo de la Blockchain Educativa (CryptoCoin Lab - TEL252)
===========================================================================
Implementa las tres estructuras fundamentales de una criptomoneda:
1. Transaccion: transferencia firmada digitalmente con ECDSA (SECP256K1) o Coinbase.
2. Bloque:      agrupa transacciones, resume su integridad en un Árbol de Merkle
                (`merkle_root`), se encadena por `hash_anterior` y se sella con PoW.
3. Blockchain:  gestiona el libro contable, la mempool, el control de saldos
                (prevención de doble gasto), el minado PoW y la auditoría de integridad.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple

from merkle_tree import ArbolMerkle
from wallet import Billetera, decodificar_firma_rs, sha256_hex


EMISOR_COINBASE = "COINBASE"
HASH_GENESIS_ANTERIOR = "0" * 64


class Transaccion:
    """
    Representa una transferencia de CryptoCoins (CC) entre dos direcciones.

    Firma digital ECDSA:
      h(tx) = SHA-256(emisor, receptor, monto, timestamp)
      s = SIGN(h(tx), K_priv_emisor) -> par (r, s) codificado en DER.
    """

    def __init__(
        self,
        emisor: str,
        receptor: str,
        monto: float,
        llave_publica_emisor: Optional[str] = None,
        firma: Optional[str] = None,
        timestamp: Optional[float] = None,
        etiqueta_emisor: str = "",
        etiqueta_receptor: str = "",
        firmada_por_atacante: bool = False,
    ) -> None:
        self.emisor: str = emisor
        self.receptor: str = receptor
        self.monto: float = round(float(monto), 4)
        self.timestamp: float = (
            round(timestamp, 4) if timestamp is not None else round(time.time(), 4)
        )
        self.llave_publica_emisor: Optional[str] = llave_publica_emisor
        self.firma: Optional[str] = firma
        self.etiqueta_emisor: str = etiqueta_emisor
        self.etiqueta_receptor: str = etiqueta_receptor
        # Marca únicamente visual para resaltar en la UI las txs creadas con la llave robada
        self.firmada_por_atacante: bool = firmada_por_atacante

    def es_coinbase(self) -> bool:
        """Indica si es una transacción Coinbase (recompensa de minado)."""
        return self.emisor == EMISOR_COINBASE

    def obtener_payload_bytes(self) -> bytes:
        """Serializa de forma determinista los campos firmados por ECDSA."""
        payload = {
            "emisor": self.emisor,
            "receptor": self.receptor,
            "monto": self.monto,
            "timestamp": self.timestamp,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def calcular_hash_payload(self) -> str:
        """Calcula z = h(tx) = SHA-256(payload), el digest exacto que se firma."""
        return sha256_hex(self.obtener_payload_bytes())

    def calcular_hash(self) -> str:
        """Calcula el TxID (SHA-256 de la transacción completa) usado como hoja del Árbol de Merkle."""
        datos_completos = {
            "emisor": self.emisor,
            "receptor": self.receptor,
            "monto": self.monto,
            "timestamp": self.timestamp,
            "llave_publica_emisor": self.llave_publica_emisor,
            "firma": self.firma,
        }
        serializado = json.dumps(
            datos_completos, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return sha256_hex(serializado)

    def firmar_con_billetera(self, billetera: Billetera) -> None:
        """Firma la transacción usando la llave privada de `billetera`."""
        self.llave_publica_emisor = billetera.llave_publica_hex
        self.firma = billetera.firmar(self.obtener_payload_bytes())

    def verificar_firma(self) -> Tuple[bool, str]:
        """
        Verifica criptográficamente la transacción:
        1. Transacciones Coinbase no llevan firma de emisor.
        2. Comprueba que SHA-256(K_pub)[:40] coincida con `emisor`.
        3. Verifica la firma ECDSA (SECP256K1) sobre SHA-256(payload).
        """
        if self.es_coinbase():
            return True, "Transacción Coinbase válida."

        if not self.llave_publica_emisor or not self.firma:
            return False, "Falta llave pública o firma digital."

        try:
            direccion_derivada = Billetera.derivar_direccion(self.llave_publica_emisor)
        except ValueError:
            return False, "Llave pública con formato hexadecimal inválido."

        if direccion_derivada != self.emisor:
            return False, "La llave pública no corresponde a la dirección emisora."

        if not Billetera.verificar_firma(
            self.llave_publica_emisor, self.obtener_payload_bytes(), self.firma
        ):
            return False, "Firma digital ECDSA inválida."

        return True, "Firma ECDSA válida."

    def a_diccionario(self) -> Dict[str, Any]:
        """Serializa la transacción junto con sus valores públicos (z, r, s) para la interfaz."""
        firma_valida, detalle_firma = self.verificar_firma()
        rs = decodificar_firma_rs(self.firma) if self.firma else None
        return {
            "tx_hash": self.calcular_hash(),
            "hash_payload": self.calcular_hash_payload(),
            "emisor": self.emisor,
            "receptor": self.receptor,
            "etiqueta_emisor": self.etiqueta_emisor or self.emisor[:10],
            "etiqueta_receptor": self.etiqueta_receptor or self.receptor[:10],
            "monto": self.monto,
            "timestamp": self.timestamp,
            "es_coinbase": self.es_coinbase(),
            "llave_publica_emisor": self.llave_publica_emisor,
            "firma": self.firma,
            "firma_r": f"{rs[0]:064x}" if rs else None,
            "firma_s": f"{rs[1]:064x}" if rs else None,
            "firma_valida": firma_valida,
            "detalle_firma": detalle_firma,
            "firmada_por_atacante": self.firmada_por_atacante,
        }


class Bloque:
    """Bloque de la blockchain con Árbol de Merkle, encadenamiento SHA-256 y Proof of Work."""

    def __init__(
        self,
        indice: int,
        transacciones: List[Transaccion],
        hash_anterior: str,
        dificultad: int = 3,
        timestamp: Optional[float] = None,
    ) -> None:
        self.indice: int = indice
        self.timestamp: float = (
            round(timestamp, 4) if timestamp is not None else round(time.time(), 4)
        )
        self.transacciones: List[Transaccion] = transacciones
        self.hash_anterior: str = hash_anterior
        self.dificultad: int = dificultad
        self.nonce: int = 0
        self.merkle_root: str = self.calcular_merkle_root()
        self.hash_bloque: str = self.calcular_hash()
        self.tiempo_minado_ms: float = 0.0
        self.intentos_minado: int = 0

    def construir_arbol_merkle(self) -> ArbolMerkle:
        return ArbolMerkle([tx.calcular_hash() for tx in self.transacciones])

    def calcular_merkle_root(self) -> str:
        return self.construir_arbol_merkle().raiz

    def obtener_cabecera_bytes(self, merkle_root_override: Optional[str] = None) -> bytes:
        cabecera = {
            "indice": self.indice,
            "timestamp": self.timestamp,
            "hash_anterior": self.hash_anterior,
            "merkle_root": (
                merkle_root_override
                if merkle_root_override is not None
                else self.merkle_root
            ),
            "dificultad": self.dificultad,
            "nonce": self.nonce,
        }
        return json.dumps(cabecera, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def calcular_hash(self, merkle_root_override: Optional[str] = None) -> str:
        return sha256_hex(self.obtener_cabecera_bytes(merkle_root_override))

    def minar(self, dificultad: Optional[int] = None) -> Dict[str, Any]:
        """Ejecuta Proof of Work buscando un nonce cuyo SHA-256 inicie con N ceros."""
        if dificultad is not None:
            self.dificultad = dificultad

        self.merkle_root = self.calcular_merkle_root()
        objetivo = "0" * self.dificultad

        inicio = time.perf_counter()
        self.nonce = 0
        intentos = 0

        while True:
            intentos += 1
            hash_candidato = self.calcular_hash()
            if hash_candidato.startswith(objetivo):
                self.hash_bloque = hash_candidato
                break
            self.nonce += 1

        self.tiempo_minado_ms = round((time.perf_counter() - inicio) * 1000, 2)
        self.intentos_minado = intentos

        return {
            "indice": self.indice,
            "nonce": self.nonce,
            "merkle_root": self.merkle_root,
            "hash_bloque": self.hash_bloque,
            "dificultad": self.dificultad,
            "intentos": intentos,
            "tiempo_ms": self.tiempo_minado_ms,
        }

    def a_diccionario(self) -> Dict[str, Any]:
        arbol = self.construir_arbol_merkle()
        return {
            "indice": self.indice,
            "timestamp": self.timestamp,
            "hash_anterior": self.hash_anterior,
            "merkle_root": self.merkle_root,
            "hash_bloque": self.hash_bloque,
            "dificultad": self.dificultad,
            "nonce": self.nonce,
            "tiempo_minado_ms": self.tiempo_minado_ms,
            "intentos_minado": self.intentos_minado,
            "transacciones": [tx.a_diccionario() for tx in self.transacciones],
            "arbol_merkle": arbol.a_diccionario(),
        }


class Blockchain:
    """Libro contable educativo con PoW, Coinbase, control de saldos y auditoría."""

    def __init__(
        self,
        dificultad: int = 3,
        recompensa_minado: float = 100.0,
        crear_genesis: bool = True,
    ) -> None:
        self.dificultad: int = dificultad
        self.recompensa_minado: float = recompensa_minado
        self.cadena: List[Bloque] = []
        self.transacciones_pendientes: List[Transaccion] = []

        if crear_genesis:
            self._crear_bloque_genesis()

    def _crear_bloque_genesis(self) -> None:
        tx_genesis = Transaccion(
            emisor=EMISOR_COINBASE,
            receptor="GENESIS_TEL252",
            monto=0.0,
            etiqueta_emisor="COINBASE",
            etiqueta_receptor="Bloque Génesis",
        )
        bloque_genesis = Bloque(
            indice=0,
            transacciones=[tx_genesis],
            hash_anterior=HASH_GENESIS_ANTERIOR,
            dificultad=self.dificultad,
        )
        bloque_genesis.minar(self.dificultad)
        self.cadena.append(bloque_genesis)

    @property
    def ultimo_bloque(self) -> Bloque:
        return self.cadena[-1]

    def obtener_saldo(self, direccion: str, incluir_pendientes: bool = True) -> float:
        """Calcula el saldo de una dirección recorriendo la cadena (y la mempool si se indica)."""
        saldo = 0.0
        for bloque in self.cadena:
            for tx in bloque.transacciones:
                if tx.receptor == direccion:
                    saldo += tx.monto
                if tx.emisor == direccion:
                    saldo -= tx.monto

        if incluir_pendientes:
            for tx in self.transacciones_pendientes:
                if tx.emisor == direccion:
                    saldo -= tx.monto

        return round(saldo, 4)

    def agregar_transaccion(self, transaccion: Transaccion) -> Tuple[bool, str]:
        """Valida firma ECDSA y saldo disponible antes de aceptar en la mempool."""
        if transaccion.es_coinbase():
            return False, "Las transacciones Coinbase solo se generan al minar."
        if transaccion.monto <= 0:
            return False, "El monto debe ser mayor a 0 CC."
        if transaccion.emisor == transaccion.receptor:
            return False, "Emisor y receptor no pueden ser iguales."

        firma_ok, motivo_firma = transaccion.verificar_firma()
        if not firma_ok:
            return False, motivo_firma

        saldo_disponible = self.obtener_saldo(
            transaccion.emisor, incluir_pendientes=True
        )
        if saldo_disponible < transaccion.monto:
            return (
                False,
                f"Saldo insuficiente: disponible = {saldo_disponible:.2f} CC, "
                f"solicitado = {transaccion.monto:.2f} CC.",
            )

        self.transacciones_pendientes.append(transaccion)
        return True, f"Transacción firmada y aceptada (TxID: {transaccion.calcular_hash()[:14]}...)."

    def minar_bloque_pendiente(
        self,
        direccion_minero: str,
        etiqueta_minero: str = "Minero",
        recompensa: Optional[float] = None,
    ) -> Tuple[Bloque, Dict[str, Any]]:
        """Empaqueta Coinbase + mempool en un nuevo bloque y resuelve Proof of Work."""
        monto_recompensa = (
            recompensa if recompensa is not None else self.recompensa_minado
        )
        tx_coinbase = Transaccion(
            emisor=EMISOR_COINBASE,
            receptor=direccion_minero,
            monto=monto_recompensa,
            etiqueta_emisor="COINBASE",
            etiqueta_receptor=etiqueta_minero,
        )
        nuevo_bloque = Bloque(
            indice=len(self.cadena),
            transacciones=[tx_coinbase] + list(self.transacciones_pendientes),
            hash_anterior=self.ultimo_bloque.hash_bloque,
            dificultad=self.dificultad,
        )
        stats = nuevo_bloque.minar(self.dificultad)
        self.cadena.append(nuevo_bloque)
        self.transacciones_pendientes.clear()
        return nuevo_bloque, stats

    def validar_cadena(self) -> Dict[str, Any]:
        """Verifica firmas ECDSA, Merkle Root, hashes de bloque, PoW y enlaces."""
        cadena_valida = True
        errores_globales: List[str] = []
        hash_real_anterior: Optional[str] = None

        for i, bloque in enumerate(self.cadena):
            for j, tx in enumerate(bloque.transacciones):
                ok_tx, msg_tx = tx.verificar_firma()
                if not ok_tx:
                    cadena_valida = False
                    errores_globales.append(f"[Bloque #{i} Tx #{j}] {msg_tx}")

            merkle_recalculado = bloque.calcular_merkle_root()
            if merkle_recalculado != bloque.merkle_root:
                cadena_valida = False
                errores_globales.append(f"[Bloque #{i}] Merkle Root alterado.")

            hash_real = bloque.calcular_hash(merkle_root_override=merkle_recalculado)
            if hash_real != bloque.hash_bloque or not hash_real.startswith("0" * bloque.dificultad):
                cadena_valida = False
                errores_globales.append(f"[Bloque #{i}] Hash o Proof of Work inválido.")

            if i == 0 and bloque.hash_anterior != HASH_GENESIS_ANTERIOR:
                cadena_valida = False
                errores_globales.append("[Bloque #0] hash_anterior de Génesis inválido.")
            elif i > 0 and bloque.hash_anterior != hash_real_anterior:
                cadena_valida = False
                errores_globales.append(f"[Bloque #{i}] Enlace roto con Bloque #{i - 1}.")

            hash_real_anterior = hash_real

        return {
            "cadena_valida": cadena_valida,
            "total_bloques": len(self.cadena),
            "errores": errores_globales,
        }

    def generar_y_verificar_prueba_merkle(
        self, indice_bloque: int, indice_tx: int
    ) -> Dict[str, Any]:
        """Genera y verifica una prueba de inclusión SPV para una transacción."""
        bloque = self.cadena[indice_bloque]
        tx = bloque.transacciones[indice_tx]
        arbol = bloque.construir_arbol_merkle()
        hash_hoja = tx.calcular_hash()
        prueba = arbol.generar_prueba_inclusion(indice_tx)
        valida = ArbolMerkle.verificar_prueba_inclusion(
            hash_hoja, prueba, bloque.merkle_root
        )
        return {
            "indice_bloque": indice_bloque,
            "indice_tx": indice_tx,
            "tx_hash": hash_hoja,
            "merkle_root_cabecera": bloque.merkle_root,
            "prueba_inclusion": prueba,
            "valida_contra_cabecera": valida,
        }
