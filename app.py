"""
app.py - Simulador Enfocado en Vulnerabilidad ECDSA (Reutilización de Nonce k)
==============================================================================
Curso: TEL252 - Criptografía y Seguridad de la Información (CryptoCoin Lab)

Demuestra de forma clara y lineal el ataque real de Sony PS3 (2010) y billeteras
Bitcoin de Android (2013):
1. Alice (víctima) comienza con 100 CC en una blockchain real (SECP256K1 + SHA-256 + Merkle + PoW).
2. En MODO VULNERABLE, la billetera de Alice reutiliza el mismo nonce `k` al firmar.
3. Alice envía 2 pagos normales a Bob -> ambas firmas son 100% válidas, pero comparten `r`.
4. Eve (atacante) intercepta las 2 firmas públicas, despeja `k` y `K_priv` sobre SECP256K1
   y vacía la cuenta de Alice con una firma completamente legítima.
5. Al activar el MODO PARCHEADO (`k` único / RFC 6979), cada firma produce un `r` distinto
   y el ataque se vuelve matemáticamente imposible.

Ejecución manual:
    uvicorn app:app --reload
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from blockchain import Blockchain, Transaccion
from wallet import (
    Billetera,
    decodificar_firma_rs,
    recuperar_llave_privada_por_k_repetido,
)


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="CryptoCoin Lab — Vulnerabilidad ECDSA Nonce k (TEL252)",
    version="3.0.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class EstadoSimulador:
    """Mantiene el escenario limpio de 3 actores: Alice (víctima), Bob y Eve (atacante)."""

    def __init__(self) -> None:
        self.modo_vulnerable: bool = True
        self.alice: Billetera = Billetera("Alice", rng_roto=True)
        self.bob: Billetera = Billetera("Bob", rng_roto=False)
        self.eve: Billetera = Billetera("Eve", rng_roto=False)
        self.llave_robada_alice: Optional[Billetera] = None
        self.criptoanalisis_resultado: Optional[Dict[str, Any]] = None
        self.blockchain: Blockchain = Blockchain(dificultad=3, recompensa_minado=100.0)
        self.reiniciar(modo_vulnerable=True)

    def reiniciar(self, modo_vulnerable: Optional[bool] = None) -> None:
        """Reinicia la blockchain en Modo Vulnerable (k fijo) o Modo Parcheado (k único)."""
        if modo_vulnerable is not None:
            self.modo_vulnerable = modo_vulnerable

        self.alice = Billetera("Alice", rng_roto=self.modo_vulnerable)
        self.bob = Billetera("Bob", rng_roto=False)
        self.eve = Billetera("Eve", rng_roto=False)
        self.llave_robada_alice = None
        self.criptoanalisis_resultado = None

        self.blockchain = Blockchain(
            dificultad=3,
            recompensa_minado=100.0,
            crear_genesis=True,
        )
        # Bloque #1: Coinbase otorga 100 CC iniciales a Alice
        self.blockchain.minar_bloque_pendiente(
            direccion_minero=self.alice.direccion,
            etiqueta_minero="Alice",
            recompensa=100.0,
        )

    def _firmas_publicas_de_alice(self) -> List[Dict[str, Any]]:
        """Recolecta todas las firmas ECDSA públicas hechas por Alice (bloques + mempool)."""
        lista: List[Dict[str, Any]] = []

        def procesar(tx: Transaccion, ubicacion: str) -> None:
            if tx.es_coinbase() or tx.emisor != self.alice.direccion or not tx.firma:
                return
            rs = decodificar_firma_rs(tx.firma)
            if rs is None:
                return
            lista.append(
                {
                    "ubicacion": ubicacion,
                    "tx_hash": tx.calcular_hash(),
                    "hash_payload": tx.calcular_hash_payload(),
                    "receptor": tx.etiqueta_receptor,
                    "monto": tx.monto,
                    "r_hex": f"{rs[0]:064x}",
                    "s_hex": f"{rs[1]:064x}",
                    "firmada_por_atacante": tx.firmada_por_atacante,
                }
            )

        for bloque in self.blockchain.cadena:
            for tx in bloque.transacciones:
                procesar(tx, f"Bloque #{bloque.indice}")
        for tx in self.blockchain.transacciones_pendientes:
            procesar(tx, "Mempool")

        return lista

    def _detectar_colision_r(
        self, firmas: List[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """Busca dos firmas de Alice sobre mensajes distintos (z1 != z2) con el mismo r."""
        por_r: Dict[str, List[Dict[str, Any]]] = {}
        for f in firmas:
            por_r.setdefault(f["r_hex"], []).append(f)

        for r_hex, grupo in por_r.items():
            distintos_z: Dict[str, Dict[str, Any]] = {}
            for item in grupo:
                distintos_z.setdefault(item["hash_payload"], item)
            pares = list(distintos_z.values())
            if len(pares) >= 2:
                return {
                    "r_hex": r_hex,
                    "tx1": pares[0],
                    "tx2": pares[1],
                }
        return None

    def construir_estado(self) -> Dict[str, Any]:
        firmas_alice = self._firmas_publicas_de_alice()
        colision = self._detectar_colision_r(firmas_alice)

        actores = []
        for rol, billetera in [
            ("Víctima", self.alice),
            ("Comercio", self.bob),
            ("Atacante", self.eve),
        ]:
            datos = billetera.a_diccionario()
            datos["rol"] = rol
            datos["saldo_confirmado"] = self.blockchain.obtener_saldo(
                billetera.direccion, incluir_pendientes=False
            )
            datos["saldo_disponible"] = self.blockchain.obtener_saldo(
                billetera.direccion, incluir_pendientes=True
            )
            datos["comprometida"] = bool(
                billetera is self.alice and self.llave_robada_alice is not None
            )
            actores.append(datos)

        return {
            "modo_vulnerable": self.modo_vulnerable,
            "billeteras": actores,
            "firmas_alice": firmas_alice,
            "colision_detectada": colision,
            "llave_robada": self.llave_robada_alice is not None,
            "criptoanalisis": self.criptoanalisis_resultado,
            "mempool": [tx.a_diccionario() for tx in self.blockchain.transacciones_pendientes],
            "cadena": [b.a_diccionario() for b in self.blockchain.cadena],
            "auditoria": self.blockchain.validar_cadena(),
        }


sim = EstadoSimulador()


# ==============================================================================
# Modelos de entrada
# ==============================================================================
class PagoAliceRequest(BaseModel):
    monto: float = Field(..., gt=0)
    minar_automatico: bool = True


class RoboEveRequest(BaseModel):
    monto: float = Field(..., gt=0)


class CambiarModoRequest(BaseModel):
    modo_vulnerable: bool


# ==============================================================================
# Endpoints REST
# ==============================================================================
@app.get("/", include_in_schema=False)
def inicio() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/estado")
def obtener_estado() -> Dict[str, Any]:
    return sim.construir_estado()


@app.post("/api/modo")
def cambiar_modo(req: CambiarModoRequest) -> Dict[str, Any]:
    """Cambia entre Modo Vulnerable (k fijo) y Modo Parcheado (k único) reiniciando limpio."""
    sim.reiniciar(modo_vulnerable=req.modo_vulnerable)
    return {"ok": True, "estado": sim.construir_estado()}


@app.post("/api/reiniciar")
def reiniciar() -> Dict[str, Any]:
    sim.reiniciar(modo_vulnerable=sim.modo_vulnerable)
    return {"ok": True, "estado": sim.construir_estado()}


@app.post("/api/paso1/pago-alice")
def paso1_pago_alice(req: PagoAliceRequest) -> Dict[str, Any]:
    """
    PASO 1: Alice hace un pago normal a Bob usando su propia billetera.
    - Si está en Modo Vulnerable, su billetera reutiliza el mismo nonce `k`.
    - Si está en Modo Parcheado, usa un nonce `k` único por firma.
    """
    tx = Transaccion(
        emisor=sim.alice.direccion,
        receptor=sim.bob.direccion,
        monto=req.monto,
        etiqueta_emisor="Alice",
        etiqueta_receptor="Bob",
    )
    tx.firmar_con_billetera(sim.alice)

    aceptada, mensaje = sim.blockchain.agregar_transaccion(tx)
    if not aceptada:
        raise HTTPException(status_code=400, detail=mensaje)

    stats_minado = None
    if req.minar_automatico:
        # Minamos con recompensa 0 para mantener los saldos limpios y fáciles de seguir (100 CC totales)
        _, stats_minado = sim.blockchain.minar_bloque_pendiente(
            direccion_minero=sim.bob.direccion,
            etiqueta_minero="Red (PoW)",
            recompensa=0.0,
        )

    return {
        "ok": True,
        "mensaje": mensaje,
        "transaccion": tx.a_diccionario(),
        "minado": stats_minado,
        "estado": sim.construir_estado(),
    }


@app.post("/api/paso2/crackear-llave")
def paso2_crackear_llave() -> Dict[str, Any]:
    """
    PASO 2 (ATAQUE CRIPTOGRÁFICO):
    Eve toma 2 firmas públicas de Alice que compartan la misma coordenada `r`,
    resuelve el sistema de ecuaciones modulares sobre SECP256K1 para despejar `k`
    y luego la llave privada `K_priv` de Alice.
    """
    firmas = sim._firmas_publicas_de_alice()
    colision = sim._detectar_colision_r(firmas)
    if colision is None:
        raise HTTPException(
            status_code=400,
            detail=(
                "No existe ninguna colisión de r. En modo parcheado cada firma usa un "
                "nonce k único, por lo que el ataque es matemáticamente imposible."
            ),
        )

    # Recuperar objetos Transaccion reales por tx_hash
    tx_por_hash: Dict[str, Transaccion] = {}
    for b in sim.blockchain.cadena:
        for tx in b.transacciones:
            tx_por_hash[tx.calcular_hash()] = tx
    for tx in sim.blockchain.transacciones_pendientes:
        tx_por_hash[tx.calcular_hash()] = tx

    tx1 = tx_por_hash[colision["tx1"]["tx_hash"]]
    tx2 = tx_por_hash[colision["tx2"]["tx_hash"]]

    resultado = recuperar_llave_privada_por_k_repetido(
        hash_payload_1_hex=tx1.calcular_hash_payload(),
        firma_1_hex=tx1.firma or "",
        hash_payload_2_hex=tx2.calcular_hash_payload(),
        firma_2_hex=tx2.firma or "",
        llave_publica_hex=sim.alice.llave_publica_hex,
    )

    sim.llave_robada_alice = Billetera.desde_llave_privada(
        nombre="Alice [Robada por Eve]",
        llave_privada_int=resultado["llave_privada_int"],
        es_robada=True,
    )
    sim.criptoanalisis_resultado = {
        "r_hex": resultado["r_hex"],
        "s1_hex": resultado["s1_hex"],
        "s2_hex": resultado["s2_hex"],
        "z1_hex": resultado["z1_hex"],
        "z2_hex": resultado["z2_hex"],
        "k_recuperado_hex": resultado["k_recuperado_hex"],
        "llave_privada_hex": resultado["llave_privada_hex"],
        "direccion_verificada": resultado["direccion_verificada"],
        "tiempo_ms": resultado["tiempo_ms"],
    }

    return {
        "ok": True,
        "criptoanalisis": sim.criptoanalisis_resultado,
        "estado": sim.construir_estado(),
    }


@app.post("/api/paso3/robar-fondos")
def paso3_robar_fondos(req: RoboEveRequest) -> Dict[str, Any]:
    """
    PASO 3 (IMPACTO REAL):
    Eve firma una transacción desde la cuenta de Alice hacia Eve usando la llave
    privada que acaba de calcular. La red la verifica y la acepta como 100% legítima.
    """
    if sim.llave_robada_alice is None:
        raise HTTPException(
            status_code=400,
            detail="Eve todavía no ha recuperado la llave privada de Alice.",
        )

    tx_robo = Transaccion(
        emisor=sim.alice.direccion,
        receptor=sim.eve.direccion,
        monto=req.monto,
        etiqueta_emisor="Alice (Firma robada)",
        etiqueta_receptor="Eve (Atacante)",
        firmada_por_atacante=True,
    )
    tx_robo.firmar_con_billetera(sim.llave_robada_alice)

    aceptada, mensaje = sim.blockchain.agregar_transaccion(tx_robo)
    if not aceptada:
        raise HTTPException(status_code=400, detail=mensaje)

    _, stats_minado = sim.blockchain.minar_bloque_pendiente(
        direccion_minero=sim.eve.direccion,
        etiqueta_minero="Red (PoW)",
        recompensa=0.0,
    )

    return {
        "ok": True,
        "mensaje": mensaje,
        "transaccion": tx_robo.a_diccionario(),
        "minado": stats_minado,
        "estado": sim.construir_estado(),
    }


@app.get("/api/merkle-proof/{indice_bloque}/{indice_tx}")
def obtener_prueba_merkle(indice_bloque: int, indice_tx: int) -> Dict[str, Any]:
    try:
        return sim.blockchain.generar_y_verificar_prueba_merkle(
            indice_bloque, indice_tx
        )
    except IndexError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
