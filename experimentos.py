"""
experimentos.py - Evaluación Empírica del Proyecto CryptoCoin Lab (TEL252)
==========================================================================
Ejecuta 3 experimentos reproducibles para validar la hipótesis del proyecto:
  1. Criptoanálisis por reutilización de nonce `k` (modo vulnerable) vs.
     mitigación determinista estándar RFC 6979 (HMAC-SHA256) y CSPRNG.
  2. Contraste de integridad de blockchain: robo con llave privada recuperada
     (cadena 100% intacta y SPV válida) vs. alteración directa de un bloque
     (efecto avalancha SHA-256 + detección inmediata).
  3. Escalabilidad de Proof of Work (PoW) y pruebas de inclusión Merkle SPV.

Genera:
  - resultados/resultados_experimentos.json
  - resultados/fig1_comparativa_modos.png
  - resultados/fig2_pow_dificultad.png
  - resultados/fig3_merkle_spv.png
"""

from __future__ import annotations

import json
import math
import statistics
import time
from pathlib import Path
from typing import Any, Dict, List

from blockchain import Blockchain, Transaccion
from merkle_tree import ArbolMerkle
from wallet import (
    Billetera,
    decodificar_firma_rs,
    recuperar_llave_privada_por_k_repetido,
    sha256_hex,
)

RESULTADOS_DIR = Path(__file__).resolve().parent / "resultados"


def _distancia_hamming_bits(hex_a: str, hex_b: str) -> float:
    """Porcentaje de bits distintos entre dos hashes hexadecimales de igual longitud."""
    val_a = int(hex_a, 16)
    val_b = int(hex_b, 16)
    xor_val = val_a ^ val_b
    total_bits = len(hex_a) * 4
    return round((xor_val.bit_count() / total_bits) * 100.0, 2)


def experimento_1_ecdsa_vs_rfc6979(ensayos: int = 50) -> Dict[str, Any]:
    """
    Compara empíricamente 3 modos de generación de nonce k en ECDSA-SECP256K1:
      - k_fijo  (Vulnerable: RNG roto que reutiliza k)
      - rfc6979 (Parcheado: RFC 6979 determinista con HMAC-SHA256)
      - csprng  (Estándar OpenSSL / cryptography)
    """
    resumen_modos: Dict[str, Any] = {}

    for modo in ("k_fijo", "rfc6979", "csprng"):
        tiempos_firma_ms: List[float] = []
        tiempos_ataque_ms: List[float] = []
        firmas_validas = 0
        total_firmas = 0
        colisiones_r = 0
        llaves_recuperadas = 0

        for i in range(ensayos):
            billetera = Billetera(f"Alice_{i}", modo_nonce=modo)
            msg1 = f"pago:Alice->Bob:10.0:tx1:ensayo={i}".encode("utf-8")
            msg2 = f"pago:Alice->Bob:15.0:tx2:ensayo={i}".encode("utf-8")

            t0 = time.perf_counter()
            firma1 = billetera.firmar(msg1)
            t1 = time.perf_counter()
            firma2 = billetera.firmar(msg2)
            t2 = time.perf_counter()

            tiempos_firma_ms.append((t1 - t0) * 1000.0)
            tiempos_firma_ms.append((t2 - t1) * 1000.0)

            total_firmas += 2
            if Billetera.verificar_firma(billetera.llave_publica_hex, msg1, firma1):
                firmas_validas += 1
            if Billetera.verificar_firma(billetera.llave_publica_hex, msg2, firma2):
                firmas_validas += 1

            rs1 = decodificar_firma_rs(firma1)
            rs2 = decodificar_firma_rs(firma2)
            assert rs1 is not None and rs2 is not None

            if rs1[0] == rs2[0]:
                colisiones_r += 1
                res_ataque = recuperar_llave_privada_por_k_repetido(
                    hash_payload_1_hex=sha256_hex(msg1),
                    firma_1_hex=firma1,
                    hash_payload_2_hex=sha256_hex(msg2),
                    firma_2_hex=firma2,
                    llave_publica_hex=billetera.llave_publica_hex,
                )
                if res_ataque["exito"]:
                    llaves_recuperadas += 1
                    tiempos_ataque_ms.append(res_ataque["tiempo_ms"])

        resumen_modos[modo] = {
            "ensayos": ensayos,
            "total_firmas": total_firmas,
            "tasa_validez_openssl_pct": round((firmas_validas / total_firmas) * 100.0, 2),
            "colisiones_r": colisiones_r,
            "tasa_colision_r_pct": round((colisiones_r / ensayos) * 100.0, 2),
            "llaves_recuperadas": llaves_recuperadas,
            "tasa_recuperacion_clave_pct": round((llaves_recuperadas / ensayos) * 100.0, 2),
            "firma_tiempo_promedio_ms": round(statistics.mean(tiempos_firma_ms), 4),
            "firma_tiempo_mediana_ms": round(statistics.median(tiempos_firma_ms), 4),
            "firma_tiempo_desv_ms": round(statistics.stdev(tiempos_firma_ms), 4),
            "ataque_tiempo_promedio_ms": (
                round(statistics.mean(tiempos_ataque_ms), 4) if tiempos_ataque_ms else None
            ),
            "ataque_tiempo_mediana_ms": (
                round(statistics.median(tiempos_ataque_ms), 4) if tiempos_ataque_ms else None
            ),
            "ataque_tiempo_min_ms": (
                round(min(tiempos_ataque_ms), 4) if tiempos_ataque_ms else None
            ),
            "ataque_tiempo_max_ms": (
                round(max(tiempos_ataque_ms), 4) if tiempos_ataque_ms else None
            ),
        }

    # Prueba adicional de propiedades de RFC 6979 (determinismo y ausencia de colisiones en 100 txs)
    w_rfc = Billetera("Alice_RFC6979", modo_nonce="rfc6979")
    msg_repetido = b"transaccion_identica_prueba_determinismo"
    f_a = w_rfc.firmar(msg_repetido)
    f_b = w_rfc.firmar(msg_repetido)
    r_unicos = set()
    for j in range(100):
        fj = w_rfc.firmar(f"tx_unica_{j}".encode("utf-8"))
        rs = decodificar_firma_rs(fj)
        assert rs is not None
        r_unicos.add(rs[0])

    return {
        "modos": resumen_modos,
        "rfc6979_propiedades": {
            "determinista_mismo_mensaje": f_a == f_b,
            "transacciones_distintas_probadas": 100,
            "valores_r_unicos": len(r_unicos),
            "colisiones_en_100_txs": 100 - len(r_unicos),
        },
    }


def experimento_2_integridad_robo_vs_tampering() -> Dict[str, Any]:
    """
    Demuestra que:
      A) El robo con la llave privada recuperada por reutilización de k deja
         la blockchain 100% íntegra (firmas, Merkle Root, SPV y PoW válidos).
      B) Alterar un solo dato en una transacción ya minada provoca efecto avalancha
         (~50% de bits cambiados en SHA-256) y es detectado inmediatamente.
    """
    alice = Billetera("Alice", modo_nonce="k_fijo")
    bob = Billetera("Bob", modo_nonce="rfc6979")
    eve = Billetera("Eve", modo_nonce="rfc6979")

    bc = Blockchain(dificultad=3, recompensa_minado=100.0, crear_genesis=True)
    bc.minar_bloque_pendiente(alice.direccion, "Alice", recompensa=100.0)

    # 2 pagos legítimos de Alice a Bob
    tx1 = Transaccion(alice.direccion, bob.direccion, 10.0, etiqueta_emisor="Alice", etiqueta_receptor="Bob")
    tx1.firmar_con_billetera(alice)
    assert bc.agregar_transaccion(tx1)[0]
    bc.minar_bloque_pendiente(bob.direccion, "Red (PoW)", recompensa=0.0)

    tx2 = Transaccion(alice.direccion, bob.direccion, 15.0, etiqueta_emisor="Alice", etiqueta_receptor="Bob")
    tx2.firmar_con_billetera(alice)
    assert bc.agregar_transaccion(tx2)[0]
    bc.minar_bloque_pendiente(bob.direccion, "Red (PoW)", recompensa=0.0)

    # Eve recupera K_priv y drena los 75 CC restantes
    ataque = recuperar_llave_privada_por_k_repetido(
        tx1.calcular_hash_payload(),
        tx1.firma or "",
        tx2.calcular_hash_payload(),
        tx2.firma or "",
        alice.llave_publica_hex,
    )
    llave_robada = Billetera.desde_llave_privada("Alice [Robada]", ataque["llave_privada_int"])

    tx_robo = Transaccion(
        alice.direccion,
        eve.direccion,
        75.0,
        etiqueta_emisor="Alice (Firma robada)",
        etiqueta_receptor="Eve",
        firmada_por_atacante=True,
    )
    tx_robo.firmar_con_billetera(llave_robada)
    aceptada_robo, _ = bc.agregar_transaccion(tx_robo)
    bloque_robo, _ = bc.minar_bloque_pendiente(eve.direccion, "Red (PoW)", recompensa=0.0)

    auditoria_post_robo = bc.validar_cadena()
    spv_robo = bc.generar_y_verificar_prueba_merkle(bloque_robo.indice, 1)

    escenario_robo = {
        "tx_robo_aceptada_por_red": aceptada_robo,
        "tiempo_recuperacion_ms": ataque["tiempo_ms"],
        "saldos_finales": {
            "Alice": bc.obtener_saldo(alice.direccion),
            "Bob": bc.obtener_saldo(bob.direccion),
            "Eve": bc.obtener_saldo(eve.direccion),
        },
        "cadena_valida_tras_robo": auditoria_post_robo["cadena_valida"],
        "errores_auditoria_tras_robo": auditoria_post_robo["errores"],
        "spv_tx_robo_valida": spv_robo["valida_contra_cabecera"],
        "total_bloques": auditoria_post_robo["total_bloques"],
    }

    # Contraste: alteración de monto en tx1 ya minada en Bloque #2 (10.0 -> 11.0 CC)
    bloque_objetivo = bc.cadena[2]
    tx_objetivo = bloque_objetivo.transacciones[1]
    tx_hash_original = tx_objetivo.calcular_hash()
    merkle_original = bloque_objetivo.merkle_root
    hash_bloque_original = bloque_objetivo.hash_bloque

    tx_objetivo.monto = 11.0  # Tampering directo en el libro contable
    tx_hash_alterado = tx_objetivo.calcular_hash()
    merkle_alterado = bloque_objetivo.calcular_merkle_root()
    hash_bloque_alterado = bloque_objetivo.calcular_hash(merkle_root_override=merkle_alterado)
    auditoria_post_tampering = bc.validar_cadena()

    escenario_tampering = {
        "cadena_valida_tras_tampering": auditoria_post_tampering["cadena_valida"],
        "cantidad_errores_detectados": len(auditoria_post_tampering["errores"]),
        "errores_detectados": auditoria_post_tampering["errores"],
        "avalancha_tx_hash_bits_pct": _distancia_hamming_bits(tx_hash_original, tx_hash_alterado),
        "avalancha_merkle_root_bits_pct": _distancia_hamming_bits(merkle_original, merkle_alterado),
        "avalancha_hash_bloque_bits_pct": _distancia_hamming_bits(hash_bloque_original, hash_bloque_alterado),
    }

    return {
        "robo_por_nonce_reutilizado": escenario_robo,
        "contraste_tampering_directo": escenario_tampering,
    }


def experimento_3_pow_y_merkle() -> Dict[str, Any]:
    """Evalúa escalabilidad de PoW (dificultades 1..4) y pruebas Merkle SPV O(log n)."""
    resultados_pow: List[Dict[str, Any]] = []
    for dificultad in (1, 2, 3, 4):
        muestras = 5 if dificultad <= 3 else 3
        intentos_lista: List[int] = []
        tiempos_lista: List[float] = []
        for _ in range(muestras):
            bc = Blockchain(dificultad=dificultad, crear_genesis=True)
            _, stats = bc.minar_bloque_pendiente("minero_test", "Minero", recompensa=10.0)
            intentos_lista.append(stats["intentos"])
            tiempos_lista.append(stats["tiempo_ms"])
        resultados_pow.append(
            {
                "dificultad": dificultad,
                "muestras": muestras,
                "intentos_esperados_teoricos": 16 ** dificultad,
                "intentos_promedio": round(statistics.mean(intentos_lista), 2),
                "tiempo_promedio_ms": round(statistics.mean(tiempos_lista), 2),
            }
        )

    resultados_merkle: List[Dict[str, Any]] = []
    for n_tx in (2, 4, 8, 16, 32, 64, 128, 256):
        hojas = [sha256_hex(f"tx_{k}".encode("utf-8")) for k in range(n_tx)]
        t0 = time.perf_counter()
        arbol = ArbolMerkle(hojas)
        t_construccion_ms = (time.perf_counter() - t0) * 1000.0

        prueba = arbol.generar_prueba_inclusion(n_tx // 2)
        t1 = time.perf_counter()
        valida = ArbolMerkle.verificar_prueba_inclusion(hojas[n_tx // 2], prueba, arbol.raiz)
        t_verif_ms = (time.perf_counter() - t1) * 1000.0

        resultados_merkle.append(
            {
                "cantidad_tx": n_tx,
                "pasos_spv": len(prueba),
                "log2_teorico": int(math.ceil(math.log2(n_tx))),
                "tamano_prueba_bytes": len(prueba) * 32,
                "tamano_bloque_completo_hashes_bytes": n_tx * 32,
                "ahorro_ancho_banda_pct": round((1 - len(prueba) / n_tx) * 100.0, 2),
                "tiempo_construccion_ms": round(t_construccion_ms, 4),
                "tiempo_verificacion_spv_ms": round(t_verif_ms, 4),
                "valida": valida,
            }
        )

    return {
        "pow_por_dificultad": resultados_pow,
        "merkle_spv_escalabilidad": resultados_merkle,
    }


def generar_graficos(datos: Dict[str, Any]) -> List[str]:
    """Genera gráficos en 300 DPI para el informe y la presentación."""
    try:
        import matplotlib.pyplot as plt
    except ImportError:
        return []

    RESULTADOS_DIR.mkdir(parents=True, exist_ok=True)
    rutas: List[str] = []

    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Arial", "DejaVu Sans"],
            "font.size": 10,
            "axes.edgecolor": "#334155",
            "axes.linewidth": 0.9,
        }
    )

    # --- Figura 1: Comparativa Vulnerable vs RFC 6979 vs CSPRNG ---
    modos = datos["experimento_1"]["modos"]
    etiquetas = ["Vulnerable\n(k fijo)", "Parcheado\n(RFC 6979)", "Estándar\n(CSPRNG)"]
    claves = ["k_fijo", "rfc6979", "csprng"]
    colisiones = [modos[k]["tasa_colision_r_pct"] for k in claves]
    recuperacion = [modos[k]["tasa_recuperacion_clave_pct"] for k in claves]
    tiempos_firma = [modos[k]["firma_tiempo_promedio_ms"] for k in claves]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.8))
    x = [0, 1, 2]
    w = 0.34
    bars1 = ax1.bar([i - w / 2 for i in x], colisiones, width=w, label="Colisión de r (%)", color="#f59e0b")
    bars2 = ax1.bar([i + w / 2 for i in x], recuperacion, width=w, label="Recuperación de K_priv (%)", color="#dc2626")
    ax1.set_xticks(x)
    ax1.set_xticklabels(etiquetas)
    ax1.set_ylim(0, 118)
    ax1.set_ylabel("Porcentaje sobre N=50 ensayos (%)")
    ax1.set_title("A) Vulnerabilidad y Éxito del Ataque")
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    ax1.legend(loc="upper right", frameon=True, fontsize=8.5)
    for b in list(bars1) + list(bars2):
        h = b.get_height()
        ax1.text(b.get_x() + b.get_width() / 2, h + 2.5, f"{h:.0f}%", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    colores_t = ["#dc2626", "#16a34a", "#2563eb"]
    bars3 = ax2.bar(x, tiempos_firma, width=0.5, color=colores_t)
    ax2.set_xticks(x)
    ax2.set_xticklabels(etiquetas)
    ax2.set_ylabel("Tiempo promedio por firma (ms)")
    ax2.set_title("B) Costo Computacional de Firma ECDSA")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.set_ylim(0, max(tiempos_firma) * 1.28)
    for b in bars3:
        h = b.get_height()
        ax2.text(b.get_x() + b.get_width() / 2, h + max(tiempos_firma) * 0.03, f"{h:.2f} ms", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    fig.tight_layout()
    p1 = RESULTADOS_DIR / "fig1_comparativa_modos.png"
    fig.savefig(p1, dpi=300)
    plt.close(fig)
    rutas.append(str(p1))

    # --- Figura 2: Proof of Work por Dificultad ---
    pow_data = datos["experimento_3"]["pow_por_dificultad"]
    difs = [d["dificultad"] for d in pow_data]
    int_emp = [d["intentos_promedio"] for d in pow_data]
    int_teo = [d["intentos_esperados_teoricos"] for d in pow_data]
    t_pow = [d["tiempo_promedio_ms"] for d in pow_data]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.6))
    ax1.plot(difs, int_teo, marker="s", linestyle="--", color="#64748b", label="Teórico (16^d)")
    ax1.plot(difs, int_emp, marker="o", linewidth=2, color="#0284c7", label="Empírico promedio")
    ax1.set_yscale("log")
    ax1.set_xticks(difs)
    ax1.set_xlabel("Dificultad d (ceros hexadecimales)")
    ax1.set_ylabel("Intentos de hash (escala log)")
    ax1.set_title("A) Intentos PoW: Empírico vs. Teórico")
    ax1.grid(True, linestyle="--", alpha=0.4)
    ax1.legend(fontsize=8.5)

    bars_pow = ax2.bar(difs, t_pow, color="#0ea5e9", width=0.55)
    ax2.set_xticks(difs)
    ax2.set_xlabel("Dificultad d (ceros hexadecimales)")
    ax2.set_ylabel("Tiempo promedio de minado (ms)")
    ax2.set_title("B) Tiempo de Minado PoW")
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.set_ylim(0, max(t_pow) * 1.22)
    for b in bars_pow:
        h = b.get_height()
        ax2.text(b.get_x() + b.get_width() / 2, h + max(t_pow) * 0.025, f"{h:.1f}", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    fig.tight_layout()
    p2 = RESULTADOS_DIR / "fig2_pow_dificultad.png"
    fig.savefig(p2, dpi=300)
    plt.close(fig)
    rutas.append(str(p2))

    # --- Figura 3: Escalabilidad Merkle SPV ---
    mk_data = datos["experimento_3"]["merkle_spv_escalabilidad"]
    n_vals = [m["cantidad_tx"] for m in mk_data]
    spv_bytes = [m["tamano_prueba_bytes"] for m in mk_data]
    full_bytes = [m["tamano_bloque_completo_hashes_bytes"] for m in mk_data]

    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    ax.plot(n_vals, full_bytes, marker="s", linestyle="--", color="#94a3b8", label="Descarga completa de hashes O(n)")
    ax.plot(n_vals, spv_bytes, marker="o", linewidth=2.2, color="#16a34a", label=r"Prueba de inclusión Merkle SPV $O(\log_2 n)$")
    ax.set_xlabel("Cantidad de transacciones en el bloque (n)")
    ax.set_ylabel("Datos requeridos para verificar inclusión (bytes)")
    ax.set_title("Eficiencia de Pruebas de Inclusión Merkle (SPV) con SHA-256")
    ax.grid(True, linestyle="--", alpha=0.4)
    ax.legend(fontsize=9)
    fig.tight_layout()
    p3 = RESULTADOS_DIR / "fig3_merkle_spv.png"
    fig.savefig(p3, dpi=300)
    plt.close(fig)
    rutas.append(str(p3))

    return rutas


def main() -> None:
    RESULTADOS_DIR.mkdir(parents=True, exist_ok=True)
    print("=== Ejecutando Experimentos Empíricos CryptoCoin Lab (TEL252) ===")

    exp1 = experimento_1_ecdsa_vs_rfc6979(ensayos=50)
    print("[1/3] Experimento ECDSA Vulnerable vs RFC 6979 vs CSPRNG completado.")

    exp2 = experimento_2_integridad_robo_vs_tampering()
    print("[2/3] Experimento Integridad post-robo vs Tampering completado.")

    exp3 = experimento_3_pow_y_merkle()
    print("[3/3] Experimento Escalabilidad PoW y Merkle SPV completado.")

    datos = {
        "experimento_1": exp1,
        "experimento_2": exp2,
        "experimento_3": exp3,
    }

    ruta_json = RESULTADOS_DIR / "resultados_experimentos.json"
    ruta_json.write_text(json.dumps(datos, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Resultados guardados en: {ruta_json}")

    graficos = generar_graficos(datos)
    if graficos:
        print("Gráficos generados:")
        for g in graficos:
            print(f"  - {g}")
    else:
        print("Aviso: matplotlib no disponible; se omitió la generación de gráficos PNG.")

    print("\n--- Resumen rápido ---")
    for modo, m in exp1["modos"].items():
        print(
            f"  Modo {modo:7s} | Validez OpenSSL: {m['tasa_validez_openssl_pct']:6.2f}% | "
            f"Colisión r: {m['tasa_colision_r_pct']:6.2f}% | "
            f"K_priv recuperada: {m['tasa_recuperacion_clave_pct']:6.2f}% | "
            f"Firma avg: {m['firma_tiempo_promedio_ms']:6.3f} ms | "
            f"Ataque avg: {m['ataque_tiempo_promedio_ms']} ms"
        )
    r_robo = exp2["robo_por_nonce_reutilizado"]
    r_tamp = exp2["contraste_tampering_directo"]
    print(
        f"  Post-robo: cadena_valida={r_robo['cadena_valida_tras_robo']}, "
        f"SPV={r_robo['spv_tx_robo_valida']}, saldos={r_robo['saldos_finales']}"
    )
    print(
        f"  Post-tampering: cadena_valida={r_tamp['cadena_valida_tras_tampering']}, "
        f"errores={r_tamp['cantidad_errores_detectados']}, "
        f"avalancha_tx={r_tamp['avalancha_tx_hash_bits_pct']}%"
    )


if __name__ == "__main__":
    main()
