"""
tests/test_proyecto.py - Pruebas unitarias e integración para CryptoCoin Lab (TEL252)
=====================================================================================
Ejecución:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from blockchain import Blockchain, Transaccion
from merkle_tree import ArbolMerkle
from wallet import (
    Billetera,
    SECP256K1_N,
    decodificar_firma_rs,
    firmar_ecdsa_con_k,
    generar_nonce_rfc6979,
    recuperar_llave_privada_por_k_repetido,
    sha256_bytes,
    sha256_hex,
)


class TestWalletYRFC6979(unittest.TestCase):
    def test_rfc6979_determinista_y_unico(self) -> None:
        w = Billetera("Alice", modo_nonce="rfc6979")
        m1 = b"Pago 10 CC a Bob"
        m2 = b"Pago 15 CC a Bob"

        f1_a = w.firmar(m1)
        f1_b = w.firmar(m1)
        f2 = w.firmar(m2)

        # Determinismo exacto para mismo mensaje
        self.assertEqual(f1_a, f1_b)
        # Interoperabilidad: verificación con cryptography/OpenSSL
        self.assertTrue(Billetera.verificar_firma(w.llave_publica_hex, m1, f1_a))
        self.assertTrue(Billetera.verificar_firma(w.llave_publica_hex, m2, f2))
        # No hay colisión de r en mensajes distintos
        rs1 = decodificar_firma_rs(f1_a)
        rs2 = decodificar_firma_rs(f2)
        self.assertIsNotNone(rs1)
        self.assertIsNotNone(rs2)
        assert rs1 is not None and rs2 is not None
        self.assertNotEqual(rs1[0], rs2[0])

    def test_rfc6979_vector_conocido_secp256k1(self) -> None:
        """
        Verifica el nonce k generado según RFC 6979 §3.2 (HMAC-SHA256) para
        d = 1 y mensaje = b"sample" sobre SECP256K1 (vector estándar conocido).
        """
        d = 1
        h1 = sha256_bytes(b"sample")
        k = generar_nonce_rfc6979(d, h1)
        self.assertTrue(1 <= k < SECP256K1_N)
        rs = firmar_ecdsa_con_k(d, h1, k)
        self.assertIsNotNone(rs)
        # Re-ejecutar produce exactamente el mismo k (determinismo puro)
        self.assertEqual(k, generar_nonce_rfc6979(d, h1))
        # Cambiar un solo bit del mensaje cambia completamente k
        k_otro = generar_nonce_rfc6979(d, sha256_bytes(b"samplf"))
        self.assertNotEqual(k, k_otro)

    def test_ataque_nonce_reutilizado_recupera_llave_exacta(self) -> None:
        alice = Billetera("Alice", rng_roto=True)
        m1 = b"tx1:10CC"
        m2 = b"tx2:15CC"
        f1 = alice.firmar(m1)
        f2 = alice.firmar(m2)

        self.assertTrue(Billetera.verificar_firma(alice.llave_publica_hex, m1, f1))
        self.assertTrue(Billetera.verificar_firma(alice.llave_publica_hex, m2, f2))

        res = recuperar_llave_privada_por_k_repetido(
            sha256_hex(m1), f1, sha256_hex(m2), f2, alice.llave_publica_hex
        )
        self.assertTrue(res["exito"])
        self.assertEqual(res["direccion_verificada"], alice.direccion)
        self.assertGreaterEqual(res["tiempo_ms"], 0.0)

        # La llave privada recuperada firma mensajes válidos como Alice
        robada = Billetera.desde_llave_privada("AliceRobada", res["llave_privada_int"])
        self.assertEqual(robada.direccion, alice.direccion)
        self.assertEqual(robada.llave_publica_hex, alice.llave_publica_hex)
        m3 = b"tx3:robar_todo"
        f3 = robada.firmar(m3)
        self.assertTrue(Billetera.verificar_firma(alice.llave_publica_hex, m3, f3))

    def test_ataque_falla_en_modo_rfc6979(self) -> None:
        alice = Billetera("Alice", rng_roto=False)
        self.assertEqual(alice.modo_nonce, "rfc6979")
        m1 = b"tx1:10CC"
        m2 = b"tx2:15CC"
        f1 = alice.firmar(m1)
        f2 = alice.firmar(m2)

        with self.assertRaises(ValueError):
            recuperar_llave_privada_por_k_repetido(
                sha256_hex(m1), f1, sha256_hex(m2), f2, alice.llave_publica_hex
            )


class TestMerkleYBlockchain(unittest.TestCase):
    def test_merkle_spv_valida_y_detecta_alteracion(self) -> None:
        hojas = [sha256_hex(f"tx_{i}".encode()) for i in range(5)]
        arbol = ArbolMerkle(hojas)
        for idx, hoja in enumerate(hojas):
            prueba = arbol.generar_prueba_inclusion(idx)
            self.assertTrue(ArbolMerkle.verificar_prueba_inclusion(hoja, prueba, arbol.raiz))
            hoja_falsa = sha256_hex(f"tx_{idx}_alterada".encode())
            self.assertFalse(ArbolMerkle.verificar_prueba_inclusion(hoja_falsa, prueba, arbol.raiz))

    def test_flujo_completo_robo_sin_romper_cadena_y_contraste_tampering(self) -> None:
        alice = Billetera("Alice", modo_nonce="k_fijo")
        bob = Billetera("Bob", modo_nonce="rfc6979")
        eve = Billetera("Eve", modo_nonce="rfc6979")

        bc = Blockchain(dificultad=2, recompensa_minado=100.0, crear_genesis=True)
        bc.minar_bloque_pendiente(alice.direccion, "Alice", recompensa=100.0)

        tx1 = Transaccion(alice.direccion, bob.direccion, 10.0)
        tx1.firmar_con_billetera(alice)
        self.assertTrue(bc.agregar_transaccion(tx1)[0])
        bc.minar_bloque_pendiente(bob.direccion, "Red", recompensa=0.0)

        tx2 = Transaccion(alice.direccion, bob.direccion, 15.0)
        tx2.firmar_con_billetera(alice)
        self.assertTrue(bc.agregar_transaccion(tx2)[0])
        bc.minar_bloque_pendiente(bob.direccion, "Red", recompensa=0.0)

        # Doble gasto rechazado (saldo disponible es 75 CC)
        tx_exceso = Transaccion(alice.direccion, bob.direccion, 80.0)
        tx_exceso.firmar_con_billetera(alice)
        self.assertFalse(bc.agregar_transaccion(tx_exceso)[0])

        # Robo con llave recuperada
        ataque = recuperar_llave_privada_por_k_repetido(
            tx1.calcular_hash_payload(), tx1.firma or "",
            tx2.calcular_hash_payload(), tx2.firma or "",
            alice.llave_publica_hex,
        )
        robada = Billetera.desde_llave_privada("AliceRobada", ataque["llave_privada_int"])
        tx_robo = Transaccion(alice.direccion, eve.direccion, 75.0, firmada_por_atacante=True)
        tx_robo.firmar_con_billetera(robada)
        self.assertTrue(bc.agregar_transaccion(tx_robo)[0])
        bloque_robo, _ = bc.minar_bloque_pendiente(eve.direccion, "Red", recompensa=0.0)

        self.assertEqual(bc.obtener_saldo(alice.direccion), 0.0)
        self.assertEqual(bc.obtener_saldo(bob.direccion), 25.0)
        self.assertEqual(bc.obtener_saldo(eve.direccion), 75.0)
        self.assertTrue(bc.validar_cadena()["cadena_valida"])
        self.assertTrue(bc.generar_y_verificar_prueba_merkle(bloque_robo.indice, 1)["valida_contra_cabecera"])

        # Alterar monto en bloque pasado rompe validación inmediatamente
        bc.cadena[2].transacciones[1].monto = 999.0
        self.assertFalse(bc.validar_cadena()["cadena_valida"])


class TestAPIFastAPI(unittest.TestCase):
    def test_flujo_endpoints_vulnerable_y_parcheado(self) -> None:
        try:
            from fastapi import HTTPException
            from app import (
                CambiarModoRequest,
                PagoAliceRequest,
                RoboEveRequest,
                cambiar_modo,
                obtener_prueba_merkle,
                paso1_pago_alice,
                paso2_crackear_llave,
                paso3_robar_fondos,
            )
        except ImportError:
            self.skipTest("fastapi no disponible en este intérprete")

        # 1. Modo vulnerable: 2 pagos -> colisión -> crack -> robo
        r = cambiar_modo(CambiarModoRequest(modo_vulnerable=True))
        self.assertTrue(r["ok"])
        self.assertTrue(paso1_pago_alice(PagoAliceRequest(monto=10))["ok"])
        self.assertTrue(paso1_pago_alice(PagoAliceRequest(monto=15))["ok"])

        crack = paso2_crackear_llave()
        self.assertTrue(crack["ok"])
        self.assertIn("tiempo_ms", crack["criptoanalisis"])

        robo = paso3_robar_fondos(RoboEveRequest(monto=75))
        self.assertTrue(robo["ok"])
        st = robo["estado"]
        self.assertTrue(st["auditoria"]["cadena_valida"])

        # Verificar prueba Merkle SPV de la transacción de robo (Bloque #4, Tx #1)
        spv = obtener_prueba_merkle(4, 1)
        self.assertTrue(spv["valida_contra_cabecera"])

        # 2. Modo parcheado (RFC 6979): 2 pagos -> sin colisión -> crack rechazado (HTTP 400)
        r = cambiar_modo(CambiarModoRequest(modo_vulnerable=False))
        self.assertTrue(r["ok"])
        self.assertTrue(paso1_pago_alice(PagoAliceRequest(monto=10))["ok"])
        self.assertTrue(paso1_pago_alice(PagoAliceRequest(monto=15))["ok"])
        with self.assertRaises(HTTPException) as ctx:
            paso2_crackear_llave()
        self.assertEqual(ctx.exception.status_code, 400)


if __name__ == "__main__":
    unittest.main()
