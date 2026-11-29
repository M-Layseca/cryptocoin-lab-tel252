"""
merkle_tree.py - Implementación explícita de un Árbol de Merkle con SHA-256
===========================================================================
Curso: TEL252 - Criptografía y Seguridad de la Información (CryptoCoin Lab)

Primitivas criptográficas demostradas en este módulo:
1. Resumen eficiente e íntegro de múltiples transacciones en un único hash raíz
   (`merkle_root`) incluido en la cabecera de cada bloque.
2. Efecto avalancha: alterar un solo bit de cualquier transacción cambia su hoja,
   propaga cambios por toda su rama y produce un `merkle_root` completamente distinto.
3. Pruebas de inclusión (Merkle Proofs / verificación SPV): permiten demostrar en
   O(log n) hashes que una transacción pertenece a un bloque sin descargar todas
   las demás transacciones.
"""

from __future__ import annotations

import hashlib
from typing import Dict, List


def hash_sha256_texto(texto: str) -> str:
    """Calcula el hash SHA-256 en formato hexadecimal de una cadena UTF-8."""
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def hash_par_nodos(hash_izquierdo: str, hash_derecho: str) -> str:
    """
    Combina dos nodos hijos del Árbol de Merkle concatenando sus hashes
    y aplicando SHA-256 al resultado: H(H_izq || H_der).
    """
    combinado = (hash_izquierdo + hash_derecho).encode("utf-8")
    return hashlib.sha256(combinado).hexdigest()


class ArbolMerkle:
    """
    Construye un Árbol de Merkle binario a partir de una lista de hashes de transacciones.

    Convención para niveles con cantidad impar de nodos (igual que Bitcoin):
    - Si un nivel tiene un número impar de nodos, el último nodo se duplica
      para poder formar el último par (H_ultimo || H_ultimo).
    - Si la lista de transacciones está vacía, la raíz es SHA-256("").
    """

    def __init__(self, hashes_hojas: List[str]) -> None:
        self.hojas: List[str] = list(hashes_hojas)
        self.niveles: List[List[str]] = []
        self.raiz: str = self._construir_arbol()

    def _construir_arbol(self) -> str:
        """
        Construye el árbol de abajo hacia arriba (desde las hojas hasta la raíz)
        guardando todos los niveles intermedios para inspección visual y pruebas.
        """
        if not self.hojas:
            raiz_vacia = hash_sha256_texto("")
            self.niveles = [[raiz_vacia]]
            return raiz_vacia

        nivel_actual = list(self.hojas)
        self.niveles = [nivel_actual]

        # Mientras exista más de un nodo en el nivel actual, agrupamos de a pares
        while len(nivel_actual) > 1:
            # Si la cantidad es impar, duplicamos el último nodo
            if len(nivel_actual) % 2 == 1:
                nivel_actual_pares = nivel_actual + [nivel_actual[-1]]
            else:
                nivel_actual_pares = nivel_actual

            siguiente_nivel: List[str] = []
            for i in range(0, len(nivel_actual_pares), 2):
                nodo_izq = nivel_actual_pares[i]
                nodo_der = nivel_actual_pares[i + 1]
                padre = hash_par_nodos(nodo_izq, nodo_der)
                siguiente_nivel.append(padre)

            self.niveles.append(siguiente_nivel)
            nivel_actual = siguiente_nivel

        return nivel_actual[0]

    def generar_prueba_inclusion(self, indice_hoja: int) -> List[Dict[str, str]]:
        """
        Genera la prueba de Merkle (camino de autenticación) para la transacción
        ubicada en `indice_hoja`.

        Retorna una lista de pasos con:
        - `posicion`: 'izq' o 'der' (lado en el que se concatena el nodo hermano)
        - `hash`: hash del nodo hermano necesario para reconstruir el padre.
        """
        if indice_hoja < 0 or indice_hoja >= len(self.hojas):
            raise IndexError("El índice de la hoja está fuera de rango.")

        prueba: List[Dict[str, str]] = []
        indice_actual = indice_hoja

        # Recorremos desde el nivel de las hojas hasta el penúltimo nivel (antes de la raíz)
        for nivel in self.niveles[:-1]:
            # Si el nivel tiene cantidad impar, replicamos la duplicación del último nodo
            nodos = nivel + [nivel[-1]] if len(nivel) % 2 == 1 else nivel

            if indice_actual % 2 == 0:
                # Nuestro nodo está a la izquierda; el hermano está a la derecha
                hermano = nodos[indice_actual + 1]
                prueba.append({"posicion": "der", "hash": hermano})
            else:
                # Nuestro nodo está a la derecha; el hermano está a la izquierda
                hermano = nodos[indice_actual - 1]
                prueba.append({"posicion": "izq", "hash": hermano})

            # Subimos al índice del padre en el siguiente nivel
            indice_actual //= 2

        return prueba

    @staticmethod
    def verificar_prueba_inclusion(
        hash_hoja: str, prueba: List[Dict[str, str]], merkle_root_esperado: str
    ) -> bool:
        """
        Verifica de forma independiente que `hash_hoja` pertenece al bloque
        cuya raíz es `merkle_root_esperado`, aplicando únicamente los hashes
        de la prueba de inclusión.
        """
        hash_actual = hash_hoja

        for paso in prueba:
            hash_hermano = paso["hash"]
            if paso["posicion"] == "der":
                hash_actual = hash_par_nodos(hash_actual, hash_hermano)
            elif paso["posicion"] == "izq":
                hash_actual = hash_par_nodos(hash_hermano, hash_actual)
            else:
                return False

        return hash_actual == merkle_root_esperado

    def a_diccionario(self) -> Dict[str, object]:
        """Devuelve una representación serializable del árbol para la interfaz web."""
        return {
            "raiz": self.raiz,
            "cantidad_hojas": len(self.hojas),
            "cantidad_niveles": len(self.niveles),
            "niveles": self.niveles,
        }


def calcular_merkle_root(hashes_transacciones: List[str]) -> str:
    """Función auxiliar rápida para obtener directamente el merkle_root."""
    return ArbolMerkle(hashes_transacciones).raiz
