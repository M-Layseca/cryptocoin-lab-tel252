# CryptoCoin Lab — Vulnerabilidad ECDSA por Reutilización de Nonce `k` y Mitigación RFC 6979

**Asignatura:** TEL252 — Criptografía y Seguridad de la Información (Universidad Técnica Federico Santa María)  
**Temática:** Blockchains y Seguridad de Firmas Digitales (ECDSA sobre SECP256K1)

## Descripción del Proyecto

Este proyecto implementa un simulador interactivo y un conjunto de experimentos empíricos para demostrar y validar una de las vulnerabilidades más críticas en criptomonedas reales (como el incidente de **Sony PS3 en 2010** y el fallo de `SecureRandom` en billeteras **Bitcoin de Android en 2013**): la **reutilización del nonce `k` en ECDSA sobre la curva SECP256K1**.

El prototipo sigue un flujo limpio y lineal en tres fases (**Vulnerable → Atacar → Parchear**):
1. **Modo Vulnerable (`k` fijo):** Alice (100 CC iniciales) realiza dos pagos normales a Bob. Su billetera firma con ECDSA-SECP256K1 reutilizando el mismo nonce `k`, produciendo dos firmas 100% válidas en formato DER que comparten exactamente la misma coordenada `r`.
2. **Ataque (Criptoanálisis algebraico):** Eve, observando únicamente las firmas públicas `(r, s)` y los resúmenes `z = SHA-256(tx)` de la blockchain, detecta `r₁ = r₂`, despeja:
   - `k = (z₁ - z₂) · (s₁ - s₂)⁻¹ mod n`
   - `K_priv = (s₁ · k - z₁) · r⁻¹ mod n`
   y firma una transacción legítima que drena el saldo restante de Alice **sin romper ni alterar la integridad de la cadena** (firmas válidas, Árbol de Merkle válido, prueba SPV válida y Proof of Work intacto).
3. **Modo Parcheado (RFC 6979):** Se activa la generación determinista de nonces únicos según **RFC 6979 (HMAC-SHA256)** implementada en Python puro. Cada transacción distinta deriva un `k` único e impredecible incluso sin RNG externo, produciendo valores `r` distintos y volviendo el ataque matemáticamente imposible.

## Estructura del Repositorio

- `wallet.py`: Curva elíptica SECP256K1 (aritmética modular propia), firmas ECDSA Hash-then-Sign en formato DER, derivación de direcciones SHA-256, implementación estándar **RFC 6979 (§3.2, HMAC-SHA256)** y criptoanálisis por reutilización de `k`.
- `merkle_tree.py`: Árbol de Merkle con SHA-256, cálculo de `merkle_root` y pruebas de inclusión SPV $O(\log_2 n)$.
- `blockchain.py`: Estructuras `Transaccion`, `Bloque` y `Blockchain` con Proof of Work (PoW), control de saldos (prevención de doble gasto) y auditoría completa de integridad.
- `app.py`: Backend REST en **FastAPI + Uvicorn** que orquesta el escenario Alice / Bob / Eve.
- `static/index.html`: Interfaz web interactiva (HTML/CSS/JS) para demostrar el flujo **Vulnerable → Atacar → Parchear**.
- `experimentos.py`: Suite de evaluación empírica reproducible (genera `resultados/resultados_experimentos.json` y gráficos en 300 DPI).
- `tests/test_proyecto.py`: Pruebas unitarias y de integración (RFC 6979, ataque ECDSA, Merkle SPV, blockchain y API).
- `informe_latex/main.pdf`: Manuscrito técnico grupal en formato PDF (máx. 7 páginas, Arial 12, interlineado 1,15, APA 7) y código fuente HTML generador.
- `docs/Guion_Video_y_Presentacion.md`: Guion cronometrado para el video demostrativo (5 min) y la presentación oral (máx. 15 min).

## Instalación y Ejecución

### 1. Crear entorno virtual e instalar dependencias
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Iniciar el simulador interactivo (FastAPI + Uvicorn)
```powershell
uvicorn app:app --reload
```
Luego abrir en el navegador: **http://127.0.0.1:8000**

### 3. Ejecutar pruebas unitarias
```powershell
python -m unittest discover -s tests -v
```

### 4. Reproducir los experimentos empíricos y gráficos
```powershell
python experimentos.py
```
Los resultados quedan guardados en `resultados/resultados_experimentos.json` junto con las figuras PNG en `resultados/`.
