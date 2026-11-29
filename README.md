# CryptoCoin Lab — Vulnerabilidad ECDSA por Reutilización de Nonce `k` y Mitigación RFC 6979

**Asignatura:** TEL252 — Criptografía y Seguridad de la Información (Universidad Técnica Federico Santa María, Campus Santiago)  
**Equipo:** CryptoCoin Lab — Martín Layseca, Joaquín Torres, Diego Villanueva, Bianca León  
**Temática:** Blockchains y Seguridad de Firmas Digitales (ECDSA sobre SECP256K1)  
**Repositorio:** https://github.com/M-Layseca/cryptocoin-lab-tel252

---

## ¿Qué hace este proyecto? (En simple)

Las criptomonedas como Bitcoin usan firmas digitales **ECDSA** sobre la curva **SECP256K1**. Romper la llave privada por fuerza bruta es inviable ($O(2^{128})$ operaciones), **pero** cada firma requiere un número secreto desechable llamado **nonce `k`**.

Si una billetera tiene un generador aleatorio defectuoso y reutiliza el mismo `k` en dos pagos distintos (como ocurrió en **Sony PS3 en 2010** y en billeteras **Bitcoin de Android en 2013**), una parte pública de la firma (**`r`**) se repite. Un atacante pasivo que solo mira la blockchain puede despejar `k` y la **llave privada en ~2 ms** y robar todos los fondos **sin romper ni alterar la cadena**.

El prototipo **CryptoCoin Lab** demuestra el flujo completo en 3 etapas (**Vulnerable → Atacar → Parchear**):
1. **Modo Vulnerable (`k` fijo):** Alice (100 CC) realiza 2 pagos a Bob (10 CC y 15 CC). Ambas firmas son 100% válidas en formato DER, pero comparten exactamente el mismo `r`.
2. **Ataque (Criptoanálisis algebraico):** Eve detecta `r₁ = r₂` sobre mensajes distintos (`z₁ ≠ z₂`), despeja `k = (z₁ - z₂) · (s₁ - s₂)⁻¹ mod n` y `K_priv = (s₁ · k - z₁) · r⁻¹ mod n`, y drena los 75 CC restantes dejando la blockchain, los Árboles de Merkle (SPV) y el Proof of Work **100% íntegros**.
3. **Modo Parcheado (RFC 6979):** Activa la derivación determinista estándar **RFC 6979 (§3.2, HMAC-SHA256)** implementada en Python puro. Cada pago distinto genera un `k` y un `r` únicos incluso sin RNG externo, volviendo el ataque matemáticamente imposible.

---

## Estructura del Repositorio

- `wallet.py`: Curva SECP256K1 (aritmética modular propia), firmas ECDSA Hash-then-Sign en DER, direcciones SHA-256, implementación real de **RFC 6979 (HMAC-SHA256)** y criptoanálisis por reutilización de `k`.
- `merkle_tree.py`: Árbol de Merkle con SHA-256, `merkle_root` y pruebas de inclusión SPV en $O(\log_2 n)$.
- `blockchain.py`: `Transaccion`, `Bloque` y `Blockchain` con Proof of Work (PoW), prevención de doble gasto y auditoría completa.
- `app.py`: Servidor REST con **FastAPI + Uvicorn** que orquesta el escenario Alice / Bob / Eve.
- `static/index.html`: Interfaz web interactiva (**Vulnerable → Atacar → Parchear**).
- `experimentos.py`: Evaluación empírica reproducible (genera `resultados/resultados_experimentos.json` y gráficos 300 DPI).
- `tests/test_proyecto.py`: Suite de pruebas unitarias e integración (`CP-01` a `CP-07`).
- `informe_latex/`: Informe técnico en LaTeX (**[main.tex](informe_latex/main.tex)**, **[main.pdf](informe_latex/main.pdf)** y `figuras/` con los gráficos y capturas del simulador).

---

## Instalación y Ejecución (Windows / PowerShell)

### 1. Clonar el proyecto e instalar dependencias
```powershell
git clone https://github.com/M-Layseca/cryptocoin-lab-tel252.git
cd cryptocoin-lab-tel252
py -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```
*(Si usas Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`).*

### 2. Iniciar el simulador web interactivo
```powershell
.\.venv\Scripts\uvicorn.exe app:app --reload
```
Abrir en el navegador: **http://127.0.0.1:8000** *(detener con `Ctrl + C`)*.

### 3. Correr pruebas unitarias
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 4. Reproducir los experimentos empíricos y gráficos
```powershell
.\.venv\Scripts\python.exe experimentos.py
```

### 5. Editar y compilar el informe LaTeX en VS Code (gratis, sin Overleaf)
1. Instalar **MiKTeX** (`winget install --id MiKTeX.MiKTeX -e`) y la extensión de VS Code **LaTeX Workshop** (`James-Yu.latex-workshop`).
2. Abrir `informe_latex/main.tex` en VS Code, presionar **`Ctrl + S`** para compilar `main.pdf` y **`Ctrl + Alt + V`** para ver el PDF lado a lado.
   *(Nota: en `.vscode/settings.json` puedes ajustar la ruta de `pdflatex.exe` o dejar solo `"pdflatex"` si ya reiniciaste VS Code tras instalar MiKTeX).*
