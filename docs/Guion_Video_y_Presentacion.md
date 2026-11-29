# Guion de Presentación (Máx. 15 min) y Video Demostrativo (5 min)
**Curso:** TEL252 — Criptografía y Seguridad de la Información  
**Proyecto:** Criptoanálisis de ECDSA por Reutilización de Nonce `k` y Mitigación RFC 6979 en Blockchain  
**Distribución según rúbrica (Criterio 4):**
- **Introducción y contexto teórico (en vivo):** 3 a 5 minutos
- **Exhibición del video demostrativo publicado:** 5 minutos exactos
- **Conclusiones, resultados empíricos y preguntas de la audiencia:** hasta 5–7 minutos *(total ≤ 15 min)*

---

## Parte 1: Introducción en Vivo (3 a 5 minutos)

### Diapositiva 1 — Portada (30 s)
- Título del proyecto, integrantes del equipo, curso TEL252.
- Gancho inicial: *"Las criptomonedas como Bitcoin protegen miles de millones de dólares con ECDSA sobre SECP256K1. Romper esa curva por fuerza bruta es inviable ($O(2^{128})$ operaciones). Entonces, ¿cómo lograron robar claves privadas reales en Sony PS3 (2010) y billeteras Bitcoin de Android (2013)?"*

### Diapositiva 2 — El Problema y la Hipótesis (1 min 30 s)
- **Problema:** La seguridad práctica de ECDSA no solo depende de la curva elíptica, sino de que el nonce efímero $k$ sea **secreto y único en cada firma**.
- **Hipótesis:**
  1. Si una billetera reutiliza el mismo $k$ en dos transacciones distintas, un atacante que solo observa las firmas públicas $(r, s)$ detecta $r_1 = r_2$, despeja $k$ y calcula $K_{\text{priv}}$ en milisegundos, robando los fondos **sin alterar ni corromper la blockchain**.
  2. Implementar generación determinista de nonces únicos mediante **RFC 6979 (HMAC-SHA256)** elimina completamente el vector de ataque incluso sin RNG externo.

### Diapositiva 3 — Fundamento Matemático (1 min 30 s)
- Mostrar las dos ecuaciones de firma sobre SECP256K1 ($\bmod\ n$):
  $$s_1 \equiv k^{-1}(z_1 + r \cdot d) \pmod n, \qquad s_2 \equiv k^{-1}(z_2 + r \cdot d) \pmod n$$
- Al restar ambas ecuaciones se elimina la incógnita $d$ y se despeja:
  $$k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n \quad\Longrightarrow\quad d \equiv (s_1 k - z_1)r^{-1} \pmod n$$
- **Mitigación RFC 6979:** Deriva $k = \text{HMAC-DRBG}_{\text{SHA-256}}(d, z)$ de forma determinista: distinto mensaje $\Rightarrow$ distinto $k$ $\Rightarrow$ distinto $r$.

### Diapositiva 4 — Arquitectura del Prototipo (30 s)
- Explicar brevemente los módulos implementados en Python: `wallet.py` (SECP256K1 + RFC 6979 + ataque), `merkle_tree.py` (SPV), `blockchain.py` (PoW + auditoría), `app.py` (FastAPI) y la interfaz web interactiva.
- Dar paso al video: *"A continuación mostramos la prueba de concepto en el entorno simulado."*

---

## Parte 2: Guion del Video Demostrativo (5:00 minutos exactos)

> **Consejos de grabación:** Grabar a 1080p con OBS Studio o Clipchamp, zoom al 110% en el navegador (`http://127.0.0.1:8000`) para que se lean bien los hashes, audio claro sin ruido de fondo, y subirlo a YouTube (No listado/Público) o plataforma indicada en Aula para cumplir **"Presenta y publica video demostrativo [10 pts]"**.

| Tiempo | Escena en Pantalla | Acciones en la Demo | Guion / Narración |
| :--- | :--- | :--- | :--- |
| **0:00 – 0:40** | Vista inicial de **CryptoCoin Lab** en **Modo Vulnerable (`k` fijo)** | Mostrar los 3 actores: Alice (100 CC, `⚠ RNG Roto`), Bob (0 CC) y Eve (0 CC). Señalar el bloque Génesis y Bloque #1 (Coinbase de 100 CC a Alice). | *"Este es CryptoCoin Lab, nuestra blockchain educativa en Python sobre SECP256K1 con SHA-256, Árboles de Merkle y Proof of Work. Alice tiene 100 CC iniciales, pero su billetera está en Modo Vulnerable con RNG defectuoso que reutiliza el mismo nonce k. Eve es una atacante pasiva: solo observa la red pública."* |
| **0:40 – 1:35** | **Paso 1:** Pagos normales de Alice a Bob | 1) Enviar pago de **10 CC** de Alice a Bob.<br>2) Mostrar que aparece 1 firma en la consola de Eve y el aviso de que aún faltan ecuaciones.<br>3) Enviar un 2° pago de **15 CC** a Bob. | *"Alice realiza dos pagos completamente legítimos a Bob: primero 10 CC y luego 15 CC. Ambas transacciones son válidas, pasan la verificación ECDSA y se minan con Proof of Work. Sin embargo, en la consola de Eve salta una alerta roja: las dos firmas sobre hashes distintos z₁ ≠ z₂ comparten exactamente la misma coordenada r. Esto delata la reutilización de k."* |
| **1:35 – 2:30** | **Paso 2:** Criptoanálisis algebraico de Eve | Hacer clic en **🔓 Paso 2: Resolver Ecuaciones Modulares y Extraer `K_priv` de Alice**. Resaltar la caja matemática (`r`, `k`, `K_priv`, dirección verificada y tiempo en ms). | *"Con esas dos firmas públicas, Eve resuelve el sistema de ecuaciones módulo n de SECP256K1. En apenas ~2 milisegundos recupera primero el nonce k y luego la llave privada exacta de Alice. Como comprobación, derivamos la dirección pública desde esa llave y coincide bit a bit con la billetera de Alice."* |
| **2:30 – 3:35** | **Paso 3:** Robo de fondos e integridad intacta | 1) Hacer clic en **💸 Firmar como Alice y Robar Fondos hacia Eve** (75 CC).<br>2) Mostrar saldos finales: Alice 0 CC, Bob 25 CC, Eve 75 CC.<br>3) Señalar badge verde **"● Cadena 100% Íntegra (5 bloques)"**.<br>4) Hacer clic en el botón **🌳** de la transacción de robo para abrir la prueba Merkle SPV válida. | *"Ahora Eve firma una transferencia de los 75 CC restantes hacia su propia cuenta usando la llave privada robada. La red la acepta, la mina en el Bloque #4 y los fondos de Alice quedan en cero. Lo más crítico: la auditoría indica Cadena 100% Íntegra y la prueba de inclusión de Merkle SPV es completamente válida. El robo ocurrió sin romper SHA-256, ni Merkle, ni PoW."* |
| **3:35 – 4:35** | **Fase de Mitigación:** Cambio a **Modo Parcheado (RFC 6979)** | 1) Hacer clic en **🟢 Modo Parcheado (RFC 6979)**.<br>2) Enviar pago de **10 CC** y luego **15 CC** de Alice a Bob.<br>3) Mostrar las coordenadas `r` en verde (completamente distintas) y el recuadro **"✅ ATAQUE IMPOSIBLE (SISTEMA SEGURO)"**. | *"Ahora aplicamos la solución estándar: activamos el Modo Parcheado con RFC 6979 implementado en Python usando HMAC-SHA256. Repetimos los dos pagos de Alice a Bob. Como RFC 6979 deriva k determinísticamente a partir de K_priv y del hash de cada transacción, incluso sin RNG externo cada firma genera un r completamente distinto. El ataque queda anulado."* |
| **4:35 – 5:00** | Terminal / Resumen rápido de `experimentos.py` | Mostrar brevemente en pantalla los resultados de los 50 ensayos (`100%` compromiso en vulnerable vs. `0%` en RFC 6979) y despedida. | *"Finalmente, en nuestra evaluación empírica de 50 ensayos por modo confirmamos 100% de recuperación de llaves en modo vulnerable en ~2,5 ms, frente a 0% de colisiones y 0% de compromiso con RFC 6979. Muchas gracias."* |

---

## Parte 3: Resultados, Conclusiones y Preguntas (hasta 5–7 minutos)

### Diapositiva 5 — Resultados Empíricos (2 min)
- Presentar las figuras generadas en `resultados/`:
  - **Figura 1:** Tasa de colisión de `r` y recuperación de `K_priv` (`100%` en `k` fijo vs. `0%` en RFC 6979 y CSPRNG) y costo computacional de firma.
  - **Tabla de contraste:** Robo por reutilización de `k` (cadena válida, 0 errores, SPV válida) vs. alteración directa de un bloque minado (efecto avalancha ~51% bits en SHA-256, 4 errores detectados inmediatamente).
  - **Figuras 2 y 3:** Crecimiento exponencial de PoW ($16^d$) y eficiencia logarítmica $O(\log_2 n)$ de pruebas Merkle SPV (hasta 96,88% de ahorro en bloques de 256 txs).

### Diapositiva 6 — Conclusiones (1 min)
- Hipótesis **validada empíricamente**: una falla de implementación en el nonce $k$ colapsa la seguridad de ECDSA de $O(2^{128})$ a ~2 ms sin dejar rastro de corrupción en la blockchain.
- **RFC 6979** resuelve estructuralmente el problema al eliminar la dependencia de la entropía en tiempo de firma, con un sobrecosto mínimo (~0,1 ms adicionales por HMAC-SHA256).

### Banco de Posibles Preguntas de la Audiencia / Docente (2–4 min)
1. **¿Si RFC 6979 es determinista, qué pasa si Alice firma exactamente el mismo mensaje dos veces?**
   - *Respuesta:* Producirá exactamente la misma firma `(r, s)`, lo cual es seguro porque $z_1 = z_2$ y $s_1 = s_2$, generando una ecuación idéntica (división por $0$ al intentar despejar $k$). Además, en blockchain cada transacción incluye `timestamp`/UTXO distinto, por lo que $z_1 \neq z_2$.
2. **¿Por qué el modo `csprng` de `cryptography` es más rápido que el modo `rfc6979` en los experimentos?**
   - *Respuesta:* Porque `cryptography` ejecuta la multiplicación escalar $k \cdot G$ en C/ensamblador optimizado (OpenSSL), mientras que nuestros modos `k_fijo` y `rfc6979` ejecutan la aritmética de curva elíptica en Python puro para fines educativos y de trazabilidad. Comparando ambos sobre la misma aritmética Python, el costo adicional de HMAC-SHA256 de RFC 6979 es prácticamente despreciable.
3. **¿Qué pasa si la firma usa normalización low-S (BIP 62)?**
   - *Respuesta:* Si una firma reemplaza $s_2$ por $n - s_2$, nuestro criptoanálisis simplemente evalúa ambos signos ($s_1 - s_2$ y $s_1 + s_2 \pmod n$) y verifica cuál deriva la llave pública correcta de Alice.
4. **¿Qué ocurre en un escenario post-cuántico?**
   - *Respuesta:* Aunque RFC 6979 protege contra fallas de entropía clásicas, el algoritmo de Shor rompería ECDLP sobre SECP256K1; por eso en el Módulo 4 del curso se estudian firmas post-cuánticas (como ML-DSA / Dilithium), donde igualmente el manejo seguro de nonces/determinismo sigue siendo esencial.
