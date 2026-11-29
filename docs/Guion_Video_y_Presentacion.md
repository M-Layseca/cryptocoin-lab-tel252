# Guía de Presentación (Máx. 15 min) y Video Demostrativo (5 min)

**Asignatura:** TEL252 — Criptografía y Seguridad de la Información (USM)  
**Equipo:** CryptoCoin Lab — Martín Layseca, Joaquín Torres, Diego Villanueva, Bianca León  
**Estructura exigida por la rúbrica (Criterio 4):**
- **Introducción y fundamento (en vivo):** 3 a 5 minutos
- **Video demostrativo publicado:** 5 minutos exactos
- **Resultados, conclusiones y preguntas:** hasta 5–7 minutos *(total máximo 15 min)*

---

## 1. La historia completa en 1 minuto (sin tecnicismos)

Antes de memorizar nada, asegúrense de entender la historia en palabras simples:

- Una billetera de criptomonedas tiene una **llave privada** (clave secreta para gastar) y una **dirección pública** (número de cuenta).
- Al pagar, la billetera firma el pago con **ECDSA** sobre la curva **SECP256K1** (la misma de Bitcoin). Adivinar la llave privada probando combinaciones al azar es **imposible** ($O(2^{128})$ operaciones).
- **La falla:** Cada firma necesita un número secreto desechable llamado **nonce `k`** (como una clave dinámica de un solo uso). Si la billetera está mal programada y **reutiliza el mismo `k` en dos pagos distintos** (caso real: **Sony PS3 en 2010** y **Bitcoin en Android en 2013**), una parte pública de la firma (**`r`**) sale **repetida**.
- **El robo:** La atacante (**Eve**), mirando solo la blockchain pública, ve que `r` se repitió en dos pagos de Alice. Con eso arma un **sistema de 2 ecuaciones con 2 incógnitas** (`k` y la llave privada `d`), despeja la llave privada en **~2 milisegundos** y vacía la cuenta de Alice.
- **Lo más grave:** Como Eve firmó el robo con la **llave privada real**, la blockchain **no detecta ningún error**: las firmas, el Árbol de Merkle (SPV) y el Proof of Work siguen 100% válidos.
- **La solución:** **RFC 6979**. En vez de depender del azar (RNG), la billetera calcula un `k` único mezclando la llave privada y el hash del pago con `HMAC-SHA256`. Así, cada pago distinto produce un `k` y un `r` distintos, y el ataque se vuelve matemáticamente imposible.

---

## 2. Reparto para los 4 integrantes (11 min de exposición + 4 min de preguntas)

### Integrante 1 — Intro, Problema e Hipótesis (2 min)
- **Diapo 1 (Portada):** Título, nombres del equipo y pregunta inicial: *"Bitcoin protege miles de millones con ECDSA y romperlo por fuerza bruta es imposible. Entonces, ¿cómo lograron robar llaves privadas reales en Sony PS3 y billeteras Bitcoin de Android?"*
- **Diapo 2 (Problema e Hipótesis):**
  - **Problema:** ECDSA es fuerte matemáticamente, pero falla por completo si se repite el nonce `k`.
  - **Hipótesis:** (1) Reutilizar `k` en 2 pagos permite a un atacante pasivo detectar `r₁ = r₂`, despejar la llave privada y robar los fondos **sin alterar la cadena**; (2) aplicar **RFC 6979** lo soluciona.

### Integrante 2 — Cómo funciona el ataque y la solución (2 min)
- **Diapo 3 (La matemática en simple — 2 ecuaciones, 2 incógnitas):**
  - Mostrar las fórmulas sin recitarlas de memoria, explicando la intuición:
    - Con **1 pago**, hay **2 secretos** (`k` y `d`) en 1 ecuación → no se puede despejar nada (**CP-01**).
    - Con **2 pagos distintos** usando el mismo `k`, `r` se repite y quedan **2 ecuaciones con 2 incógnitas**:
      $$k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n \quad\Longrightarrow\quad d \equiv (s_1 k - z_1)r^{-1} \pmod n$$
    - **Mitigación RFC 6979:** Deriva `k` de forma determinista con `HMAC-SHA256(d, SHA-256(pago))`. Distinto pago ⇒ distinto `k` ⇒ distinto `r`.
  - Dar paso al video: *"A continuación mostramos la prueba de concepto en nuestro simulador CryptoCoin Lab."*

### Integrante 3 — Exhibición del Video Demostrativo (5:00 min exactos)

| Tiempo | Qué mostrar en pantalla (`http://127.0.0.1:8000`) | Qué decir en palabras simples |
| :--- | :--- | :--- |
| **0:00 – 0:45** | Pantalla inicial en **🔴 Modo Vulnerable (`k` fijo)** | *"Este es CryptoCoin Lab, nuestra blockchain en Python sobre SECP256K1 con SHA-256, Árboles de Merkle y Proof of Work. Alice tiene 100 CC pero su billetera repite el nonce k. Bob es un comercio y Eve es una atacante que solo observa la cadena pública."* |
| **0:45 – 1:40** | **Paso 1:** Alice envía **10 CC** a Bob (mostrar que con 1 pago aún no se puede atacar) y luego **15 CC** a Bob (**CP-01** y **CP-02**) | *"Alice hace dos pagos normales: primero 10 CC —con una sola firma hay dos incógnitas, Eve aún no puede atacar— y luego 15 CC. Al llegar la segunda firma, salta la alerta roja: dos pagos distintos tienen exactamente la misma coordenada r, lo que delata que Alice repitió k."* |
| **1:40 – 2:30** | **Paso 2:** Clic en **🔓 Resolver Ecuaciones Modulares y Extraer `K_priv`** (**CP-02**) | *"Con esas dos firmas públicas, Eve resuelve el sistema modular sobre SECP256K1. En alrededor de 1 a 2 milisegundos despeja k y la llave privada exacta de Alice, comprobando que deriva exactamente la misma dirección pública."* |
| **2:30 – 3:35** | **Paso 3:** Clic en **💸 Robar 75 CC hacia Eve** → mostrar saldos `0 / 25 / 75 CC`, insignia verde **"● Cadena 100% Íntegra (5 bloques)"** y clic en un botón **🌳** para abrir la prueba SPV (**CP-03**) | *"Eve firma una transferencia de los 75 CC restantes hacia su propia cuenta usando la llave robada. La red la acepta, Alice queda en cero y Eve se lleva 75 CC. Lo más crítico: abajo la auditoría dice Cadena 100% Íntegra y la prueba de Merkle SPV es totalmente válida. El robo no rompió la cadena."* |
| **3:35 – 4:40** | Clic arriba en **🟢 Modo Parcheado (RFC 6979)** → Alice paga **10 CC** y **15 CC** → mostrar `r` distintos en verde y **"✅ ATAQUE IMPOSIBLE"** (**CP-04**) | *"Ahora aplicamos el parche estándar RFC 6979 implementado con HMAC-SHA256. Repetimos los dos pagos de Alice a Bob. Como RFC 6979 genera un k único por cada transacción sin depender del azar, ahora los valores r son completamente distintos y el ataque queda anulado."* |
| **4:40 – 5:00** | Cierre mostrando brevemente la conclusión / resultados | *"Esto mismo lo validamos en 50 pruebas automáticas: 100% de compromiso en modo vulnerable frente a 0% con RFC 6979. Muchas gracias."* |

### Integrante 4 — Resultados Empíricos y Conclusiones (2–3 min)
- **Diapo 4 (Resultados — pegar Figuras 1 y 2 del informe):** Decir solo los **3 hallazgos clave**:
  1. **50 ensayos por modo (100 firmas c/u):** En `k_fijo` el 100% (50/50) se comprometió en **2,14 ms** promedio; con **RFC 6979**, **0%** de colisiones y **0%** de compromiso, con un sobrecosto de solo **+0,14 ms (+0,95%)** sobre la misma aritmética Python.
  2. **Contraste de integridad (CP-03 vs. CP-05):** Si alguien intenta alterar un monto en un bloque minado (`10 → 11 CC`), SHA-256 cambia **42,6%–51,6%** de los bits y la auditoría arroja **4 errores** (firma, Merkle, PoW y enlace). Con la llave robada por `k` repetido, la auditoría arroja **0 errores**.
  3. **Escalabilidad (CP-07):** Proof of Work crece exponencialmente como $16^d$ (`d=3`: 55,3 ms; `d=4`: 2.038,5 ms) y Merkle SPV crece en $\lceil \log_2 n \rceil$ hashes, ahorrando **96,88%** de datos en bloques de 256 transacciones.
- **Diapo 5 (Conclusiones):** Hipótesis confirmada: la seguridad práctica en criptomonedas no depende solo de la curva (SECP256K1), sino de implementaciones deterministas como **RFC 6979** inmunes a fallas de entropía.

---

## 3. Glosario rápido (por si preguntan qué significa cada término)

- **SECP256K1:** Curva elíptica estándar usada por Bitcoin y Ethereum.
- **Nonce `k`:** Número secreto de un solo uso generado al firmar.
- **`(r, s)`:** Los dos números públicos de una firma ECDSA (codificados en formato DER). `r` depende solo de `k`.
- **`z`:** Hash SHA-256 de la transacción (huella digital del mensaje).
- **RFC 6979:** Estándar que calcula `k` determinísticamente con `HMAC-SHA256(K_priv, z)` sin depender de un generador aleatorio.
- **Árbol de Merkle / SPV:** Resumen de las transacciones del bloque en `merkle_root` para comprobar inclusión en $O(\log_2 n)$ hashes.
- **Proof of Work (PoW):** Buscar un `nonce` de bloque cuyo hash SHA-256 comience con `d` ceros hexadecimales.

---

## 4. Preguntas frecuentes de defensa (respuestas en 1 frase)

1. **¿Si RFC 6979 es determinista, qué pasa si Alice firma exactamente el mismo mensaje dos veces?**
   - Produce exactamente la misma firma `(r, s)` con `z₁ = z₂`, lo cual es seguro porque las dos ecuaciones son idénticas (al restar da cero y no se puede despejar `k` ni `d`). Además, en blockchain cada transacción tiene `timestamp` distinto.
2. **¿Por qué el modo `csprng` (1,66 ms) es más rápido que `rfc6979` (14,39 ms) en la Tabla 2?**
   - Porque `cryptography`/OpenSSL ejecuta la curva en código C optimizado, mientras que `k_fijo` y `rfc6979` corren en Python puro para fines educativos. Comparando ambos sobre Python puro (`14,25` vs. `14,39 ms`), el costo real de RFC 6979 es menor al 1% (`+0,14 ms`).
3. **¿Qué pasa si la firma usa normalización low-S (BIP 62)?**
   - Nuestro criptoanálisis en `wallet.py` evalúa ambos signos (`s₁ - s₂` y `s₁ + s₂ mod n`) y verifica cuál deriva la llave pública real de Alice.
4. **¿RFC 6979 protege contra computadores cuánticos?**
   - No; resuelve fallas de entropía clásicas, pero un computador cuántico con el algoritmo de Shor rompería SECP256K1, por lo que a futuro se requiere migrar a firmas post-cuánticas como ML-DSA.
