# Guía de Presentación (6 Diapositivas + Video 5 min)

**Asignatura:** TEL252 — Criptografía y Seguridad de la Información (USM)  
**Equipo:** CryptoCoin Lab — Martín Layseca, Joaquín Torres, Diego Villanueva, Bianca León  
**Estructura exigida por la rúbrica (Criterio 4 — Máx. 15 min total):**
- **Introducción y contexto (Diapositivas 1 a 4, en vivo):** 3 a 5 minutos
- **Exhibición del video demostrativo publicado:** 5 minutos exactos
- **Resultados, conclusiones y preguntas (Diapositivas 5 y 6):** hasta 5–7 minutos

---

## 1. La historia completa en 1 minuto (para que todo el equipo esté alineado)

- Una billetera de criptomonedas tiene una **llave privada** (clave secreta para gastar) y una **dirección pública** (número de cuenta).
- Al pagar, la billetera firma el pago con **ECDSA** sobre la curva **SECP256K1** (la misma de Bitcoin). Romper la llave privada por fuerza bruta es **imposible** ($O(2^{128})$ operaciones).
- **La falla:** Cada firma requiere un número secreto desechable llamado **nonce `k`** (clave dinámica de un solo uso). Si una billetera está mal programada y **reutiliza el mismo `k` en dos pagos distintos** (casos reales: **Sony PS3 en 2010** y **Bitcoin en Android en 2013**), una parte pública de la firma (**`r`**) sale **repetida**.
- **El robo:** La atacante (**Eve**), observando solo la blockchain pública, detecta que `r` se repitió, arma un **sistema de 2 ecuaciones con 2 incógnitas** (`k` y la llave privada `d`), despeja la llave privada en **~2 milisegundos** y vacía la cuenta de Alice.
- **Lo más grave:** Como Eve firmó el robo con la **llave privada real**, la blockchain **no detecta ningún error**: firmas, Árbol de Merkle (SPV) y Proof of Work siguen 100% válidos.
- **La solución:** **RFC 6979**. En vez de depender del azar (RNG), la billetera deriva un `k` único mezclando la llave privada y el hash del pago con `HMAC-SHA256`. Así, cada pago distinto genera un `k` y un `r` distintos, volviendo el ataque imposible.

---

## 2. Reparto sugerido por las 6 Diapositivas + Video (11 min + 4 min preguntas)

| Bloque | Qué cubre | Tiempo aprox. | Responsable |
| :--- | :--- | :---: | :--- |
| **Parte 1A** | Diapositiva 1 (Portada) + Diapositiva 2 (Problema e Hipótesis) | ~2 min | Integrante 1 |
| **Parte 1B** | **Diapositiva 3 (Fundamento Matemático) + Diapositiva 4 (Arquitectura del Prototipo)** | ~2–2,5 min | Integrante 2 |
| **Parte 2** | **Video Demostrativo publicado** (flujo Vulnerable → Atacar → Parchear) | **5:00 min** | Integrante 3 |
| **Parte 3** | Diapositiva 5 (Resultados Empíricos) + Diapositiva 6 (Conclusiones) | ~2–2,5 min | Integrante 4 |
| **Cierre** | Respuesta a preguntas de la profesora / audiencia | ~3–4 min | Todo el equipo |

---

## 3. Parte 1 — Introducción en Vivo (Diapositivas 1 a 4 | 3 a 5 min)

### Diapositiva 1 — Portada (30 s)
- **Qué mostrar:** Título del proyecto, integrantes del equipo, curso TEL252.
- **Qué decir en palabras simples:**
  > *"Hola a todos, somos el equipo CryptoCoin Lab. Las criptomonedas como Bitcoin protegen miles de millones de dólares usando ECDSA sobre la curva SECP256K1, donde romper una llave por fuerza bruta es imposible. Entonces, ¿cómo lograron robar llaves privadas reales en la PlayStation 3 de Sony en 2010 y en billeteras Bitcoin de Android en 2013?"*

### Diapositiva 2 — El Problema y la Hipótesis (1 min 30 s)
- **Qué mostrar:** Dos bloques claros: **Problema** e **Hipótesis** (Vulnerable vs. RFC 6979).
- **Qué decir en palabras simples:**
  > *"El problema no está en la curva, sino en cómo se implementa la firma. Cada vez que una billetera firma un pago, necesita un número secreto de un solo uso llamado nonce `k`. Si la billetera tiene un generador aleatorio defectuoso y reutiliza el mismo `k` en dos pagos distintos, la seguridad colapsa."*
  > *"Nuestra hipótesis tiene dos partes: primero, que si una billetera repite `k` en dos transacciones, un atacante que solo mira las firmas públicas puede notar que la coordenada `r` se repite, despejar la llave privada y robar todos los fondos **sin alterar ni corromper la blockchain**. Segundo, que generar nonces deterministas únicos con el estándar **RFC 6979** elimina el ataque por completo."*

### Diapositiva 3 — Fundamento Matemático *(Martín — 1 min 30 s)*
- **Qué mostrar en pantalla:** Solo las dos ecuaciones grandes y limpias + un esquema visual **"1 firma = 2 incógnitas (seguro)" vs. "2 firmas con mismo `r` = 2 ecuaciones (hackeado)"**:
  $$s_1 \equiv k^{-1}(z_1 + r \cdot d) \pmod n, \qquad s_2 \equiv k^{-1}(z_2 + r \cdot d) \pmod n$$
  $$k \equiv (z_1 - z_2)(s_1 - s_2)^{-1} \pmod n \quad\Longrightarrow\quad d \equiv (s_1 k - z_1)r^{-1} \pmod n$$
- **Qué decir en palabras simples (sin recitar símbolos de memoria):**
  > *"Para entender cómo ocurre el robo no hay que complicarse: es un sistema de **dos ecuaciones con dos incógnitas**, igual que en álgebra básica. Cuando Alice firma un pago, la red ve tres datos públicos: el hash del pago `z`, y los dos números de la firma `r` y `s`. Los dos secretos que nadie conoce son el nonce `k` y la llave privada `d`."*
  > *"Si Alice hace **un solo pago**, el atacante tiene 1 ecuación y 2 incógnitas: no puede despejar nada. Pero si Alice hace **dos pagos distintos** (`z₁ ≠ z₂`) usando el **mismo `k`**, el número público `r` sale exactamente igual en ambas firmas (`r₁ = r₂`). Al tener 2 ecuaciones con las mismas 2 incógnitas, el atacante simplemente resta ambas ecuaciones módulo `n` para eliminar `d`, despeja primero `k`, y con `k` despeja la llave privada `d` en milisegundos."*
  > *"¿Cómo lo soluciona **RFC 6979**? En vez de depender del azar del sistema, deriva `k` determinísticamente con `HMAC-SHA256` mezclando la llave privada y el hash de cada pago. Así, cada transacción distinta genera siempre un `k` y un `r` únicos, y el atacante nunca logra armar el sistema de ecuaciones."*

### Diapositiva 4 — Arquitectura del Prototipo *(Martín — 45 s a 1 min)*
- **Qué mostrar en pantalla:** Un diagrama simple de 4 cajitas conectadas (`wallet.py` → `merkle_tree.py` + `blockchain.py` → `app.py` → `Interfaz Web`) y la frase **"Flujo: Vulnerable → Atacar → Parchear"**.
- **Qué decir en palabras simples:**
  > *"Para probar esto en la práctica construimos **CryptoCoin Lab** en Python desde cero, dividido en cuatro partes:"*
  > - *"`wallet.py` implementa la matemática real de la curva SECP256K1, las firmas ECDSA en formato DER, el ataque algebraico que acabo de explicar y el estándar **RFC 6979**."*
  > - *"`merkle_tree.py` y `blockchain.py` arman la cadena real con hashes SHA-256, Árboles de Merkle con pruebas SPV, control de doble gasto y minado Proof of Work — esto nos permite comprobar si el robo rompe o no la cadena."*
  > - *"`app.py` (con FastAPI) y la interfaz web nos permiten controlar en vivo el flujo **Vulnerable → Atacar → Parchear** con tres personajes: Alice la víctima, Bob el comercio y Eve la atacante."*
  > *"Además creamos `experimentos.py` y pruebas unitarias para medir tiempos y tasas de éxito en 50 ensayos. Ahora les mostramos el video de 5 minutos con la demostración en vivo."*

---

## 4. Parte 2 — Video Demostrativo (5:00 minutos exactos)

| Tiempo | Escena en Pantalla (`http://127.0.0.1:8000`) | Acciones en la Demo | Guion / Narración en palabras simples |
| :--- | :--- | :--- | :--- |
| **0:00 – 0:45** | Vista inicial de **CryptoCoin Lab** en **🔴 Modo Vulnerable (`k` fijo)** | Mostrar a los 3 actores: Alice (`100 CC`, `⚠ RNG Roto`), Bob (`0 CC`) y Eve (`0 CC`), y abajo los bloques #0 y #1. | *"Este es CryptoCoin Lab, nuestra blockchain educativa sobre SECP256K1 con SHA-256, Árboles de Merkle y Proof of Work. Alice comienza con 100 CC, pero su billetera está en Modo Vulnerable con un generador aleatorio roto que reutiliza el mismo nonce k. Eve es una atacante pasiva que solo mira la red pública."* |
| **0:45 – 1:40** | **Paso 1:** Pagos normales de Alice a Bob (**CP-01** y **CP-02**) | 1) Enviar **10 CC** de Alice a Bob y mostrar que con 1 pago aún no se puede atacar.<br>2) Enviar un 2° pago de **15 CC** a Bob. | *"Alice hace dos pagos totalmente legítimos a Bob: primero 10 CC —donde con una sola firma hay dos incógnitas y Eve no puede atacar— y luego 15 CC. Ambas firmas son válidas y se minan con Proof of Work, pero en la consola de Eve salta la alerta roja: dos pagos distintos tienen exactamente la misma coordenada r, lo que delata que Alice reutilizó k."* |
| **1:40 – 2:30** | **Paso 2:** Criptoanálisis algebraico de Eve (**CP-02**) | Clic en **🔓 Paso 2: Resolver Ecuaciones Modulares y Extraer `K_priv`**. Señalar `k`, `K_priv`, dirección verificada y tiempo en `ms`. | *"Con esas dos firmas públicas, Eve resuelve el sistema modular sobre SECP256K1. En alrededor de 1 a 2 milisegundos despeja primero k y luego la llave privada exacta de Alice. Abajo comprobamos que derivando la dirección desde esa llave coincide exactamente con la cuenta de Alice."* |
| **2:30 – 3:35** | **Paso 3:** Robo de fondos e integridad intacta (**CP-03**) | 1) Clic en **💸 Robar 75 CC hacia Eve**.<br>2) Mostrar saldos: `Alice 0 CC`, `Bob 25 CC`, `Eve 75 CC`.<br>3) Señalar badge verde **"● Cadena 100% Íntegra (5 bloques)"** y abrir un botón **🌳** (SPV válida). | *"Ahora Eve firma una transferencia de los 75 CC restantes hacia su propia cuenta usando la llave robada. La red la acepta como válida, la mina en el Bloque #4 y deja a Alice en cero. Lo más grave: la auditoría marca Cadena 100% Íntegra y la prueba Merkle SPV es válida. El robo ocurrió sin romper SHA-256, Merkle ni Proof of Work."* |
| **3:35 – 4:40** | **Mitigación:** Cambio a **🟢 Modo Parcheado (RFC 6979)** (**CP-04**) | 1) Clic en **🟢 Modo Parcheado (RFC 6979)**.<br>2) Enviar **10 CC** y **15 CC** de Alice a Bob.<br>3) Mostrar los `r` en verde (`r₁ ≠ r₂`) y **"✅ ATAQUE IMPOSIBLE"**. | *"Ahora aplicamos la solución estándar: activamos el Modo Parcheado con RFC 6979 implementado con HMAC-SHA256. Repetimos los dos pagos de Alice a Bob. Como RFC 6979 deriva un k único por cada transacción sin depender del azar, ahora los valores r son completamente distintos y el ataque queda anulado."* |
| **4:40 – 5:00** | Cierre rápido | Mostrar brevemente el resumen de `experimentos.py` o volver a la vista parcheada y cerrar. | *"Validamos esto mismo en 50 pruebas automáticas: 100% de llaves recuperadas en modo vulnerable frente a 0% con RFC 6979. Muchas gracias."* |

---

## 5. Parte 3 — Resultados, Conclusiones y Preguntas (Diapositivas 5 y 6 | 5–7 min)

### Diapositiva 5 — Resultados Empíricos (2 min)
- **Qué mostrar:** **Figura 1** (comparativa de modos), **Tabla 3** (robo vs. alteración directa) y **Figura 2** (PoW y Merkle SPV) del informe.
- **Qué decir en palabras simples (solo 3 números clave):**
  1. **Ataque vs. RFC 6979 (50 ensayos / 100 firmas por modo):** En modo vulnerable (`k_fijo`), el **100%** de las llaves se recuperó en **0,84 ms** promedio (menos de 1 milisegundo, frente a $O(2^{128})$ por fuerza bruta). Con **RFC 6979**, el compromiso bajó a **0%**, con 100% de compatibilidad OpenSSL y un sobrecosto prácticamente nulo de **+0,01 ms (+0,14%)** sobre la misma aritmética Python.
  2. **Contraste de integridad (CP-03 vs. CP-05):** Si un atacante intenta modificar un monto directamente en un bloque ya minado (`10 → 11 CC`), el efecto avalancha de SHA-256 cambia **44,5%–50,4%** de los bits y la auditoría arroja **4 errores inmediatos** (firma, Merkle, PoW y enlace). Con la llave robada por `k` repetido, la cadena arroja **0 errores**.
  3. **Escalabilidad (CP-07):** Proof of Work crece exponencialmente como $16^d$ (`d=3`: 15,85 ms; `d=4`: 103,66 ms) y las pruebas Merkle SPV crecen en $\lceil \log_2 n \rceil$ hashes, ahorrando **96,88%** de datos en bloques de 256 transacciones.

### Diapositiva 6 — Conclusiones (1 min)
- **Qué mostrar:** 3 viñetas cortas confirmando la hipótesis.
- **Qué decir en palabras simples:**
  > *"En conclusión, nuestra hipótesis quedó completamente comprobada: primero, reutilizar el nonce `k` en ECDSA sobre SECP256K1 derrumba la seguridad de la billetera en ~2 milisegundos y permite robar todos los fondos sin corromper la blockchain. Segundo, implementar nonces deterministas con **RFC 6979** elimina el problema de raíz casi sin costo de rendimiento. Como aprendizaje principal: en criptografía aplicada no basta con elegir primitivas fuertes, hay que implementarlas de forma determinista y resistente a fallas de entropía."*

---

## 6. Glosario rápido y Preguntas Frecuentes de Defensa

### Glosario (1 línea por término)
- **SECP256K1:** Curva elíptica estándar usada por Bitcoin y Ethereum.
- **Nonce `k`:** Número secreto de un solo uso creado al firmar una transacción.
- **`(r, s)`:** Par de números públicos de una firma ECDSA en formato DER (`r` depende solo de `k`).
- **`z`:** Hash SHA-256 de la transacción (huella digital del pago).
- **RFC 6979:** Estándar que deriva `k` determinísticamente con `HMAC-SHA256(K_priv, z)` sin depender de un RNG.
- **Árbol de Merkle / SPV:** Estructura de hashes que resume un bloque en `merkle_root` para verificar pagos en $O(\log_2 n)$.
- **Proof of Work (PoW):** Buscar un `nonce` de bloque cuyo hash SHA-256 empiece con `d` ceros hexadecimales.

### Preguntas frecuentes de la profesora (respuestas directas)
1. **¿Si RFC 6979 es determinista, qué pasa si Alice firma exactamente el mismo mensaje dos veces?**
   - Sale exactamente la misma firma `(r, s)` con `z₁ = z₂`, lo cual es seguro porque ambas ecuaciones son idénticas (al restar da cero y no se puede despejar `k` ni `d`). Además, en blockchain cada transacción incluye `timestamp` distinto.
2. **¿Por qué `csprng` (0,44 ms) salió más rápido que `rfc6979` (6,69 ms) en la Tabla 2?**
   - Porque `cryptography`/OpenSSL ejecuta la curva en código C optimizado, mientras que `k_fijo` y `rfc6979` corren en Python puro para fines educativos. Comparando ambos sobre Python puro (`6,68` vs. `6,69 ms`), el sobrecosto real de RFC 6979 es prácticamente cero (`+0,01 ms`, ~0,14%).
3. **¿Qué pasa si la firma usa normalización low-S (BIP 62)?**
   - En `wallet.py` el criptoanálisis prueba ambos signos (`s₁ - s₂` y `s₁ + s₂ mod n`) y valida cuál deriva exactamente la llave pública de Alice.
4. **¿RFC 6979 protege contra computadores cuánticos?**
   - No; resuelve fallas de entropía clásicas, pero el algoritmo de Shor rompería SECP256K1, por lo que en un escenario post-cuántico se debe migrar a esquemas como ML-DSA.
