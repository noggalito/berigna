# Modelo de amenazas

| Campo | Valor |
| --- | --- |
| Documento | BRG-SEG-001 |
| Versión | 0.6.0 |
| Estado | Borrador |
| Fecha | 2026-12-26 |
| Responsable | noggalito |

Metodología: STRIDE aplicado a los flujos de 04-arquitectura. Se revisa en cada fase y antes de cada versión. La revisión de la Fase 6 (2026-12-10) cotejó cada control con el código de `main`: los que todavía no existen se marcan como «Pendiente» y su riesgo residual se calcula sin ellos (§4).

## 1. Activos

| Activo | Por qué importa |
| --- | --- |
| Clave privada de firma (en el chip) | Permite suplantar legalmente al titular |
| PIN del DNIe | Da acceso a la clave; tras varios intentos fallidos se bloquea el DNIe |
| Intención del firmante | El usuario debe firmar exactamente lo que cree que firma |
| Integridad de los documentos firmados | Valor probatorio |
| Resultado de la verificación | Un falso "válido" engaña al receptor |
| Almacén de confianza | Decide quién es un firmante legítimo |
| Binario y paquete de berigna | Base de la acreditación |
| Datos personales (nombre, DNI, historial) | Ley de protección de datos personales |
| Credenciales de la TSA (usuario y contraseña, RF-062) | Dan acceso a una bolsa de sellos pagada |
| Clave de firma del repositorio APT (DP-24) | Quien la tenga puede distribuir un paquete que los sistemas instalan como oficial |

## 2. Límites de confianza

```mermaid
flowchart LR
  subgraph untrusted[No confiable]
    docs[Documentos de entrada]
    net[Red: TSA / OCSP / CRL / AIA / TSL de INDECOPI]
    proxy[Proxy HTTP opcional]
    other[Otros procesos del usuario]
  end
  subgraph app[Proceso berigna]
    ui[UI] --> core[Núcleo]
  end
  subgraph sys[Sistema]
    p11[TokenBackend: driver APDU o módulo PKCS#11] --> pcscd --> card[(Chip DNIe)]
    secret[Llavero de la sesión: Secret Service]
    poppler[Poppler: previsualización]
  end
  docs --> core
  docs --> poppler
  net <--> proxy <--> core
  core <--> secret
  core --> p11
  other -. D-Bus / sistema de archivos .-> app
```

Fuera del alcance: un sistema operativo comprometido con privilegios de root o con un *keylogger* activo. berigna no puede protegerse de un sistema comprometido. La mitigación parcial es el soporte de lectores con PIN pad. Tampoco protege el llavero de otro proceso de la misma sesión: el Secret Service entrega los secretos a cualquier programa del usuario con la sesión desbloqueada.

La distribución tiene su propio límite: el paquete se arma y se firma en la estación del titular (DP-24), se publica en `papaya` y llega a los usuarios por la CDN. Lo protege la firma del repositorio, no el transporte.

## 3. Amenazas y controles

| ID | STRIDE | Amenaza | Impacto | Prob. | Controles | Riesgo residual |
| --- | --- | --- | --- | --- | --- | --- |
| AM-01 | Spoofing | Un proceso malicioso usa la sesión autenticada de berigna (PKCS#11, o el DNIe v2 tras un VERIFY) para firmar otros datos. En el DNIe v2 la autenticación persiste hasta reiniciar la tarjeta (SPK-01 §8.6) | Alto | Media | CS-01: la sesión dura solo lo que dura la operación o el lote; conexión PC/SC exclusiva durante la sesión; cierre obligatorio con `SCARD_UNPOWER_CARD`/`SCARD_RESET_CARD` en `finally`; PR-SEG-05 y PR-SEG-06 | Bajo |
| AM-02 | Tampering | El archivo cambia entre la previsualización y la firma (TOCTOU) | Alto | Media | CS-02: se firman los bytes previsualizados y se compara el SHA-256 antes de firmar (RF-018) | Bajo |
| AM-03 | Tampering | El PDF muestra un contenido distinto según el visor (contenido oculto, capas opcionales, JavaScript) | Alto | Media | CS-03: avisar si el PDF tiene JavaScript, acciones automáticas, capas opcionales, archivos adjuntos o formularios XFA; la previsualización se hace con un motor estándar. Hecho (2026-12-10): el formulario de firma avisa de JavaScript (en el catálogo, al abrir, en las acciones del documento, de las páginas, de los enlaces y de los campos), acciones automáticas, capas opcionales, adjuntos y XFA (`core.active_content`). En la firma por lotes, los PDF con ese contenido se marcan en la lista, con un aviso encima, antes del PIN. Es un aviso, no un bloqueo: el riesgo restante es que se firme sin leerlo | Medio |
| AM-04 | Tampering | Lote con archivos que el usuario no pretendía firmar (por ejemplo, una selección recursiva amplia) | Alto | Media | CS-04: lista explícita y confirmada, con el número de archivos mostrado en el diálogo del PIN (RF-040) | Bajo |
| AM-05 | Spoofing | Ataques sobre firmas PDF: *Incremental Saving Attack*, *Signature Wrapping*, *Universal Signature Forgery*, *Shadow Attacks* | Alto | Media | CS-05: la validación comprueba el ByteRange completo, la cobertura de cada revisión y la clasificación de cambios posteriores (RF-055); se prueba con corpus públicos de ataques | Medio |
| AM-06 | Spoofing | Ataques XML: *XML Signature Wrapping* | Alto | Media | CS-06: se resuelven las referencias de forma estricta, se valida lo que realmente está referenciado y se muestra al usuario | Medio |
| AM-07 | Tampering | Respuesta OCSP, CRL o sello de tiempo manipulado en tránsito | Medio | Baja | CS-07: todas las respuestas se validan criptográficamente contra el almacén de confianza; HTTPS cuando está disponible. El sello de tiempo se comprueba antes de escribirlo en la firma: se lee entero, su firma verifica con el certificado que trae y su resumen es el pedido (`core.net.tsa.check_token`); si no, ERR-305. Una respuesta dañada nunca da ERR-000 ni una firma TOTAL-FAILED: en la validación previa es revocación no establecida (solo B-B, con el aviso) y en la verificación se repite el paso sin los datos de la red, también para los sellos de la firma. Probado con mutaciones (R-DES-07, 2026-11-08). Además, la TSA debe ser de confianza antes de escribir su sello: cadena hasta la IOFE o la TSL, uso de sellado de tiempo y no revocada; si no, ERR-314 antes del PIN o, si el sello real viene de otra TSA, después, sin escribir nada (R-DES-20, `core.validation.tsa`). Un sello falsificado con un certificado ajeno ya no se escribe | Bajo |
| AM-08 | Tampering | Se añade una raíz falsa al almacén de confianza | Alto | Baja | CS-08: el almacén del sistema está protegido por el paquete y su manifiesto; las anclas del usuario se añaden solo desde Preferencias, de una en una (un único certificado de CA por archivo), después de mostrar su nombre, su vigencia y su SHA-256 y de una confirmación explícita, y se marcan en el resultado y en los informes (ADR-0009, RF-061) | Bajo |
| AM-09 | Repudiation | El titular niega haber firmado | Medio | — | Inherente a la firma digital; el historial local es solo informativo | Aceptado |
| AM-10 | Information disclosure | El PIN aparece en los registros, en volcados de memoria o en el *swap* | Alto | Media | CS-09: ver manejo-de-pin-y-credenciales.md | Medio |
| AM-11 | Information disclosure | Fuga de documentos o metadatos a la red | Alto | Baja | CS-10: solo salen *hash* e identificadores (RNF-SEG-03); sin telemetría | Bajo |
| AM-12 | Information disclosure | El historial revela qué documentos firmó el usuario | Medio | Media | CS-11: permisos 0600, se puede desactivar y borrar, y por defecto no guarda la ruta completa | Bajo |
| AM-13 | Denial of service | Bloqueo del PIN por intentos fallidos inducidos (por ejemplo, reintentos automáticos) | Alto | Baja | CS-12: nunca se reintenta un login de forma automática; se muestran los intentos que quedan antes de pedir el PIN, consultados sin gastar uno, y se avisa cuando son pocos ([#114](https://github.com/noggalito/berigna/issues/114), con la forma exacta de la consulta en la lista blanca de AM-19) | Bajo |
| AM-14 | Denial of service | Un PDF o XML malicioso agota la CPU o la memoria | Medio | Media | CS-13: límites de tamaño y de tiempo, parser XML sin entidades, *fuzzing*. Hecho: parser XML sin entidades, sin DTD ni red; tope de 10 MiB y 1200 px para la imagen de la firma visible y, si es un SVG, de 1 MiB y 5 s de dibujo, sin acceso a otros archivos ni a la red (ADR-0024); tope de tamaño para la TSL y para las descargas de revocación (AM-22); límite de 1 GiB por documento (#117). *Fuzzing* con atheris desde el 2026-12-10 (BRG-CAL-001 §7): encontró un PDF que deja a pyHanko 0.25 leyendo en un bucle sin fin, y desde entonces todo PDF se lee con un tope de lecturas (`core.pdf_reading`). Las 24 h acumuladas se cumplieron el 2026-12-11 (26,3 h) | Bajo |
| AM-15 | Elevation of privilege | Una vulnerabilidad en el análisis de archivos permite ejecutar código | Alto | Baja | CS-14: Python (memoria segura) más bibliotecas nativas actualizadas por Debian; *fuzzing*; sin `eval` ni deserialización insegura (reglas `S` de ruff en la CI); vigilancia semanal de avisos (`debsecan`, OSV). El código nativo que lee archivos ajenos es Poppler, que dibuja la previsualización de todo PDF abierto, libxml2 (vía lxml) y la decodificación de imágenes. *Fuzzing* con atheris desde el 2026-12-10: los hallazgos fueron excepciones no previstas, no fallos de memoria. Las 24 h acumuladas se cumplieron el 2026-12-11 (26,3 h); el *fuzzing* cubre el código Python y sus bibliotecas, no Poppler ni libxml2, que dependen de los avisos de Debian | Medio |
| AM-16 | Tampering | Un argumento manipulado desde Nautilus o D-Bus (rutas con inyección de comandos o enlaces simbólicos) | Medio | Baja | CS-15: la extensión no ejecuta shell; las rutas se pasan como URIs de GIO y se resuelven y validan en la aplicación | Bajo |
| AM-17 | Tampering | Cadena de suministro: dependencia o paquete comprometido | Alto | Baja | CS-16: versiones fijadas, compilación reproducible, repositorio firmado, revisión de cambios en las dependencias (RNF-SEG-06, RNF-SEG-08) | Medio |
| AM-18 | Spoofing | Una versión modificada de berigna se presenta como la acreditada | Medio | Media | CS-17: firma de los paquetes, publicación de las sumas, e indicación en "Acerca de" de si el build es oficial. Hecho: repositorio APT firmado (DP-24), SHA-256 publicados en el sitio y, desde el 2026-12-11, «Acerca de» dice si la compilación es oficial, no oficial o de desarrollo (`core.build`; solo `scripts/version.py etiquetar` la marca como oficial). Es una indicación, no una prueba: quien modifica berigna puede cambiarla; por eso el texto remite a las sumas SHA-256 | Bajo |
| AM-19 | Tampering / DoS | El driver APDU propio envía un comando no previsto a la tarjeta (por un error o una manipulación) y bloquea el PIN o altera el estado del *applet* | Alto | Baja | CS-18: lista blanca de instrucciones (SELECT, READ BINARY, VERIFY, MSE:SET, PSO:CDS) aplicada en el código; uso exclusivo de la tarjeta por transacción; pruebas con simulador (ADR-0012); *fuzzing* de las respuestas de la tarjeta (objetivo `tarjeta`), que comprueba además que nunca sale un comando fuera de la lista ni un segundo VERIFY | Bajo |
| AM-20 | Information disclosure | Las credenciales de la TSA viajan legibles: con una URL `http://` van en claro (autenticación básica), y un proxy HTTP las ve | Alto | Media | CS-19: se guardan en el llavero, nunca en GSettings, asociadas a la URL de la TSA, así que no se envían a otra; `requests` las quita al seguir una redirección a otro servidor. Hecho (2026-12-10): solo se envían por HTTPS o a la propia máquina; con `http://` no se guardan y, si ya estaban guardadas, no se envían (ERR-318 antes del PIN, `core.net.tsa.sends_credentials_safely`) | Bajo |
| AM-21 | Tampering | Una TSL falsa, vencida o vieja (*rollback*) cambia las CA de confianza | Alto | Baja | CS-20: solo por HTTPS; firma verificada contra la raíz fijada en el paquete y comprobación de la CRL del firmante; `NextUpdate` vigente; número de secuencia no menor que el ya aceptado; tamaño máximo; parser XML sin entidades (`core.trust.tsl`, ADR-0022) | Bajo |
| AM-22 | Denial of service | Una CRL, una respuesta OCSP o un certificado AIA enorme, servido por HTTP sin cifrar, agota la memoria | Medio | Baja | CS-21: tiempos de espera de conexión y de lectura en cada descarga. Hecho (2026-12-10): cada respuesta se lee por partes hasta un tope (CRL de una TSA, 1 MiB; CRL de una CA, 10 MiB, cuando las de RENIEC pesan menos de 1 KB; OCSP y certificados AIA, 1 MiB) y se rechaza si lo pasa (`core.net.fetchers`) | Bajo |
| AM-23 | Denial of service | Se gasta la bolsa de sellos pagada: lotes grandes en B-LTA (al menos dos sellos por archivo), firmas repetidas o credenciales filtradas (AM-20) | Bajo | Media | CS-22: el diálogo del PIN muestra el número de archivos (RF-040); sin reintentos automáticos del sello; con la bolsa agotada (HTTP 402), ERR-317 antes del PIN | Bajo |
| AM-24 | Tampering | Un paquete firmado con la clave del repositorio robada se instala como oficial | Alto | Baja | CS-23: maestra Ed25519 fuera de línea en dos USB cifradas; en la estación solo la subclave de firma; publicación sin credenciales en la CI; vigilancia semanal del repositorio publicado; rotación antes del 2028-08-08 (BRG-MAN-001) | Bajo |

## 4. Tareas

Pendientes que deja la revisión de la Fase 6 (2026-12-10), por orden de riesgo:

1. AM-03: ~~avisar antes de firmar un PDF con contenido activo~~ hecho el 2026-12-10, en la firma de un documento y en la firma por lotes.
2. AM-14 y AM-15: *fuzzing* con atheris de la lectura de documentos (`core.documents`), de la verificación PDF, CMS y XML, del lector de la TSL y de las respuestas de la tarjeta en el driver APDU, con 24 h acumuladas antes de la v1.0 (BRG-CAL-001 §7). ~~Las 24 h~~ cumplidas el 2026-12-11, con 26,3 h en los seis objetivos (BRG-CAL-001 §7). La previsualización de Poppler se cubre con los avisos de seguridad de Debian, no con *fuzzing* propio.
3. AM-20: ~~rechazar las credenciales de la TSA con una URL `http://`~~ hecho el 2026-12-10 (ERR-318).
4. AM-22: ~~tope de tamaño para todas las descargas de datos de validación~~ hecho el 2026-12-10.
5. AM-14: ~~fusionar el límite de 1 GiB~~ hecho el 2026-12-10 (PR #117, que reemplazó a #94).
6. AM-13: ~~los intentos restantes del PIN antes de pedirlo~~ hecho el 2026-12-11 (#114).
7. AM-18: ~~indicar en «Acerca de» si el *build* es oficial~~ hecho el 2026-12-11.

Tareas permanentes:

- [ ] Revisar este modelo al cerrar cada fase.
- [ ] Incorporar los corpus de ataques PDF y XML al banco de pruebas (07-calidad §7).
- [ ] Revisión externa del modelo antes de la Fase 7.
