# Glosario terminológico del quechua sureño

| Campo | Valor |
| --- | --- |
| Documento | BRG-UX-003 |
| Versión | 0.4.2 |
| Estado | Borrador |
| Fecha | 2026-12-09 |
| Responsable | noggalito |

## 1. Propósito y alcance

Términos fijos de la interfaz y de los informes de berigna en quechua sureño (catálogo `po/quz.po`, ADR-0015). Garantiza que el mismo concepto se diga siempre igual y sirve de punto de partida a la revisión por hablantes, prevista para la versión 1.1 (DP-14).

La primera traducción (2026-10-29) es automática, hecha en línea a partir de este glosario, y **no está revisada por hablantes**. La interfaz y el informe PDF en quechua lo avisan y permiten ver el texto en español, que prevalece (ADR-0011 §3, BRG-UX-001 §4.2).

## 2. Variedad y escritura

- Variedad: quechua sureño de Cusco-Collao (ISO 639-3 `quz`), con el alfabeto oficial de tres vocales (*a*, *i*, *u*) y las consonantes aspiradas y glotalizadas (*ch*, *chh*, *ch'*, *k*, *kh*, *k'*, *p*, *ph*, *p'*, *q*, *qh*, *q'*, *t*, *th*, *t'*).
- Tratamiento: segunda persona, imperativo simple (*kichay*, "abre"), como el tuteo de la versión en español.
- Plural: tras un número el sustantivo no cambia (*kimsa qillqa*, "tres documentos"); el catálogo tiene una sola forma plural (`nplurals=1`).
- Préstamos: los términos técnicos sin equivalente asentado se mantienen del español o del inglés y toman los sufijos quechuas (*firmay*, *certificadoyki*, *PINqa*, *DNIeykiwan*). El nombre del programa también: *berignaqa*, *berignawan*.
- Lo que no se traduce: berigna, DNI, DNIe, PIN, PDF, CSV, JSON, QR, SHA-256, TSA, OCSP, RENIEC, INDECOPI, IOFE, Firma Perú, Ciudadano Digital, los niveles (B-B, B-T, B-LT, B-LTA), los códigos ERR-xxx y ETSI, y los comandos (`sudo apt install pcscd`).

## 3. Términos

| Español | Quechua | Nota |
| --- | --- | --- |
| documento | qillqa | "escrito" |
| archivo | archivo | préstamo |
| carpeta | carpeta | préstamo |
| página | rapi | "hoja" |
| firma, firmar, firmado | firma, firmay, firmasqa | préstamo verbalizado |
| firma digital | firma digital | préstamo |
| firma visible | rikukuq firma | "firma que se ve" |
| verificar, verificación | chiqaqchay | de *chiqaq*, "verdadero" |
| confirmar | takyachiy | "afirmar"; distinto de verificar |
| válido | chiqaq | "La firma es válida": *Firmaqa chiqaqmi* |
| no válido | manan chiqaqchu | |
| certificado | certificado | préstamo |
| certificado raíz | saphi certificado | *saphi*, "raíz" |
| intermedio (certificado) | chawpi | "del medio" |
| de confianza | iñisqa | "en quien se cree" |
| lista de confianza | iñisqa lista | |
| revocado | anulasqa | préstamo verbalizado (*anulay*) |
| vencer, vencido | pachan tukuy, pachan tukusqa | "se le acabó el tiempo" |
| vigente hasta | … p'unchawkama allin | "bueno hasta el día …" |
| sello de tiempo | pacha sello | |
| autoridad de sellado de tiempo | pacha sello churaq | "quien pone el sello de tiempo" |
| nivel (de firma) | pata | "peldaño" |
| básica (B-B) | sapalla | "sola" |
| lote | huñu | "grupo" |
| lector (de tarjetas) | lector | préstamo |
| tarjeta | tarjeta | préstamo |
| insertar (la tarjeta) | satiy | "meter" |
| intento | kuti | "vez" |
| bloqueado | wichqasqa | "cerrado" |
| motivo | imarayku | "por qué" |
| ubicación, lugar | maypi | "dónde" |
| fecha | p'unchaw | "día" |
| hora | pacha | "tiempo" |
| equipo (computadora) | computadora | préstamo |
| red | llika | |
| conexión | tinkuy | "encuentro" |
| conectar, desconectar (un dispositivo) | tinkuchiy, t'aqay | t'aqay, "separar" |
| informe | willakuy | "aviso, relato" |
| historial | ruwasqakuna | "lo hecho" |
| diagnóstico | t'aqwiy | "examinar" |
| ayuda (manual) | yanapay | "ayudar"; el menú principal abre el manual |
| preferencias | akllanakuna | "lo que se elige" |
| general | llapanpaq | "para todo" |
| idioma | simi | "Kastilla simi", "runasimi" |
| imagen | siq'i | "dibujo" |
| error | pantay | |
| abrir, cerrar | kichay, wichqay | |
| guardar | waqaychay | |
| cancelar | saqiy | "dejar" |
| volver | kutiy | |
| añadir, quitar | yapay, qichuy | |
| exportar | hurquy | "sacar" |
| copiar | kikinchay | "igualar" |
| ver; leer | qhaway; ñawinchay | "Kastilla simipi qhaway" cambia el idioma; "Kastilla simipi ñawinchay" solo muestra el texto en español |
| borrar | chinkachiy | "hacer desaparecer" |
| buscar | maskhay | |
| elegir | akllay | |
| mostrar | rikuchiy | |
| comprobar | qhawariy | "mirar con atención" |
| actualizar | musuqchay | "renovar" |
| renovar (certificado) | musuqchay | |
| usuario (de la TSA) | usuario suti | préstamo; "nombre de usuario" (RF-062) |
| contraseña | pakasqa simi | "palabra escondida" |
| llavero (de la sesión) | llave waqaychana | "donde se guardan las llaves" |
| autenticación | riqsichikuy | "darse a conocer" |
| olvidar (credenciales) | qunqay | |

## 4. Revisión

Para la versión 1.1: revisión de todo el catálogo por traductores del Registro Nacional de Intérpretes y Traductores de Lenguas Indígenas u Originarias del Ministerio de Cultura (RNF-USA-09), empezando por este glosario. Hasta entonces, las correcciones de hablantes se reciben como incidencias, pull requests o por correo, y actualizan primero este glosario y después el catálogo. El procedimiento está en la guía de revisión (BRG-UX-004, [`guia-revision-quechua.md`](guia-revision-quechua.md)).
