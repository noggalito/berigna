# Programa de código abierto

| Campo | Valor |
| --- | --- |
| Documento | BRG-MAN-002 |
| Versión | 0.1.0 |
| Estado | Borrador |
| Fecha | 2026-12-26 |
| Responsable | noggalito |

## 1. Propósito y alcance

Fijar cómo berigna usa, distribuye y aporta código abierto: qué se comprueba, quién responde y qué registro queda. Sigue los requisitos de ISO/IEC 5230:2020 (cumplimiento de licencias) e ISO/IEC 18974:2023 (seguridad del código abierto). No declara que se cumplan: esa declaración se hará por separado, cuando estén todas las evidencias.

El programa cubre los paquetes que el proyecto distribuye: `berigna`, `berigna-nautilus`, `python3-pyhanko` y `noggalito-archive-keyring`. Cubre también los componentes que esos paquetes incluyen o de los que dependen. No cubre el sitio web, las herramientas de desarrollo que no se distribuyen ni los programas de otros proyectos con los que berigna intercambia archivos.

Participan en el programa las personas mantenedoras ([CONTRIBUTING](../../CONTRIBUTING.md)). Quien contribuye sin ese rol sigue las reglas de `CONTRIBUTING.md`; no se le pide nada más.

## 2. Política

1. Todo componente que se distribuye o del que se depende está identificado, con su versión, proveedor y licencia.
2. No se publica una versión con un componente de licencia desconocida o incompatible con GPL-3.0-or-later.
3. Se cumplen las obligaciones de cada licencia: avisos de derechos de autor, texto de la licencia y código fuente.
4. Se prefieren los componentes de Debian, que revisa las licencias y corrige las vulnerabilidades. Incluir o empaquetar uno propio pide un ADR.
5. Las vulnerabilidades conocidas de los componentes se vigilan antes y después de publicar, y cada una queda con una decisión escrita, aunque sea no hacer nada (BRG-SEG-004).
6. Ninguna versión sale con una vulnerabilidad crítica o alta conocida que afecte a berigna y tenga corrección disponible.
7. Un incumplimiento de licencia se corrige aunque nadie lo reclame.

Los objetivos son dos: que quien recibe berigna pueda ejercer los derechos que le dan las licencias, y que ninguna vulnerabilidad conocida quede sin analizar. No seguir la política puede obligar a retirar una versión, hacer perder el derecho a distribuir un componente, dejar expuestas a las personas que firman con berigna y comprometer la acreditación.

## 3. Funciones

| Función | Responsabilidad | Quién | Suplencia |
| --- | --- | --- | --- |
| Dirección del programa | Aprueba esta política, los componentes nuevos, las contribuciones a otros proyectos y las declaraciones; asigna tiempo y presupuesto | Titular del proyecto | Pendiente |
| Licencias | Revisa las licencias, mantiene los avisos, responde consultas y corrige incumplimientos | Titular del proyecto | Pendiente |
| Seguridad | Dirige el procedimiento de vulnerabilidades y la vigilancia de los componentes | Titular del proyecto | Pendiente |
| Publicación | Construye, firma y publica las versiones, y archiva su evidencia | Titular del proyecto | Pendiente (BRG-MAN-001 §10) |
| Consulta legal | Aconseja sobre licencias y divulgación de vulnerabilidades | Asesoría externa, por confirmar | — |

Que una sola persona reúna todas las funciones es un riesgo conocido. Mientras no haya suplencia, una ausencia larga puede retrasar las respuestas y las correcciones; no autoriza a nadie más a publicar.

La lista de participantes, la evidencia de su competencia y sus fechas están en la documentación interna, porque son datos de personas.

### 3.1 Competencias

| Función | Lo que debe saber hacer |
| --- | --- |
| Dirección | Conocer esta política, los riesgos del proyecto y las consecuencias de no cumplirla |
| Licencias | Distinguir licencias permisivas, *copyleft* débil y fuerte; reconocer una incompatibilidad con la GPL-3.0; leer y escribir `debian/copyright`; saber cuándo consultar a la asesoría |
| Seguridad | Valorar la gravedad de un fallo; leer un CVE y el registro de seguridad de Debian; conocer el modelo de amenazas (BRG-SEG-001); llevar una divulgación coordinada |
| Publicación | Aplicar BRG-DES-003 y custodiar las claves |

La competencia se evalúa al asumir la función y en la revisión anual, con formación, experiencia o trabajo hecho en el proyecto como evidencia. Si falta algo, se anota cómo y cuándo se cubrirá.

### 3.2 Difusión

Al incorporarse, y después de cada cambio de fondo, cada participante lee este documento y BRG-SEG-004. Confirma por escrito que conoce la política y sus objetivos, qué aporta su función y qué pasa si no se cumple. La confirmación se archiva en la documentación interna. La política es pública, y `CONTRIBUTING.md` enlaza a ella.

## 4. Componentes

### 4.1 Incorporar un componente

1. Quien lo propone indica en el PR para qué hace falta, de dónde viene, su versión y su licencia.
2. Se comprueba la licencia en el código del propio componente, no solo en la página del proyecto, y se busca en la tabla de §5. Si no está, se analiza y se añade.
3. Se consultan sus vulnerabilidades conocidas y si sigue mantenido.
4. El titular aprueba el PR. Si el componente se incluye en un paquete o se empaqueta aparte, hace falta un ADR.
5. Se añade a la lista de componentes (`scripts/sbom.py`) y, si se incluye en un paquete, a su `debian/copyright`.

Una versión nueva de un componente ya aprobado solo repite los pasos 2 y 3, si cambió su licencia o no viene de Debian.

### 4.2 Lista de componentes

`scripts/sbom.py` genera la lista en formato CycloneDX en cada CI, con nombre, versión, proveedor y licencia. La de cada versión se publica con ella como `sbom.cdx.json`. Antes de publicar se revisa que no haya componentes sin licencia ni licencias nuevas sin analizar.

## 5. Licencias

Para cada licencia se anotan sus derechos, obligaciones y restricciones. La primera lectura, sobre la lista de componentes de la 0.5.0, es esta:

| Licencia | Obligación principal al distribuir | Con GPL-3.0-or-later |
| --- | --- | --- |
| MIT, Expat, MIT-CMU, BSD-3-Clause | Conservar el aviso de derechos de autor y el texto de la licencia | Compatible |
| Apache-2.0 | Lo anterior, el archivo NOTICE si existe y señalar los cambios | Compatible con la versión 3, no con la 2 |
| MPL-2.0 | Ofrecer el código fuente de los archivos cubiertos | Compatible, salvo que el componente la excluya |
| LGPL-2.0-or-later, LGPL-2.1-or-later | Ofrecer su código fuente y permitir reemplazar la biblioteca | Compatible |
| GPL-2.0 o GPL-3.0 (Poppler) | Ofrecer el código fuente completo | Compatible, usando la versión 3 |
| PSF-2.0 | Conservar el aviso | Compatible |
| OFL-1.1 (tipografías) | Incluir la licencia, no vender la tipografía sola y no usar su nombre reservado en una modificada | Se distribuye junto al programa, sin combinarse con él |
| Bitstream Vera | Conservar el aviso; cambiar el nombre si se modifica | Se distribuye aparte |
| ReportLab (tipo BSD) | Conservar el aviso | Compatible |

Es una lectura del proyecto, no un dictamen legal. Queda por completar con el análisis componente por componente, también de los que declaran varias licencias, como GTK.

### 5.1 Casos habituales

| Caso | Qué se hace |
| --- | --- |
| Se distribuye en binario | El `.deb` lleva `copyright` con las licencias, y el código fuente es el de la etiqueta firmada de la versión (§6) |
| Se distribuye en código fuente | El repositorio lleva `LICENSE`, `LICENSE-EXCEPTION.md`, las cabeceras SPDX y las licencias de lo incluido |
| Se depende de un paquete de Debian | Debian lo distribuye y cumple sus obligaciones; el proyecto comprueba la compatibilidad y lo lista |
| Se incluye código o tipografías de terceros | Se conservan sus avisos y su licencia, con su origen y SHA-256; se declara en `debian/copyright` |
| Se modifica un componente | Se identifica el cambio, con su fecha, se conserva la licencia original y se publica el código modificado |
| La licencia pide atribución | El aviso va en `debian/copyright` del paquete |
| La licencia es incompatible o no está clara | No se incorpora. Si ya está dentro, se aplica §8 |
| Se distribuye por una tienda de aplicaciones | El permiso adicional (ADR-0021) cubre solo el código de berigna: antes se revisa cada componente GPL o LGPL de terceros y se consulta a la asesoría legal |

## 6. Lo que acompaña a cada versión

En cada versión se preparan y publican los `.deb` con su archivo `copyright`, la lista de componentes, las sumas SHA-256 y la etiqueta firmada, que contiene el código fuente y los guiones con que se construye (BRG-DES-003). El código fuente original de pyHanko se descarga de PyPI con su SHA-256 fijado en `scripts/empaquetar-pyhanko.sh`.

Todo eso se conserva mientras la versión se ofrezca y al menos tres años después de dejar de ofrecerla, y las versiones publicadas no se reemplazan ni se borran. En la revisión anual se comprueba que lo archivado de la última versión se puede descargar y coincide con sus sumas. Queda pendiente archivar junto a cada versión una copia del código fuente de pyHanko, para no depender de PyPI, e indicar en el repositorio APT dónde está el código fuente.

## 7. Consultas de terceros

Cualquier persona puede preguntar por las licencias, pedir el código fuente o avisar de un incumplimiento en `berigna@noggalito.com`, con «Licencias» en el asunto. Las vulnerabilidades siguen otro camino ([SECURITY](../../SECURITY.md)).

1. El responsable de licencias acusa recibo en 5 días hábiles y registra la consulta en la documentación interna.
2. Reúne los datos: versión, componente, licencia y qué se pide.
3. Responde en 15 días hábiles o explica por qué hace falta más tiempo. Si alguien reclama un incumplimiento o menciona una acción legal, consulta antes a la asesoría.
4. Si hay un incumplimiento, aplica §8. Al cerrar, anota la respuesta y la fecha.

## 8. Incumplimientos

1. Quien detecta un posible incumplimiento avisa al responsable de licencias, que lo registra.
2. Se determina qué versiones y componentes afecta, y se detiene cualquier publicación que lo repita.
3. Se corrige: añadir el aviso o el código fuente que falta, pedir permiso, reemplazar el componente o retirarlo. Si lo publicado no se puede corregir de otro modo, se deja de ofrecer esa versión.
4. Se avisa a quien reclamó y, si corresponde, a los titulares de los derechos.
5. Se anota la causa y qué comprobación evitará que se repita.

El plazo es de 30 días desde que se confirma. La GPL-3.0 (sección 8) devuelve los derechos de forma definitiva si el primer incumplimiento se corrige dentro de los 30 días siguientes al aviso del titular.

## 9. Contribuciones a otros proyectos

Se permiten, con la aprobación del titular en cada caso. Avisar de un error o de una vulnerabilidad no necesita aprobación, salvo que incluya código.

1. Quien contribuye describe al titular el cambio, el proyecto que lo recibe y su licencia. Un proyecto que pide ceder derechos (CLA) se consulta antes.
2. Se comprueba que el código es propio o que se tiene derecho a aportarlo, y que no lleva datos personales, secretos ni información interna.
3. La contribución se entrega bajo la licencia del proyecto que la recibe y siguiendo sus reglas.
4. Se registra en la documentación interna: fecha, proyecto, enlace y aprobación.

El titular puede excluir un proyecto. Si una contribución corrige una vulnerabilidad, se acuerda antes con ese proyecto cuándo se hace pública (BRG-SEG-004 §8).

## 10. Seguridad de los componentes

| Método | Dónde se describe |
| --- | --- |
| Identificar amenazas al programa | BRG-SEG-001 |
| Detectar vulnerabilidades conocidas | Vigilancia semanal: OSV para pyHanko, `debsecan` para Debian (BRG-MAN-001 §5) |
| Seguir las que se detectan | BRG-SEG-004 §9 |
| Avisar a quien usa berigna | BRG-SEG-004 §6 |
| Analizar lo ya publicado | La misma vigilancia, sobre la última versión |
| Probar la seguridad antes de publicar | CI, *fuzzing* y pruebas con el DNIe (BRG-CAL-001 §7, BRG-MAN-001 §6) |
| Comprobar que los riesgos están resueltos antes de publicar | Revisión de BRG-SEG-004 §9 en cada versión |
| Informar a terceros de los riesgos | `sbom.cdx.json` y avisos de seguridad de GitHub, que se pueden leer de forma automática |

## 11. Medidas

| Medida | Meta |
| --- | --- |
| Componentes con versión, proveedor y licencia en la lista | 100 % |
| Versiones con su lista de componentes archivada | 100 % desde la 0.5.0 |
| Vulnerabilidades que piden análisis (BRG-SEG-004 §9) con decisión escrita al publicar | 100 % |
| Avisos con acuse de recibo en 5 días hábiles | 100 % |
| Correcciones dentro del plazo de BRG-MAN-001 §7 | 100 % |
| Participantes con la lectura de la política confirmada | 100 % |

## 12. Revisión

El titular revisa cada año, y cuando cambien las normas, los paquetes o las personas: la política y cómo se difunde, las funciones y sus competencias, el tiempo y presupuesto asignados, las medidas de §11 y los casos del periodo. El resultado se archiva con su fecha, los cambios decididos y quién los hace. Las normas piden que la declaración de conformidad se renueve antes de 18 meses.

## 13. Pendiente para aplicar este programa

- Designar las suplencias y confirmar la asesoría legal.
- Registrar la competencia y la lectura de la política de cada participante.
- Completar el análisis de licencias de §5 y completar las que faltan en la lista de componentes.
- Archivar el código fuente de pyHanko e indicar en el repositorio APT dónde está el de cada paquete.
- Revisión legal de las secciones 5 a 9.
