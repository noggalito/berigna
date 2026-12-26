# Procedimiento de vulnerabilidades

| Campo | Valor |
| --- | --- |
| Documento | BRG-SEG-004 |
| Versión | 0.1.0 |
| Estado | Borrador |
| Fecha | 2026-12-26 |
| Responsable | noggalito |

## 1. Propósito y alcance

Describir qué se hace desde que se conoce una posible vulnerabilidad hasta después de publicar su corrección. Se aplica a los paquetes del programa de código abierto (BRG-MAN-002 §1), la haya encontrado alguien de fuera, el propio proyecto o la vigilancia automática. Los fallos del sitio web se reciben por el mismo canal, pero se corrigen en su propio repositorio.

El documento sigue las etapas de ISO/IEC 29147:2018 (divulgación) e ISO/IEC 30111:2019 (tratamiento). **No se afirma que las cumpla**: falta contrastarlo con el texto completo de las dos.

Una vulnerabilidad es un fallo que permite a alguien perjudicar la confidencialidad, la integridad o la disponibilidad de lo que protege el modelo de amenazas (BRG-SEG-001). Un fallo sin consecuencias de seguridad se trata como cualquier incidencia.

## 2. Quién hace qué

| Etapa | Responsable |
| --- | --- |
| Recibir, acusar recibo y registrar | Responsable de seguridad |
| Verificar y valorar la gravedad | Responsable de seguridad |
| Preparar la corrección | Quien designe el responsable de seguridad |
| Revisar, publicar la versión y el aviso | Titular del proyecto |
| Consulta legal | Titular, con la asesoría externa |

Las personas y sus suplencias están en BRG-MAN-002 §3.

## 3. Preparación y recepción

Hay dos canales: el aviso privado de GitHub, que es el preferido, y `berigna@noggalito.com` ([SECURITY](../../SECURITY.md)). Los dos se revisan al menos dos veces por semana.

1. Se acusa recibo en 5 días hábiles, en el idioma de quien avisa si es español, quechua o inglés.
2. Un aviso que llega por correo se registra como borrador de aviso de seguridad en GitHub, que es privado. Así todos los casos quedan en un solo lugar.
3. Si alguien publicó el fallo en una incidencia, no se comenta ahí ningún detalle: se le pide seguir por el canal privado y se trata como divulgado (§7).
4. Si el mensaje trae un PIN, un certificado personal o un documento real, no se copia ni se reenvía: se borra, se avisa a quien lo envió y se le pide una prueba con la PKI de pruebas o el simulador.

Un aviso no se descarta por estar incompleto o venir de una persona anónima; se piden los datos que faltan. Se cierra sin respuesta solo si es publicidad o si no se puede reproducir y quien avisó no contesta en 30 días.

## 4. Verificación

1. Se reproduce el fallo en la última versión publicada, con la PKI de pruebas o el simulador. Una prueba con un DNIe real sigue el protocolo BRG-CAL-002.
2. Se averigua qué versiones afecta y si el origen está en berigna, en un componente o en ambos.
3. Se busca el mismo error en otras partes del código.
4. Se valora la gravedad con la tabla de BRG-MAN-001 §7 y, para el aviso, con CVSS. Si las dos no coinciden, el plazo lo decide la más alta.
5. Se comunica el resultado a quien avisó, con el motivo: se acepta, no es una vulnerabilidad, ya se conocía o corresponde a otro proyecto. Si no está de acuerdo, se revisa una vez más con lo que aporte.

La primera valoración se da en 15 días hábiles. Si hay señales de que el fallo se está aprovechando, se pasa de inmediato a la corrección y se trata como crítico.

## 5. Corrección

Los plazos son los de BRG-MAN-001 §7 y cuentan desde que se confirma el fallo.

1. Se elige la solución y, si tarda, una medida temporal que se pueda comunicar, como desactivar una opción.
2. Una vulnerabilidad de gravedad crítica o alta, o media sin medida temporal, se corrige en privado: en la bifurcación privada temporal que ofrece el borrador del aviso en GitHub. Ahí no corre la CI, así que `scripts/verificar.sh` se pasa en el equipo de quien corrige.
3. Las demás se pueden corregir en un PR normal. El texto del PR y de los *commits* describe el cambio, no cómo aprovechar el fallo.
4. Cada corrección trae una prueba que falla antes y pasa después. Si la prueba enseña a aprovechar el fallo, se añade al publicar.
5. Quien avisó puede probar la corrección antes de que salga, si quiere.
6. La corrección se lleva a las versiones con soporte (BRG-MAN-001 §3).

## 6. Publicación

La versión se publica según BRG-DES-003. El aviso de seguridad sale el mismo día, después de comprobar que el repositorio APT ya ofrece la versión corregida, para que nadie conozca el fallo sin poder actualizar.

Lleva aviso toda vulnerabilidad corregida que afecte a una versión publicada, también las que encuentra el propio proyecto. Un endurecimiento que no corrige una forma de ataque conocida va solo en el CHANGELOG.

El aviso se publica en GitHub, en español, y se difunde en el CHANGELOG y en las notas de la versión. Si la gravedad es crítica o alta, también en el sitio y en el boletín, con la aprobación del titular. Se pide un CVE por GitHub si la gravedad es media o mayor, o si quien avisó lo solicita.

### 6.1 Modelo de aviso

```text
Título: qué puede pasar, en una frase
Paquete, versiones afectadas y versión corregida
Gravedad (CVSS), CWE y CVE si lo hay

Qué pasa: qué puede hacer quien ataca, en qué condiciones y a quién afecta.
Qué no afecta: DNIe, PIN, firmas hechas o resultados de verificación.
Solución: versión que lo corrige y cómo actualizar.
Mientras no se actualice: medida temporal, o «ninguna».
Qué más hacer: por ejemplo, cambiar una contraseña o volver a verificar un documento.
Explotación conocida: sí o no, a la fecha del aviso.
Crédito: quien avisó, si acepta, o «lo encontró el propio proyecto».
Fechas: aviso recibido, corrección y publicación.
```

El aviso no incluye el modo de aprovechar el fallo. Si después se corrige o se amplía, se anota la fecha y qué cambió.

## 7. Comunicación y confidencialidad

- Quien avisó recibe noticias en cada cambio de etapa y, como mínimo, cada 30 días hasta el cierre.
- La fecha de publicación se acuerda con esa persona. El plazo por defecto es de 90 días desde el aviso, y se puede acortar si la corrección está lista o alargar de común acuerdo.
- Si el fallo se hace público antes, o hay señales de que se está aprovechando, se publica cuanto antes un aviso con la medida temporal, aunque la corrección no esté lista.
- Se reconoce en el aviso a quien lo encontró, con el nombre que elija, solo si acepta. El proyecto no ofrece recompensas económicas.
- Hasta la publicación, solo conocen el caso las personas que trabajan en él. No se menciona en incidencias, PR, *commits*, ramas públicas ni mensajes del boletín.
- Los datos de quien avisa se usan solo para el caso. Los borradores de aviso y los mensajes no salen de GitHub y del buzón.

El correo no se cifra de extremo a extremo; quien necesite más reserva puede usar el canal de GitHub.

## 8. Coordinación con terceros

Si el origen está en otro proyecto, se le avisa en privado por el canal que publique, con una prueba y sin datos personales, antes de hacer público nada. Se acuerda con ese proyecto la fecha y se respeta la suya si es razonable. Se avisa siempre, aunque berigna no esté afectado o ya lo haya evitado por su cuenta.

| Origen | A quién se avisa |
| --- | --- |
| pyHanko u otra biblioteca | Su canal privado de seguridad |
| Un paquete de Debian o Ubuntu | El proyecto de origen y el equipo de seguridad de la distribución |
| DNIe, certificados o servicios de RENIEC | RENIEC |
| Lista de confianza o acreditación | INDECOPI |
| Una TSA | La propia TSA |

Si afecta a varios proyectos, o alguno no responde en 45 días, se puede pedir la mediación de un coordinador, como el CERT/CC. Los contactos concretos están en la documentación interna.

## 9. Vulnerabilidades de los componentes

La vigilancia semanal compara los componentes con las bases de datos públicas (BRG-MAN-001 §5). Se analiza a mano una vulnerabilidad si cumple al menos una condición:

1. Afecta a un componente que no viene de Debian (hoy, pyHanko).
2. Debian ya publicó la corrección para la versión estable y el paquete instalado no la tiene.
3. Figura en la lista de vulnerabilidades explotadas de CISA (KEV).
4. Está en un componente que lee archivos ajenos (Pillow, librsvg, Poppler, OpenJPEG, libxml2, expat, Python) y Debian todavía no la clasificó.

En las demás se sigue el criterio de Debian, cuyas correcciones llegan al equipo sin una versión nueva de berigna.

Cada análisis anota el componente, la vulnerabilidad, su puntuación pública si existe, el riesgo para berigna y el resultado:

| Resultado | Significado |
| --- | --- |
| No alcanzable | berigna no usa la función afectada |
| Se acepta | Alcanzable, con impacto bajo; se espera la corrección de Debian |
| Se corrige | Hace falta un cambio en berigna; sigue desde §5 |

El registro se lleva en la documentación interna y se repasa antes de cada versión. No se publica una versión si queda sin decidir una vulnerabilidad que pide análisis.

Quien quiera saber si una vulnerabilidad de un componente afecta a berigna puede preguntarlo por los canales de §3.

## 10. Después de publicar

1. Se atienden los problemas que cause la corrección y, si no era completa, se reabre el caso.
2. Se revisa por qué no se detectó antes y qué lo habría evitado: una prueba, un objetivo de *fuzzing* o un cambio en el modelo de amenazas.
3. Se cierra el caso con sus fechas y se comparan con los plazos.

En la revisión anual (BRG-MAN-002 §12) se repasan los casos del año, los plazos cumplidos y este procedimiento.

## 11. Pendiente para aplicar este procedimiento

- Designar la suplencia para recibir y clasificar los avisos.
- Contrastarlo con el texto completo de ISO/IEC 29147 e ISO/IEC 30111.
- Publicar en `SECURITY.md` el compromiso con quien investiga de buena fe, después de su revisión legal.
