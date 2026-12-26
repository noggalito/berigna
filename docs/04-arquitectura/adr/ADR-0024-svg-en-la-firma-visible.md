# ADR-0024: SVG como imagen de la firma visible, con librsvg

- Estado: Aceptado
- Fecha: 2026-12-26
- Origen: Decisión del titular (2026-12-26) de aceptar SVG además de PNG y JPEG; complementa [ADR-0018](ADR-0018-apariencia-de-la-firma-visible.md)

## Contexto

La rúbrica y el logotipo de la firma visible se cargan en Preferencias como PNG o JPEG (RF-012). Muchos logotipos existen solo en SVG, y convertirlos exige otro programa. Pillow, que lee los otros dos formatos, no dibuja SVG.

Un SVG es un documento XML que puede enlazar otros archivos, declarar entidades, llevar programas y pedir filtros muy costosos. Quien lo elige puede haberlo recibido de otra persona.

## Decisión

1. **librsvg dibuja el SVG**, con la dependencia nueva `gir1.2-rsvg-2.0`. La biblioteca ya está en todo equipo con berigna, porque GTK la usa para sus iconos; el paquete solo añade el enlace con Python. Debian y Ubuntu la actualizan.
2. **Se dibuja una vez, al elegirlo**, con 1200 píxeles en su lado mayor y fondo transparente, y se guarda como PNG. El SVG original no se conserva ni llega al PDF: la firma, la vista previa y los archivos guardados no cambian.
3. **El contenido decide el formato**, no el nombre del archivo. Se acepta el SVG sin comprimir; un `.svgz` se rechaza.
4. **Límites**: 1 MiB por archivo y 5 segundos de dibujo. librsvg no ejecuta programas y, como no se le da una dirección de base, no abre otros archivos ni la red; añade sus propios topes de anidamiento, entidades y memoria. Un SVG sin tamaño, o del que no se dibuja nada, se rechaza.

El código está en `berigna.core.svg`. No depende de GTK, así que respeta la independencia entre el núcleo y la interfaz (RNF-MAN-01).

## Alternativas consideradas

- **svglib o CairoSVG.** Se descartan: añaden otro lector de SVG al equipo, en lugar de usar el que ya está.
- **Incrustar el SVG como vector en el PDF.** Se descarta: habría que convertir también sus fuentes y filtros, y a 1200 píxeles la imagen supera los 300 ppp en un recuadro de hasta 10 cm.
- **Seguir solo con PNG y JPEG.** Se descarta por decisión del titular.

## Consecuencias

- El texto de un SVG se dibuja con las fuentes instaladas y puede verse distinto que en el programa de origen. Conviene convertirlo antes en trazos; el resultado se ve en la vista previa antes de firmar.
- El límite de tiempo se comprueba entre un paso del dibujo y el siguiente. Un solo filtro preparado para ser lento puede pasarse: en la prueba, 28 segundos con la ventana sin responder. Se acepta, porque la imagen la elige la propia persona, el tamaño del dibujo acota la demora y no afecta a ninguna firma.
- En otros sistemas (versión 1.1), librsvg tendrá que ir con el programa o el SVG no se ofrecerá.
