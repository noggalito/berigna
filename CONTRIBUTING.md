# Cómo contribuir a berigna

Gracias por tu interés. berigna firma documentos con valor legal, así que pedimos cuidado con tres cosas: la seguridad, los datos personales y las pruebas.

Al participar aceptas el [código de conducta](CODE_OF_CONDUCT.md).

## Antes de empezar

- Para un cambio grande (un formato, un *backend*, una pantalla nueva), abre primero una incidencia con la propuesta. Así evitamos trabajo que no encaje con la hoja de ruta o con la acreditación.
- Lee el [entorno de desarrollo y las convenciones](docs/08-desarrollo/entorno-y-convenciones.md), los [requisitos](docs/03-requisitos/requisitos-funcionales.md) y la [arquitectura](docs/04-arquitectura/arquitectura-general.md).
- Una vulnerabilidad no se reporta en una incidencia pública: sigue la [política de seguridad](SECURITY.md).

## Datos personales y PIN

- **Nunca subas datos personales**: ni en el código ni en las incidencias, los PR, las capturas o los registros. Eso incluye números de DNI, nombres que salen de un certificado, certificados personales y documentos firmados con un DNIe real.
- Para reproducir un fallo usa el simulador del DNIe (`tests/sim/`) o la PKI de pruebas (`spikes/spk03/spk03_pki.py`). El informe del diagnóstico de berigna (menú principal → Diagnóstico → Copiar el informe) ya enmascara los números.
- No pruebes con un PIN real sin seguir antes el [protocolo de pruebas con PIN](docs/07-calidad/protocolo-pruebas-con-pin.md). Unos pocos intentos fallidos bloquean el DNIe.

## Flujo de trabajo

1. Crea una rama desde `main`: `feat/…`, `fix/…` o `docs/…`.
2. Haz commits según [Conventional Commits](https://www.conventionalcommits.org/es/v1.0.0/), firmados con el DCO (`git commit -s`, ver abajo).
3. Antes de abrir el PR, ejecuta `scripts/verificar.sh`: ruff, mypy estricto, la documentación y pytest, con una cobertura mínima del 80 %. Como *hook* de `pre-push`, para no olvidarlo: `git config core.hooksPath scripts/hooks` (una vez por clon).
4. Abre el PR contra `main` y completa la plantilla. La CI debe quedar en verde.

Los cambios en `core/token`, `core/formats`, `core/trust` o que afecten a la seguridad necesitan una revisión adicional.

## Personas mantenedoras

| Persona | Rol en GitHub | Qué hace |
| --- | --- | --- |
| noggalito (`calu777`) | Administración | Aprueba y fusiona todos los PR, publica las versiones y custodia las claves (plan de mantenimiento, §10) |
| José Miguel Amaya (`joseamaya`) | Triaje | Clasifica, etiqueta y asigna incidencias y PR, revisa PR y contribuye desde su *fork*; no fusiona ni publica |

Las personas mantenedoras siguen además el [programa de código abierto](docs/11-mantenimiento/programa-de-codigo-abierto.md) y el [procedimiento de vulnerabilidades](docs/05-seguridad/procedimiento-de-vulnerabilidades.md).

Todo cambio entra en `main` con la aprobación del titular. El rol de triaje puede ampliarse más adelante; cada cambio de rol se anota aquí.

## Textos y traducciones

El texto fuente de la interfaz está en inglés, dentro de `_()`. Toda cadena nueva llega en el mismo PR con:

- su traducción en `po/es_PE.po`;
- su entrada en `po/quz.po`, traducida con el [glosario quechua](docs/06-ux/glosario-quechua.md) o marcada como pendiente.

Una entrada pendiente bloquea la publicación de una versión. Detalle en las convenciones, §3.

Si hablas quechua sureño y quieres revisar la traducción, que todavía no está revisada por hablantes, no hace falta programar: sigue la [guía de revisión del quechua](docs/06-ux/guia-revision-quechua.md).

## Certificado de origen (DCO) y licencia

Cada commit lleva una línea `Signed-off-by: Nombre <correo>`, que añade `git commit -s`. Con ella certificas lo que dice el [Developer Certificate of Origin 1.1](https://developercertificate.org/): que tienes derecho a enviar el cambio bajo la licencia del proyecto.

Tus contribuciones se publican bajo la misma licencia que el resto de berigna: GPL-3.0-or-later ([`LICENSE`](LICENSE)) con el permiso adicional para tiendas de aplicaciones ([`LICENSE-EXCEPTION.md`](LICENSE-EXCEPTION.md), ADR-0021). Conservas los derechos de autor sobre tu código.

Si tu cambio añade una dependencia, o código o archivos de terceros, indica en el PR su origen, su versión y su licencia ([programa de código abierto](docs/11-mantenimiento/programa-de-codigo-abierto.md) §4).
