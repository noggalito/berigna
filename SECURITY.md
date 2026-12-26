# Política de seguridad

berigna firma documentos con valor legal. Tomamos en serio cualquier fallo que pueda afectar a la clave privada, al PIN, a la integridad de los documentos o al resultado de una verificación.

## Versiones con soporte

El proyecto está en desarrollo y la versión 1.0 aún no se ha publicado. Hay versiones públicas desde la 0.3.0 (2026-11-08); la última está en [Releases](https://github.com/noggalito/berigna/releases). Mientras el proyecto siga en desarrollo, reciben correcciones de seguridad la última versión menor y, durante 3 meses, la anterior ([plan de mantenimiento](docs/11-mantenimiento/plan-de-mantenimiento.md) §3 y §7).

## Cómo reportar una vulnerabilidad

- **No abras una incidencia pública.** Usa el aviso privado de GitHub (pestaña *Security* → *Report a vulnerability*) o escribe a `berigna@noggalito.com` con una descripción, los pasos para reproducirla y el impacto que estimas.
- Si la prueba requiere un DNIe, **no envíes nunca un PIN, certificados personales ni documentos firmados con datos reales.** Usa la PKI de pruebas del repositorio (`spikes/spk03/spk03_pki.py`) o el simulador (`tests/sim/`).
- Acusaremos recibo en un plazo de 5 días hábiles y acordaremos contigo una fecha de divulgación coordinada (90 días por defecto).
- Te daremos una primera valoración en 15 días hábiles y noticias al menos cada 30 días hasta el cierre. Si quieres, reconoceremos tu hallazgo en el aviso.

El [procedimiento de vulnerabilidades](docs/05-seguridad/procedimiento-de-vulnerabilidades.md) describe todo el proceso. También puedes preguntar por los mismos canales si una vulnerabilidad conocida de un componente afecta a berigna.

## Alcance

Entran en el alcance, entre otros: exposición o persistencia del PIN; firmas hechas sin el consentimiento del titular o sobre contenido distinto del mostrado; sesiones de la tarjeta que quedan autenticadas; envío al chip de instrucciones no permitidas; validaciones que aceptan firmas manipuladas; y fallos de integridad de los paquetes distribuidos.

El modelo de amenazas está en [`docs/05-seguridad/modelo-de-amenazas.md`](docs/05-seguridad/modelo-de-amenazas.md).
