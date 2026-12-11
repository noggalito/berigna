# Manejo del PIN y de las credenciales

| Campo | Valor |
| --- | --- |
| Documento | BRG-SEG-002 |
| Versión | 0.2.1 |
| Estado | Borrador |
| Fecha | 2026-12-11 |
| Responsable | noggalito |

## 1. Ciclo de vida del PIN

```mermaid
stateDiagram-v2
  [*] --> NoSolicitado
  NoSolicitado --> Solicitado: el usuario confirma el resumen de la firma
  Solicitado --> EnMemoria: el usuario lo teclea en PinDialog
  EnMemoria --> Enviado: C_Login
  Enviado --> Borrado: inmediatamente después de C_Login (éxito o fallo)
  Borrado --> [*]
  Solicitado --> [*]: cancelar
```

## 2. Reglas

| Regla | Detalle |
| --- | --- |
| P-01 | El PIN se pide solo después de que el usuario vea qué va a firmar (WYSIWYS) |
| P-02 | No se guarda nunca: ni en disco, ni en GSettings, ni en el llavero, ni en el historial |
| P-03 | No se registra nunca. El registro filtra cualquier objeto `Pin` y el tipo `Pin` tiene un `__repr__` que devuelve `"Pin(***)"` |
| P-04 | Vive en un `bytearray` mutable que se sobrescribe con ceros después de `C_Login`. Se documenta la limitación de que Python y GTK (el búfer de `Gtk.PasswordEntry`) pueden dejar copias que no se pueden controlar |
| P-05 | El widget es `Gtk.PasswordEntry`, que oculta los caracteres e impide copiar |
| P-06 | Nunca se reintenta un login automáticamente. Cada intento es una acción explícita del usuario |
| P-07 | Antes de enviar el PIN se advierte al usuario si quedan pocos intentos. Con PKCS#11 se leen `CKF_USER_PIN_COUNT_LOW`, `CKF_USER_PIN_FINAL_TRY` y `CKF_USER_PIN_LOCKED`. Con el driver del DNIe v2 los intentos se consultan antes de pedir el PIN con un VERIFY sin datos (`00 20 00 81`, ISO/IEC 7816-4 §11.5.6), que no envía el PIN ni gasta un intento (SPK-01 §9); el diálogo los muestra siempre y, con 2 o menos, como advertencia. Tras un VERIFY fallido, la respuesta `63Cx` da los que quedan |
| P-08 | Si el lector tiene PIN pad, no se muestra el campo; se indica "Introduce tu PIN en el lector". Con PKCS#11: `CKF_PROTECTED_AUTHENTICATION_PATH` y `C_Login` con PIN nulo. Con el DNIe v2: `FEATURE_VERIFY_PIN_DIRECT` (PC/SC parte 10, `SCardControl`), y la tarjeta recibe el VERIFY desde el lector |
| P-09 | La sesión autenticada se cierra al terminar la operación o el lote, al cancelar, al retirar la tarjeta o al cerrar la aplicación. Con PKCS#11: `C_Logout` y `C_CloseSession`. Con el DNIe v2: `SCardDisconnect(SCARD_UNPOWER_CARD)`, porque volver a seleccionar el *applet* no anula el VERIFY (SPK-01 §8.6). Durante la sesión, la conexión PC/SC es exclusiva |
| P-10 | Se mitigan los volcados de memoria: `prctl(PR_SET_DUMPABLE, 0)` mientras dura la sesión de firma, y se valora `mlock` en el búfer del PIN. Su viabilidad desde Python se comprueba al implementar el driver en la Fase 1 (tarea de la hoja de ruta), no en SPK-01 |
| P-11 | El cambio y el desbloqueo del PIN no forman parte de la v1: se remite a los canales de RENIEC, que según su respuesta del 2026-10-28 son la plataforma Ciudadano Digital y sus agencias (ERR-111). RENIEC no dijo si un software de terceros puede cambiarlo; berigna no lo hace |

## 3. Otras credenciales

| Credencial | Almacenamiento | Nota |
| --- | --- | --- |
| Usuario y contraseña de la TSA | libsecret (Secret Service) | Nunca en GSettings. Desde el 2026-12-09 (RF-062): un elemento por dirección de la TSA (esquema `com.noggalito.Berigna.Tsa`, atributo `url`), que se busca por esa dirección, así que si cambia no se envían a otra TSA. La contraseña no se vuelve a mostrar y el campo se vacía al guardarla |
| Certificado de cliente para la TSA | Archivo PKCS#12 protegido con una contraseña guardada en libsecret, o un *token* PKCS#11 | Opcional, solo si la TSA lo exige (DP-02) |
| Contraseña de un PDF cifrado | Solo en memoria durante la operación | No se recuerda |

## 4. Pruebas asociadas

Las pruebas con un DNIe real siguen el [protocolo de pruebas con PIN](../07-calidad/protocolo-pruebas-con-pin.md).

- PR-SEG-01: se busca el PIN de prueba en los registros en nivel DEBUG tras 100 firmas; el resultado esperado es cero coincidencias.
- PR-SEG-02: el PIN no aparece en GSettings, en el historial ni en la caché.
- PR-SEG-03: con el indicador `FINAL_TRY` simulado en SoftHSM (o con un *mock*), se muestra la advertencia.
- PR-SEG-04: retirar la tarjeta durante un lote cierra la sesión y no deja archivos parciales.
- PR-SEG-05: tras cualquier firma, lote, cancelación o error, una PSO:CDS lanzada desde otro proceso sin VERIFY devuelve `6982` (la sesión quedó cerrada). Se ejecuta en HIL y con el simulador.
- PR-SEG-06: durante una sesión autenticada, otro proceso no puede conectarse a la tarjeta (conexión exclusiva).
