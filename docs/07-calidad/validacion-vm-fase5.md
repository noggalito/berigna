# Validación en VMs del criterio de salida de la Fase 5

| Campo | Valor |
| --- | --- |
| Documento | BRG-CAL-007 |
| Versión | 0.4.2 |
| Estado | Borrador |
| Fecha | 2026-12-26 |
| Responsable | noggalito |

## 1. Propósito

Criterio de salida de la Fase 5 (hoja de ruta, BRG-VIS): instalar berigna **desde el repositorio APT publicado**, en máquinas limpias, y repetir allí las pruebas de salida —arranque e integración de escritorio, las dos acciones de la extensión de Nautilus (con un archivo, con varios y con una carpeta) y la firma y verificación con el DNIe real—, además del paso de `piuparts` con los tres paquetes (BRG-DSP-001 §8). Complementa BRG-CAL-006 (validación externa de la Fase 4) y BRG-DSP-001 (empaquetado).

## 2. Entornos

- VMs en KVM (qemu) sobre la estación de trabajo: Debian 13 "trixie" netinst con GNOME (usuario sin `sudo`, con contraseña de root) y Ubuntu 26.04.1 con GNOME.
- Lector Alcor Micro AU9540 (058f:9540), velocidad completa (12 M). Debian 13 y la primera pasada de Ubuntu lo recibieron por passthrough USB del hipervisor; la repetición de Ubuntu del 2026-12-09, por redirección USB de SPICE (§4).
- DNIe v2 real; los envíos de PIN siguen BRG-CAL-002.
- Versiones probadas, desde el repositorio (DP-24): 0.3.1-1, publicada el 2026-11-09, en Debian 13 y Ubuntu; y 0.4.0-1, el 2026-12-12, en Ubuntu (§4 y §5.2).

## 3. Debian 13 (criterio cumplido, 2026-11-09)

- Instalación con los cuatro comandos del README, ejecutados como root (`su -`) por la ausencia de `sudo`; huella de la clave comprobada (`A99859F6…`).
- Diagnóstico de berigna en verde de punta a punta: pcscd activo, lector Alcor conectado, DNIe presente, certificado de firma vigente, y confianza y revocación comprobadas en línea (la TSL de INDECOPI descargó y validó en la instalación nueva).
- Extensión de Nautilus: las cuatro comprobaciones pasan (archivo, varios, carpeta, verificar).
- Firma de documentos en PAdES, XAdES y CAdES con el DNIe real, verificación TOTAL-PASSED en berigna y "Resultado válido" en el validador Firma Perú; lotes mixtos con un solo PIN.
- `piuparts -d trixie` con los tres paquetes del release v0.3.1: PASS: All tests (instalación y purga en el chroot prístino), con el único WARN conocido de `python3-reportlab` (enlaces rotos a las DejaVu Condensed, vicio del paquete de Debian, BRG-DSP-001 §8).

El criterio de salida de la Fase 5 queda cumplido en Debian 13, la plataforma objetivo de la v1.

## 4. Ubuntu 26.04.1 (cumplido el 2026-12-09)

- Instalación correcta de la 0.3.1-1 desde el repositorio, con `gir1.2-nautilus-4.1` (Nautilus 50): el arreglo de la API 4.1 publicado en la 0.3.1 funciona.
- La interfaz arranca, el menú contextual de Nautilus funciona, y en una primera pasada se firmaron documentos con el DNIe real (PAdES, XAdES, CAdES y lote mixto), verificados TOTAL-PASSED en berigna y "Resultado válido" en Firma Perú.
- Pendiente original (2026-11-09): repetir la firma con el lector en la VM limpia. El passthrough USB de QEMU deja el dispositivo a medias (véase §5.3): en varias pasadas el kernel del guest lo enumera pero no lo configura (`bConfigurationValue` vacío en sysfs) y pcscd no lo ve. Una pasada en frío funcionó; es intermitente. Queda para la Fase 6, con la redirección USB de SPICE como candidata.
- **Repetición del 2026-12-09, cumplida:**
  - Se partió de una VM limpia, el snapshot anterior a la instalación de berigna.
  - El lector llegó a la VM por redirección USB de SPICE, sin `hostdev`, con el controlador `qemu-xhci` y el `pcscd` de la estación detenido (§5.3).
  - Se instaló la 0.3.1-1 desde el repositorio con los comandos del README.
  - Diagnóstico: en verde pcscd, lector, DNIe, certificado de firma, y confianza y revocación en línea. El único aviso es el esperado: no hay TSA configurada (DP-02).
  - Se firmó con el DNIe real y el PIN, y las firmas salieron válidas en Firma Perú.
  - Las acciones de Nautilus funcionaron.
  - Tras apagar y encender la VM, y volver a redirigir el lector, este quedó configurado y visible en PC/SC sin pasos manuales.
  - Una incidencia de instalación (§5.5) se resolvió reconectando el lector.
- **Repetición del 2026-12-12, con la 0.4.0-1** (los puntos que quedaban frente a Debian 13: tarjeta simulada, arrastrar y soltar e instancia única):
  - Se partió de la VM sin berigna y se instaló la 0.4.0-1 desde el repositorio con los comandos del README; la huella de la clave coincide (`A99859F6…`). Sin lector conectado.
  - Tarjeta simulada: la suite de la etiqueta `v0.4.0` contra el paquete instalado, como `scripts/probar-paquete-instalado.sh` (berigna importado desde `/usr/lib/python3/dist-packages`, pyHanko 0.25.1, Xvfb): 830 pruebas pasan y 5 se omiten (HIL). Incluye la firma y la verificación con la tarjeta simulada, el arrastrar y soltar (RF-072) y la apertura como argumento (RF-073).
  - Instancia única (RF-073) en la sesión GNOME real (Wayland): con berigna abierto con un PDF, `berigna otro.pdf` terminó con salida 0 en 0,7 s, quedó un solo proceso y la ventana abierta pasó a mostrar el segundo PDF.
  - Diagnóstico abierto desde el escritorio: pcscd en verde y el lector en rojo, como corresponde sin lector. Abierto desde una sesión SSH, pcscd salía como «no activo» (§5.2).
  - Arrastrar y soltar (RF-072) en la sesión real: un PDF arrastrado desde Archivos a la ventana se abrió.

### 4.1 Pruebas manuales de la 0.5.0 (2026-12-25)

El titular hizo las dos pruebas manuales previas a etiquetar la 0.5.0, con esa versión, e informó que ambas salieron bien. No quedaron capturas ni registros.

- Acceso denegado por pcscd (ERR-109, [#144](https://github.com/noggalito/berigna/issues/144)), con berigna abierto desde una sesión SSH en la VM de Ubuntu 26.04.
- «Añadidos por ti» (RF-061), en Preferencias → Confianza, con un archivo `.cer` real en GNOME. Falta registrar en qué sistema se hizo.

## 5. Hallazgos del entorno de VM (no son defectos de berigna)

### 5.1 Carrera de `postinst` en Ubuntu

Al instalar, el `postinst` de `libccid` intenta arrancar `pcscd.socket` **antes** de que el paquete `pcscd` cree el usuario `pcscd` (`Failed to resolve user 'pcscd'`). Es transitorio: segundos después el `postinst` de `pcscd` levanta el socket sin problema. En Debian 13 no ocurre (el `postinst` de `libccid` no toca pcscd). Reportable upstream como defecto del empaquetado de Ubuntu.

### 5.2 pcscd según la distribución

Ubuntu 26.04 trae pcscd 2.4.1 corriendo como usuario `pcscd`, con autorización polkit (`access_pcsc`) y una regla udev que da el grupo `pcscd` a los lectores CCID (`92-libccid.rules`); Debian 13 trae pcscd 2.3.3 como root, sin polkit ni regla de grupo. En sesiones gráficas ambas funcionan; la polkit de Ubuntu solo afecta a clientes fuera de la sesión activa. El 2026-12-12, un berigna abierto desde una sesión SSH recibió `SCARD_W_SECURITY_VIOLATION` (0x8010006A; el diario de pcscd dice `is NOT authorized for action: access_pcsc`), y el Diagnóstico lo mostró como «El servicio no está activo. Instálalo y actívalo», que es falso: el mismo berigna abierto desde el escritorio da pcscd en verde. El mensaje se corrigió en [#139](https://github.com/noggalito/berigna/issues/139): el Diagnóstico y la barra de estado distinguen el acceso denegado del servicio inactivo, y el informe incluye el código de PC/SC. El Diagnóstico de berigna es el lugar natural para detectar el socket fallido y sugerir `systemctl reset-failed pcscd.socket`.

Comprobación del arreglo, el 2026-12-12, en la misma VM vuelta a un snapshot sin berigna: berigna 0.4.0-1 instalado desde el repositorio (pcscd 2.4.1-1, python3-pyhanko 0.25.1-1) y encima los `.deb` de `main` compilados por la CI tras el #142 (`a9e774f`). No se registraron la versión que mostraba `dpkg -l berigna` ni el comando de instalación; los textos nuevos de la interfaz, que solo existen desde el #142, confirman que se probó el código de `main`.

- Abierto desde una sesión SSH, sobre la pantalla del escritorio: la barra de estado dice «El servicio de tarjetas inteligentes no permite el acceso desde esta sesión», y el paso del Diagnóstico, «El servicio está activo, pero no permite el acceso desde esta sesión. Abre berigna desde el escritorio, no desde una sesión remota ni desde una terminal SSH. (PC/SC 0x8010006a)». El código llega completo al informe copiable. El diario de pcscd registra el rechazo (`is NOT authorized for action: access_pcsc`).
- Cerrado y abierto desde el menú de aplicaciones del escritorio: la barra de estado dice «Conecta un lector de tarjetas», el estado que corresponde a una VM sin lector, de modo que pcscd sí atiende a berigna.
- Lanzado como servicio del usuario (`systemd-run --user`), que polkit asocia a la sesión gráfica, el paso del Diagnóstico sale en verde («El servicio está activo») y el diario de pcscd no registra ningún rechazo.

### 5.3 Passthrough USB de QEMU

Con hostdev en caliente, el lector queda a medias en el guest (nodo en usbfs sin entrada en sysfs). Con el controlador xHCI emulado, el dispositivo de 12 M se enumera de forma intermitente; con EHCI+UHCI se enumera por UHCI, pero QEMU no completa la configuración del dispositivo (el descriptor dice `bConfigurationValue=1` y sysfs lo deja vacío, por lo que pcscd lo ignora). Una pasada en frío funcionó. La redirección USB de SPICE lo resolvió el 2026-12-09 (§4), con dos condiciones. Primera: el `pcscd` de la estación debe estar detenido (`sudo systemctl stop pcscd.socket pcscd.service`), porque retiene el lector por libusb y SPICE responde "Device is in use by another application". Es probable que eso mismo explique parte de los fallos del passthrough. Segunda: SPICE suelta el lector al desconectarlo físicamente o al apagar la VM, y hay que volver a redirigirlo ("Generic EMV Smartcard Reader [058f:9540]", que es el `iProduct` del lector). Al terminar se devuelve el lector a la estación con `sudo systemctl start pcscd.socket`. Ninguno de estos síntomas existe en hardware real: el mismo lector firma a diario en la estación de trabajo.

### 5.4 Supuestos de la instalación documentada

Dos supuestos del README cayeron en las VMs limpias y quedan documentados allí: `curl` no viene en Ubuntu (y tampoco siempre en un netinst de Debian), y un usuario de Debian con contraseña de root no tiene `sudo` (los comandos se ejecutan igual desde `su -`).

### 5.5 Lector conectado durante la instalación en Ubuntu

En Ubuntu 26.04, pcscd corre como el usuario `pcscd`, y el acceso al lector lo da la regla udev `92-libccid.rules`, que solo se aplica al conectar el dispositivo. Si el lector ya estaba conectado cuando se instaló `libccid`, su nodo queda como `root:root` y pcscd registra `LIBUSB_ERROR_ACCESS`: berigna pide conectar un lector que sí está conectado. Se resuelve desconectando y reconectando el lector. Puede pasarle a cualquier usuario de Ubuntu, no solo en una VM ([#100](https://github.com/noggalito/berigna/issues/100)). El README lo advierte en la instalación, y el Diagnóstico, cuando el núcleo ve un lector USB (clase de interfaz 0x0b) que PC/SC no ve, pide desconectarlo y volver a conectarlo.

### 5.6 Portapapeles entre la VM y la estación

El informe del Diagnóstico, copiado en la VM y pegado en la estación a través del portapapeles de SPICE, llegó convertido a Latin-1: las tildes como `�` y los símbolos ✓ y → como `\u2713` y `\u2192`. La VM usa `es_ES.UTF-8`. La conversión ocurre porque quien pega pide `text/plain` sin juego de caracteres, y GTK convierte el texto a Latin-1. Se corrigió ofreciendo el informe solo en UTF-8, como `text/plain;charset=utf-8` y como `text/plain` con los mismos bytes ([#101](https://github.com/noggalito/berigna/issues/101)).

Repetición del 2026-12-12 con la 0.4.0-1: dentro de la VM el informe se pega bien (guardado desde el Editor de texto, es UTF-8 válido con las tildes, ✓, ✗ y →), pero al pegarlo en la estación llega igual de dañado que antes. La prueba de control lo explica: un texto escrito en el Editor de texto de la VM (`á ✓ →`) también llega dañado a la estación. El daño ocurre en el portapapeles de SPICE (`spice-vdagent` 0.23 en la VM, que corre como cliente X11 sobre XWayland, y `remote-viewer` en la estación), no en berigna; el arreglo del #101 hace lo que le toca y el issue sigue cerrado. Para enviar el informe desde una VM, conviene guardarlo en un archivo o pegarlo dentro de la propia VM.

## 6. Conclusión

El incremento 6 queda cerrado con la Fase 5 (2026-11-09). El criterio de salida se cumple en Debian 13; Ubuntu 26.04 quedó con evidencia parcial y con el pendiente del lector en VM para la Fase 6, que se cumplió el 2026-12-09 con la redirección USB de SPICE (§4). La tarjeta simulada, el arrastrar y soltar y la instancia única se completaron el 2026-12-12 con la 0.4.0 (§4), y el pegado por SPICE resultó un límite del entorno (§5.6). Los hallazgos de §5 alimentan las mejoras de instalación y del Diagnóstico previstas para la v1.0.
