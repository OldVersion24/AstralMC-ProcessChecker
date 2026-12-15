# AstralMC Process Checker (AstralChecks)

Comprobador oficial del servidor **AstralMC** (`astralmc.cc`) para revisar tu PC **antes de una SS (screenshare)**.

⬇️ **Descarga:** [AstralChecks.exe](https://github.com/OldVersion24/AstralMC-ProcessChecker/releases/latest/download/AstralChecks.exe)
📜 **Reglas:** [Bypass Attempt (servicios obligatorios)](https://astralmc-1.gitbook.io/astralmc/astral-rules/bypass-attempt) · [Cómo activar los servicios](https://astralmc-1.gitbook.io/astralmc/astral-rules/servicios-windows) · [Modified](https://astralmc-1.gitbook.io/astralmc/astral-rules/modified)

## Para qué sirve

Para hacer una SS necesitamos que ciertos **servicios de Windows** estén activos. Si están apagados, la SS no se puede hacer y se sanciona. Con este programa lo compruebas tú mismo en un minuto, antes de que te llamen.

Úsalo sobre todo si:

- Tu Windows es **modificado** (Atlas, ReviOS, Tiny11, "optimizados", debloaters…).
- Usaste programas de "optimización" o "más FPS" que apagan servicios.
- Tu PC es nueva o te la armó otra persona y no sabes cómo viene.
- Solo quieres asegurarte de que todo está bien.

**Los 9 servicios obligatorios** (deben salir en verde):

| Servicio | Qué es |
|---|---|
| `bam` | Background Activity Moderator |
| `PcaSvc` | Asistente de compatibilidad de programas |
| `SysMain` | SysMain (antes Superfetch) |
| `BFE` | Motor de filtrado base (lo usa el firewall) |
| `DiagTrack` | Experiencias del usuario y telemetría |
| `DPS` | Servicio de directivas de diagnóstico |
| `DcomLaunch` | Iniciador de procesos de servidor DCOM |
| `EventLog` | Registro de eventos de Windows |
| `PlugPlay` | Plug and Play |

Son servicios que Windows trae **activos de fábrica**. Tenerlos encendidos no baja tus FPS de forma apreciable.

## Uso

1. Descarga `AstralChecks.exe` (solo desde este repositorio).
2. Ábrelo y acepta el aviso de **administrador** (hace falta para poder leer los servicios, el Prefetch y los registros de Windows).
3. Espera 1–3 minutos. Al terminar se abre un **informe** en tu navegador.
4. Mira la sección **Servicios**: todo debe estar en **verde (OK)**.
5. Si algo sale en **rojo**, cada punto trae el comando para arreglarlo con un botón **Copiar**. Pégalo en CMD como administrador.
6. Si tienes dudas, no sabes arreglar algo o te sale *error 1058* (servicio deshabilitado), abre un ticket **antes** de la SS y adjunta el informe (`AstralChecks_….html`): el SS Team te ayuda a revisarlo o a arreglarlo.
7. **Reinicia el PC y vuelve a ejecutar AstralChecks** hasta que todo lo rojo salga en verde.

> ⚠️ **Obligatorio: reiniciar después de arreglar.**
> Si arreglaste algo en rojo, ya sea tú con los comandos del informe o el SS Team por ti, **tienes que reiniciar el PC y volver a escanearte** para comprobar que todo quedó encendido. Hazlo **antes** de abrir Minecraft.
> Encender o reiniciar un servicio en la misma sesión (con el juego abierto, a mitad de la SS o sin reiniciar el PC) **puede ser motivo de sanción**. Arreglar a última hora no sirve: arregla, reinicia y escanéate de nuevo.

> Windows SmartScreen o el antivirus pueden avisar porque el `.exe` no está firmado y pide administrador. Pulsa "Más información" → "Ejecutar de todas formas", o compílalo tú mismo desde el código (ver abajo).

## Qué revisa

| Sección | Qué mira |
|---|---|
| **Servicios** | Que los 9 servicios estén en ejecución, con su tipo de inicio correcto, su DLL original de Windows y que no hayan sido descargados. Firma de Microsoft de `sysmain.dll` y `fileinfo.sys`. |
| Registro | Prefetch activado, registros de PowerShell y de eventos activos, CMD/regedit/Administrador de tareas no bloqueados, BAM, exclusiones de Defender. |
| Carpetas y permisos | Prefetch, Temp, Recientes, jumplists, logs de eventos y `.minecraft`: que existan, no estén vacíos ni bloqueados con permisos «Denegar». |
| Journaling (USN) | Que el journal de NTFS exista y no se haya borrado/recreado. |
| PowerShell y launcher | Historial de PowerShell y `javalauncher.log` intactos. |
| Hora del sistema | Reloj sincronizado y sin cambios de hora sospechosos; logs de eventos no borrados. |
| Sistema (v1.0) | Secure Boot, modo de pruebas de drivers, máquina virtual, ShimCache/Amcache y carpeta `mods`. |
| Red y navegadores | Archivo `hosts`, firewall, proxy y políticas/extensiones que bloqueen páginas o descargas. |

Lo más importante es la sección **Servicios**. Los demás puntos te avisan de cosas que pueden dificultar la SS; un aviso en amarillo **no** es una sanción por sí solo.

## Qué NO hace

- **No modifica nada**: solo lee. Los comandos de "Cómo arreglarlo" los ejecutas tú.
- **No envía nada a internet**: el informe se guarda en tu PC, junto al `.exe`. La única conexión es una consulta de hora a un servidor NTP público (`time.windows.com`) para comparar tu reloj.
- No instala nada ni se queda abierto.

**ID de máquina cifrado (v1.0):** el informe incluye un bloque visible, «ID de informe» (`AST1-…`), con un identificador cifrado de tu PC (derivado de la BIOS, la placa, el disco y el `MachineGuid`). Solo el staff de AstralMC puede leerlo con su herramienta. No contiene tu nombre ni ninguna otra identidad, y sigue sin enviarse a ningún sitio: el informe se queda en tu PC.

**Privacidad:** el informe incluye el nombre de tu PC, rutas de archivos (por ejemplo, lo que borraste a la papelera en los últimos 3 días) y tus extensiones del navegador. Es para ti; compártelo solo con el staff de AstralMC (por ejemplo, en un ticket si necesitas ayuda).

## Verificación

El `.exe` de la Release se compila directamente desde el código Rust de este repositorio (`cargo build --release --locked`) en GitHub Actions. El SHA-256 está en las notas de la Release. Para comprobarlo:

```bat
certutil -hashfile AstralChecks.exe SHA256
```

### Compilarlo tú mismo

Requiere Rust (versión fijada en `rust-toolchain.toml`) en Windows 10/11.

```bat
cargo build --release --locked
```

Genera `target\release\AstralChecks.exe` (el comprobador) y `target\release\staff.exe` (herramienta del staff). También puedes usar `build.bat`. El workflow `release.yml` hace lo mismo al publicar un tag `v*` y adjunta el SHA-256; se niega a publicar si `crates/checker/pubkey.txt` sigue siendo la clave de pruebas.

> `AstralChecks.py` (v0.4, Python) se conserva en el repositorio solo como referencia hasta confirmar la paridad en Windows; la versión oficial es la de Rust.

### Herramienta de staff (Rust)

```bat
cargo build --release --locked
staff keygen --out RUTA          :: crea astral-staff.key; imprime la clave pública para crates/checker/pubkey.txt
staff read informe.html --key RUTA\astral-staff.key
```

`staff compare` descifra varios informes y avisa (código de salida 3) si dos parecen del mismo PC: HWID idéntico o 3 de 4 fuentes fiables iguales. Los informes de fiabilidad baja no se comparan. `staff read` muestra el HWID y avisa (código de salida 2) si los resultados del HTML no coinciden con el bloque cifrado. La clave privada no se sube nunca al repositorio. `crates/checker/pubkey.txt` contiene una clave de **pruebas**: se reemplaza antes de cada Release.

### Opciones

```
--out RUTA            dónde guardar el informe HTML
--json                guarda también el informe en .json
--skip-journal        salta la lectura del journal USN (más rápido)
--launcher-log RUTA   ruta de tu javalauncher.log si usas otro launcher
--no-open             no abrir el navegador al terminar
--no-elevate          no pedir administrador (resultados incompletos)
--no-pause            no esperar Enter al final
```

⚠️ Descárgalo solo desde este repositorio. Copias de otros sitios pueden estar modificadas.

---

## English

**AstralMC Process Checker** is the official self-check tool of the AstralMC Minecraft server. Run it **before a screenshare (SS)** to make sure the 9 Windows services we need are running: `bam`, `PcaSvc`, `SysMain`, `BFE`, `DiagTrack`, `DPS`, `DcomLaunch`, `EventLog` and `PlugPlay`. If any of them is stopped, the SS can't continue and you will be punished.

- **Read-only:** it changes nothing and uploads nothing. The HTML report stays on your PC. The only network request is an NTP time query.
- Needs administrator rights to read services, Prefetch and Windows logs.
- Every red item comes with the command to fix it (copy button). You can also open a ticket and the SS Team will help you.
- ⚠️ **Mandatory:** after fixing anything (yourself or with the SS Team's help), **restart your PC and scan again** to confirm everything is running, **before** opening Minecraft. Starting or restarting a service in the same session (game open, mid-SS or without rebooting) can be punished.
- The `.exe` is built from the Rust source in this repository by GitHub Actions; the SHA-256 is in the Release notes. You can also build it yourself with `cargo build --release --locked` (see above).
- Every report carries an encrypted, **visible** machine ID that only AstralMC staff can read. It contains no name or other identity.

Download it only from this repository.
