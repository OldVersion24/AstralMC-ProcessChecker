# AstralChecks v1.0: reescritura en Rust con ID de máquina cifrado

Fecha: 2026-11-13. Estado: borrador para aprobación.

## Intención

AstralChecks es la herramienta oficial de AstralMC para que el jugador revise su PC antes de una SS (screenshare). Hoy es un único script de Python (`AstralChecks.py`, ~1140 líneas) que usa `winreg` y mucho PowerShell, y genera un informe HTML.

La v1.0 quiere dos cosas:

1. **Ser mucho más completa y más difícil de engañar.** Dejar de depender de PowerShell, que en un Windows modificado puede estar bloqueado o falsificado, y llamar directamente a las APIs nativas de Windows.
2. **Que cada informe pueda asociarse a una máquina.** El informe lleva un identificador de máquina (HWID) cifrado, visible para el jugador, que solo el SS Team puede leer con una herramienta propia.

Los usuarios son dos: el jugador, que se revisa solo, y el SS Team, que recibe los informes en tickets.

## Objetivos

- Reescribir el checker en Rust, con paridad con todos los checks de la v0.4.
- Sustituir cada llamada a PowerShell por APIs nativas. Si algún check no tiene alternativa razonable, se documenta y se marca como dependiente de PowerShell.
- Añadir un bloque visible en el informe, «ID de informe: `AST1-…`», con el HWID cifrado y datos mínimos de contexto (versión, fecha UTC).
- Crear `staff`, una herramienta de línea de comandos que abre un `.html`, extrae el bloque, lo descifra y muestra el HWID. También recibe varios informes y avisa cuando un mismo HWID aparece en informes de jugadores distintos.
- Ampliar los checks, por fases (ver más abajo).
- Mantener el informe HTML, el `--json` opcional y las opciones de línea de comandos actuales.

## No objetivos (primera fase)

- Interfaz gráfica para el jugador. Se queda en consola.
- Interfaz gráfica para el staff. Primero CLI.
- Subida automática del informe a ningún servidor.
- Modo «arreglar solo». Sigue siendo de solo lectura.
- Firmar el `.exe` (requiere un certificado; se anota como tarea aparte).

## Antiobjetivos (lo que sería un fracaso aunque funcione)

- Recoger cualquier dato del jugador que el README no declare.
- Un HWID oculto o sin avisar al jugador.
- Enviar algo a internet. La única conexión permitida sigue siendo la consulta NTP.
- Que el informe deje de ser legible para el jugador.

## Restricciones

- Windows 10/11 x64. Requiere administrador, igual que hoy.
- La clave pública del servidor va dentro del `.exe`. **No hay ningún secreto en el cliente.** La clave privada la custodia el SS Team y nunca entra al repositorio.
- El `.exe` debe poder compilarse de forma reproducible desde el repositorio, con el SHA-256 publicado en la Release.
- Texto de cara al jugador en español, con la sección en inglés del README conservada.

## Aviso al jugador

El README y el propio informe declaran que el informe incluye un ID de máquina cifrado, que solo el staff de AstralMC puede leer. Decisión del propietario del repositorio: el ID es **cifrado y visible, no oculto**. Las promesas «no modifica nada» y «no envía nada a internet» se mantienen.

## Límite de la garantía

El HWID identifica y relaciona informes, pero **no es una prueba infalible**. El `.exe` se ejecuta en el PC del jugador, y alguien con conocimientos puede modificarlo para producir un ID falso. Detenerlo exigiría un desafío con el servidor, que rompería la promesa de no usar internet. Esto debe constar en la documentación de la herramienta de staff.

## Enfoques considerados

| Enfoque | Resumen | Por qué sí / no |
|---|---|---|
| A. Seguir en Python | Añadir todo al script actual | Rápido, pero sigue dependiendo de PowerShell, el cifrado exige una dependencia pesada y el script único crece sin control. |
| **B. Reescritura en Rust** | Workspace con `core`, `checker` y `staff` | **Elegido por el propietario.** Cumple a la vez: más completo, sin PowerShell y formato compartido entre checker y staff. Coste: reescritura completa. |
| C. Híbrido | Solo HWID y cifrado en Rust | Dos lenguajes y dos builds, y el problema de PowerShell sigue. |

## Diseño (enfoque B)

### Estructura

Workspace de Cargo:

- `crates/core`: formato del informe (estructura `Finding`, estados `OK/INFO/WARN/FAIL`), serialización, y funciones de cifrado y descifrado del bloque de ID. Lo usan `checker` y `staff`, así no pueden desincronizarse.
- `crates/checker`: el `.exe` del jugador. Cada área es un módulo: `services`, `registry`, `folders`, `journal` (USN), `history`, `time`, `network`, `hwid`, `report`.
- `crates/staff`: CLI del SS Team. Subcomandos: `keygen`, `read <informe.html>`, `compare <informes...>`.

Se conserva el nombre `AstralChecks.exe`. Se retira `AstralChecks.py` cuando haya paridad probada. Se conserva `build.bat`, adaptado a `cargo build --release`.

### Cifrado del ID

- Esquema: *sealed box* de X25519 (crate `crypto_box`). El `checker` conoce solo la clave pública; cada informe usa una clave efímera nueva.
- Carga útil cifrada (JSON): versión del formato, HWID, hashes parciales por fuente (con marca de fiable o no fiable), hash de los resultados del informe, fecha UTC y versión del checker. No se incluye nada más. **El informe no lleva ningún dato de identidad del jugador**: solo el HWID. *(Decisión del propietario.)*
- El hash de los resultados del informe permite a `staff read` avisar si el HTML se editó o si el bloque se copió de otro informe. *(Decisión del diseñador.)*
- El bloque se codifica en base64 con un prefijo de versión (`AST1-`) y se incrusta en el HTML dentro de un elemento visible (`<code id="astral-id">`) y también como comentario de metadatos, para que `staff` lo encuentre con facilidad.
- `staff keygen` genera el par de claves. La clave privada se guarda en el equipo del staff y la pública se copia al código del `checker` antes de compilar.
- Rotación: el prefijo `AST1-` identifica la versión del formato y de la clave. Si se cambia de clave, se cambia de prefijo (`AST2-`), y `staff` puede cargar varias claves privadas.

### Cálculo del HWID

Combinación de varias fuentes, para que un solo cambio de hardware no cambie el ID por completo y para que falsificar una fuente no baste:

- UUID de la BIOS/SMBIOS.
- Número de serie de la placa base.
- Número de serie del disco del sistema.
- `MachineGuid` del registro.

El resultado es un hash SHA-256 de las fuentes normalizadas, más una lista de **hashes parciales por fuente**, que van dentro del mismo bloque cifrado *(decisión del propietario)*, para que `staff compare` pueda detectar PCs «casi iguales» (por ejemplo, el disco cambiado). Las fuentes se leen con APIs nativas (WMI por COM o `DeviceIoControl`), nunca con PowerShell.

Reglas *(decisión del diseñador, salvo la primera)*:

- `staff compare` etiqueta cada informe con el **nombre de su archivo** (por ejemplo `ticket-123.html`). El informe nunca lleva identidad del jugador. *(Propietario.)*
- Dos informes se consideran «probablemente el mismo PC» si coinciden al menos 3 de 4 fuentes fiables, o si el HWID es idéntico.
- Una fuente vacía o basura («To be filled by O.E.M.», UUID todo ceros, serie vacía) se marca **no fiable** y se excluye de la comparación. Nunca se hashea como si fuera un valor real.
- Si quedan menos de 2 fuentes fiables, el ID se genera igual pero con la etiqueta «baja fiabilidad», y `compare` no acusa coincidencias con él.

### Informe

El informe HTML conserva las secciones actuales. Se añade el bloque de ID de informe, arriba y visible, con un texto breve que explica qué es. `--json` incluye el mismo bloque.

### Checks: paridad (fase 1)

Todo lo que hace la v0.4: los 9 servicios obligatorios (estado, tipo de inicio, DLL original, descarga de `svchost`, firma de `sysmain.dll` y `fileinfo.sys`), reglas de registro (Prefetch, PowerShell, EventLog, CMD/regedit/Task Manager, BAM, exclusiones de Defender), carpetas y permisos «Denegar», USN, historial de PowerShell y `javalauncher.log`, hora y NTP, red y navegadores.

### Checks nuevos (fases 2 y siguientes)

Propuestos, sujetos a revisión de la lista final por el propietario:

- Amcache y ShimCache presentes y sin manipular.
- Papelera de reciclaje: vaciados recientes.
- Historial y exclusiones de Windows Defender.
- Drivers de kernel no firmados, Secure Boot y modo de pruebas.
- Carpeta `mods` y `.minecraft`.
- Detección de máquina virtual.

### Pruebas

- Pruebas unitarias en `core` (cifrado y descifrado de ida y vuelta, formato, compatibilidad entre versiones de formato).
- Pruebas unitarias de las funciones puras del `checker` (reglas de registro, análisis de fechas, clasificación de estados).
- Una prueba de integración de `staff` leyendo un informe generado por el `checker`.
- La CI compila en `windows-latest`, ejecuta las pruebas y, al crear un tag, publica la Release con el `.exe`, `staff.exe` y el SHA-256.

### Fases

1. **Núcleo:** workspace, `core` (formato y cifrado), `hwid`, `staff read` y `staff keygen`, y el informe con el bloque de ID.
2. **Paridad:** portar los 9 servicios y el resto de checks de la v0.4.
3. **Checks nuevos** y `staff compare`.
4. **CI, Release y README** actualizados (declaración del ID cifrado). Retirar `AstralChecks.py`.

## Otras decisiones del diseñador

- **Build:** no se exigen binarios idénticos bit a bit. Se pide una build documentada: versión de Rust fijada, `cargo build --locked`, SHA-256 publicado en la Release.
- **Pruebas en Windows:** la lógica pura va aislada y se prueba en cualquier sistema. Lo que depende de Windows (WMI, `DeviceIoControl`, USN) se prueba en la CI de `windows-latest`.
- **Builds de desarrollo:** usan una clave pública de prueba, nunca la de producción.

## Decisiones que quedan para quien construya

- Qué crate de Windows usar para cada API (por ejemplo `windows` frente a `windows-sys`).
- El detalle de la maquetación del HTML y la forma de incrustarlo en el binario.
- Los nombres exactos de los módulos y los textos.
- Si WMI o `DeviceIoControl` es mejor para cada fuente de HWID.
