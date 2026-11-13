# AstralChecks v1.0 Fase 1 (núcleo, HWID cifrado, staff) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Workspace de Rust con `core` (formato, cifrado, lógica de HWID), `staff` (CLI `keygen` y `read`) y un `checker` mínimo que genera un informe HTML con el bloque de ID cifrado y visible.

**Architecture:** `core` es portable y sin código de Windows, así que se prueba en cualquier sistema. `checker` solo añade la lectura de fuentes de hardware bajo `#[cfg(windows)]`. El cifrado es un sealed box X25519: el checker conoce solo la clave pública.

**Tech Stack:** Rust estable (versión fijada en `rust-toolchain.toml`), `crypto_box` (feature `seal`), `sha2`, `serde`/`serde_json`, `base64`, `clap`, `windows` (solo checker).

**Spec:** `docs/superpowers/specs/2026-11-13-astralchecks-rust-design.md`

## Global Constraints

- Solo lectura: el checker no modifica nada; no envía nada a internet.
- Informe sin identidad del jugador: el bloque solo lleva el HWID, hashes parciales, hash de resultados, fecha UTC y versión.
- Prefijo del token: `AST1-`. Cifrado: sealed box X25519 (`crypto_box`), clave efímera por informe.
- Una fuente vacía o basura (`To be filled by O.E.M.`, UUID de ceros, serie vacía) es **no fiable** y nunca se hashea como valor real.
- Menos de 2 fuentes fiables: ID con etiqueta de baja fiabilidad.
- Cuatro fuentes de HWID: `bios_uuid`, `board_serial`, `disk_serial`, `machine_guid`.
- Textos al jugador en español. `cargo build --locked`.
- La clave privada nunca entra al repositorio (solo la de pruebas, en `crates/core/tests/`).

## Review Focus

- Informe con HTML editado después de generarse: `staff read` avisa que el hash de resultados no coincide.
- Bloque `astral-id` copiado de otro informe: mismo aviso.
- Token truncado, con base64 inválido o con prefijo desconocido (`AST9-`): error claro, sin pánico.
- Clave privada equivocada: error «no se pudo descifrar», sin pánico.
- Todas las fuentes basura: ID generado con etiqueta de baja fiabilidad.

---

### Task 1: Workspace y tipos del informe

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `crates/core/Cargo.toml`, `crates/core/src/lib.rs`, `crates/core/src/finding.rs`
- Test: `crates/core/src/finding.rs` (módulo `tests`)

**Interfaces:**
- Produces: `pub enum Status { Ok, Info, Warn, Fail }` (serde en mayúsculas: `"OK"`, `"INFO"`, `"WARN"`, `"FAIL"`), `pub struct Finding { cat: String, title: String, status: Status, detail: String, fix: String }`, `pub fn findings_hash(f: &[Finding]) -> String` (SHA-256 hex del JSON serializado, orden estable).

- [ ] **Step 1: Test `findings_hash_is_stable_and_order_sensitive`**: dos vectores iguales dan el mismo hash; cambiar un `detail` o el orden cambia el hash; `Status::Warn` serializa como `"WARN"`.
- [ ] **Step 2: Run** `cargo test -p astral-core finding` → FAIL (no compila).
- [ ] **Step 3: Crear el workspace** (miembros `crates/*`, `resolver = "2"`), fijar el toolchain, e implementar los tipos y `findings_hash`.
- [ ] **Step 4: Run** `cargo test -p astral-core finding` → PASS.
- [ ] **Step 5: Commit** `git commit -m "feat(core): workspace y tipos del informe"`

### Task 2: Cifrado del bloque de ID

**Files:**
- Create: `crates/core/src/payload.rs`, `crates/core/src/seal.rs`, `crates/core/tests/fixtures/test_keys.rs`
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/src/seal.rs` (módulo `tests`)

**Interfaces:**
- Consumes: nada.
- Produces:
  - `pub struct SourceHash { name: String, hash: Option<String>, reliable: bool }`
  - `pub struct IdPayload { v: u8, hwid: String, low_reliability: bool, sources: Vec<SourceHash>, findings_hash: String, utc: String, checker: String }`
  - `pub fn generate_keypair() -> (String, String)` (secreta, pública; base64)
  - `pub fn seal(p: &IdPayload, pubkey_b64: &str) -> Result<String, IdError>` → `"AST1-" + base64url sin relleno`
  - `pub fn open(token: &str, secret_b64: &str) -> Result<IdPayload, IdError>`
  - `pub enum IdError { BadPrefix, BadEncoding, BadKey, Decrypt, BadPayload }` con `Display` en español.

- [ ] **Step 1: Tests**: `roundtrip_returns_same_payload`; `two_seals_of_same_payload_differ` (clave efímera); `wrong_secret_gives_decrypt_error`; `ast9_prefix_gives_bad_prefix`; `truncated_token_gives_error_not_panic`; `garbage_base64_gives_bad_encoding`.
- [ ] **Step 2: Run** `cargo test -p astral-core seal` → FAIL.
- [ ] **Step 3: Implementar** con `crypto_box::PublicKey::seal` y `SecretKey::unseal`; serializar el payload con `serde_json`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(core): cifrado y descifrado del bloque de ID`

### Task 3: Lógica pura del HWID

**Files:**
- Create: `crates/core/src/hwid.rs`
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/src/hwid.rs` (módulo `tests`)

**Interfaces:**
- Consumes: `SourceHash`.
- Produces:
  - `pub const SOURCES: [&str; 4] = ["bios_uuid", "board_serial", "disk_serial", "machine_guid"]`
  - `pub fn is_junk(raw: &str) -> bool`
  - `pub struct Hwid { hwid: String, sources: Vec<SourceHash>, low_reliability: bool }`
  - `pub fn compute_hwid(raw: &[(&str, Option<String>)]) -> Hwid`
  - `pub fn likely_same_pc(a: &[SourceHash], b: &[SourceHash]) -> bool` (usado por `compare` en la fase 3; se define y prueba ahora porque la regla está en el spec)

- [ ] **Step 1: Tests**: `junk_values_are_unreliable` (`"To be filled by O.E.M."`, `"00000000-0000-0000-0000-000000000000"`, `""`, espacios, `"Default string"`); `normalization_ignores_case_and_whitespace`; `junk_source_is_never_hashed` (`hash == None`); `fewer_than_two_reliable_sets_low_reliability`; `same_inputs_same_hwid`; `likely_same_pc_needs_three_of_four_reliable_matches`; `junk_sources_never_count_as_match`.
- [ ] **Step 2: Run** `cargo test -p astral-core hwid` → FAIL.
- [ ] **Step 3: Implementar.** Normalizar con trim y minúsculas. HWID = SHA-256 hex de `nombre=hash` de las fuentes fiables, en el orden de `SOURCES`. Hash parcial = SHA-256 hex de la fuente normalizada.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(core): cálculo del HWID y regla de coincidencia`

### Task 4: Bloque en el HTML

**Files:**
- Create: `crates/core/src/block.rs`
- Modify: `crates/core/src/lib.rs`
- Test: `crates/core/src/block.rs` (módulo `tests`)

**Interfaces:**
- Consumes: nada de otros módulos (solo cadenas).
- Produces: `pub fn render_block(token: &str) -> String` (HTML con `<code id="astral-id">TOKEN</code>` visible, más texto explicativo en español y un comentario `<!--astral-id:TOKEN-->`); `pub fn extract_token(html: &str) -> Option<String>`.

- [ ] **Step 1: Tests**: `extract_finds_token_from_rendered_block`; `extract_returns_none_without_block`; `extract_ignores_other_code_elements`; `block_text_is_visible_to_the_player` (el HTML contiene la explicación y el token fuera de comentarios).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implementar** con búsqueda de cadenas (sin parser HTML). **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(core): bloque de ID en el HTML`

### Task 5: `staff keygen` y `staff read`

**Files:**
- Create: `crates/staff/Cargo.toml`, `crates/staff/src/main.rs`
- Test: `crates/staff/tests/cli.rs`

**Interfaces:**
- Consumes: `astral_core::{generate_keypair, open, extract_token, findings_hash, IdPayload}`.
- Produces: binario `staff`. `staff keygen --out DIR` crea `DIR/astral-staff.key` (secreta, permisos restringidos cuando el SO lo permite) e imprime la clave pública. `staff read INFORME.html --key RUTA` imprime HWID, fiabilidad, fecha, versión y fuentes, y termina con código 0 si todo es válido, 2 si el hash de resultados no coincide, 1 en cualquier otro error.

- [ ] **Step 1: Tests de integración** (`assert_cmd`): `keygen_writes_key_and_prints_public`; `read_prints_hwid_for_valid_report`; `read_warns_when_html_was_edited` (código 2, mensaje «los resultados no coinciden con el bloque»); `read_fails_cleanly_with_wrong_key` (código 1, sin pánico); `read_fails_cleanly_without_block`.
- [ ] **Step 2: Run** `cargo test -p staff` → FAIL.
- [ ] **Step 3: Implementar** con `clap`. Para recalcular el hash de resultados desde el HTML, el informe incrusta los resultados como JSON en `<script type="application/json" id="astral-findings">` (lo define y escribe la Task 6; `read` lo extrae con búsqueda de cadenas y lo pasa a `findings_hash`).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(staff): keygen y read`

### Task 6: Checker mínimo

**Files:**
- Create: `crates/checker/Cargo.toml`, `crates/checker/src/main.rs`, `crates/checker/src/hwid_sources.rs`, `crates/checker/src/report.rs`, `crates/checker/pubkey.txt`
- Test: `crates/checker/src/report.rs` (módulo `tests`)

**Interfaces:**
- Consumes: `compute_hwid`, `seal`, `render_block`, `findings_hash`, `Finding`.
- Produces: binario `AstralChecks`. `pub fn read_raw_sources() -> Vec<(&'static str, Option<String>)>` (Windows: SMBIOS UUID, serie de la placa, serie del disco del sistema y `MachineGuid` mediante APIs nativas, nunca PowerShell; otros SO devuelve cuatro `None`). `pub fn build_report(findings: &[Finding], token: &str) -> String` (HTML completo con el bloque y el JSON de resultados). Opciones heredadas de la v0.4: `--out`, `--no-open`, `--no-pause`, `--no-elevate`. Esta fase genera el informe con una lista de resultados mínima (solo un `Finding` de información con la versión); la fase 2 la llena.
- `pubkey.txt` contiene la clave pública de **pruebas**, con aviso de que se reemplaza antes de una Release.

- [ ] **Step 1: Tests**: `report_contains_visible_id_block_and_findings_json`; `report_roundtrips_through_staff_read_logic` (generar con clave de pruebas, extraer y abrir con `core`, comprobar que `findings_hash` coincide).
- [ ] **Step 2: Run** `cargo test -p checker` → FAIL.
- [ ] **Step 3: Implementar.** Compilar `hwid_sources` real solo con `#[cfg(windows)]` y dependencia `windows` también condicionada. En el resto, la versión vacía.
- [ ] **Step 4: Run** `cargo test --workspace` → PASS en macOS; `cargo check --target x86_64-pc-windows-msvc -p checker` donde el target esté disponible.
- [ ] **Step 5: Commit** `feat(checker): informe mínimo con bloque de ID`

### Task 7: README y CI

**Files:**
- Create: `.github/workflows/ci.yml`
- Modify: `README.md`, `.gitignore`

- [ ] **Step 1: README**: añadir en «Qué NO hace» / «Privacidad» que el informe incluye un **ID de máquina cifrado y visible**, que solo el staff de AstralMC puede leer, y qué contiene. Mantener «no modifica nada» y «no envía nada a internet». Añadir sección «Herramienta de staff» con `keygen` y `read`. Ignorar `target/` y `*.key`.
- [ ] **Step 2: CI**: en `windows-latest`, `cargo test --workspace --locked` y `cargo build --release --locked`. Sin publicación de Release en esta fase.
- [ ] **Step 3: Verificar** `cargo test --workspace --locked` en local → PASS.
- [ ] **Step 4: Commit** `docs/ci: declarar ID cifrado y añadir CI`

---

## Autorrevisión

- **Cobertura del spec (fase 1):** workspace y `core` (T1, T2, T3, T4), `hwid` (T3, T6), `staff keygen`/`read` (T5), informe con bloque de ID (T4, T6), README con declaración del ID cifrado (T7). Paridad de checks, `compare` (solo la regla pura, T3), checks nuevos, firma y Release quedan para las fases 2 a 4.
- **Consistencia de tipos:** `IdPayload`, `SourceHash`, `seal`/`open`, `compute_hwid`, `render_block`/`extract_token` y `findings_hash` tienen la misma firma donde se usan.
- **Desviación del spec anotada:** el diseño menciona un comentario de metadatos; el plan añade además el JSON de resultados incrustado (`astral-findings`), necesario para que `staff read` detecte HTML editado.
