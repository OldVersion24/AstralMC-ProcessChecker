use astral_core::{extract_findings, hwid_from_sources, likely_same_pc, IdPayload, extract_token, findings_hash, generate_keypair, open};
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(name = "staff", about = "Herramienta del SS Team de AstralMC")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Genera el par de claves. Guarda la secreta en DIR/astral-staff.key e imprime la pública.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Descifra el ID de un informe .html
    Read {
        informe: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
    /// Compara varios informes y avisa si dos vienen del mismo PC
    Compare {
        informes: Vec<PathBuf>,
        #[arg(long)]
        key: PathBuf,
    },
}

fn keygen(out: PathBuf) -> Result<u8, String> {
    fs::create_dir_all(&out).map_err(|e| format!("no se pudo crear {}: {e}", out.display()))?;
    let path = out.join("astral-staff.key");
    if path.exists() {
        return Err(format!("{} ya existe; no se sobrescribe", path.display()));
    }
    let (sk, pk) = generate_keypair();
    fs::write(&path, &sk).map_err(|e| format!("no se pudo escribir la clave: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    println!("Clave secreta guardada en {} (no la subas al repositorio).", path.display());
    println!("Clave pública (para crates/checker/pubkey.txt):\n{pk}");
    Ok(0)
}

/// Quita caracteres de control (p. ej. ESC) antes de imprimir datos del informe.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read(informe: PathBuf, key: PathBuf) -> Result<u8, String> {
    let html = fs::read_to_string(&informe).map_err(|e| format!("no se pudo leer {}: {e}", informe.display()))?;
    let secret = fs::read_to_string(&key).map_err(|e| format!("no se pudo leer la clave: {e}"))?;
    let token = extract_token(&html).ok_or("el informe no contiene bloque de ID")?;
    let p = open(&token, &secret).map_err(|e| e.to_string())?;
    println!("HWID:        {}", clean(&p.hwid));
    println!("Fiabilidad:  {}", if p.low_reliability { "BAJA (menos de 2 fuentes fiables)" } else { "normal" });
    println!("Fecha UTC:   {}", clean(&p.utc));
    println!("Versión:     {}", clean(&p.checker));
    for s in &p.sources {
        let h = if s.reliable { clean(s.hash.as_deref().unwrap_or("-")) } else { "no fiable".into() };
        println!("  {:<13} {}", clean(&s.name), h);
    }
    let consistent = is_hex64(&p.hwid) && hwid_from_sources(&p.sources) == p.hwid;
    if !consistent {
        eprintln!("AVISO: el HWID no coincide con sus fuentes (bloque manipulado o dañado).");
    }
    eprintln!("Nota: el ID es auto-informado por el .exe; que pase estas comprobaciones no prueba que venga del checker oficial.");
    let matches = extract_findings(&html).map(|f| findings_hash(&f) == p.findings_hash).unwrap_or(false);
    if matches && consistent {
        Ok(0)
    } else {
        eprintln!("AVISO: los resultados no coinciden con el bloque (informe editado o bloque copiado de otro informe).");
        Ok(2)
    }
}

/// Pares de informes que parecen del mismo PC: (i, j, motivo). Los de baja fiabilidad no se acusan.
fn matches(items: &[(String, IdPayload)]) -> Vec<(usize, usize, &'static str)> {
    let mut out = Vec::new();
    for i in 0..items.len() {
        for j in i + 1..items.len() {
            let (a, b) = (&items[i].1, &items[j].1);
            if a.low_reliability || b.low_reliability {
                continue;
            }
            if a.hwid == b.hwid {
                out.push((i, j, "HWID idéntico"));
            } else if likely_same_pc(&a.sources, &b.sources) {
                out.push((i, j, "3 o más fuentes fiables coinciden"));
            }
        }
    }
    out
}

fn compare(informes: Vec<PathBuf>, key: PathBuf) -> Result<u8, String> {
    if informes.len() < 2 {
        return Err("hacen falta al menos 2 informes".into());
    }
    let secret = fs::read_to_string(&key).map_err(|e| format!("no se pudo leer la clave: {e}"))?;
    let mut items = Vec::new();
    for p in &informes {
        let html = fs::read_to_string(p).map_err(|e| format!("no se pudo leer {}: {e}", p.display()))?;
        let token = extract_token(&html).ok_or_else(|| format!("{}: no contiene bloque de ID", p.display()))?;
        let payload = open(&token, &secret).map_err(|e| format!("{}: {e}", p.display()))?;
        let label = p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned());
        items.push((clean(&label), payload));
    }
    for (l, p) in &items {
        if p.low_reliability {
            eprintln!("Nota: {l} tiene fiabilidad BAJA y no se compara.");
        }
    }
    let found = matches(&items);
    for (i, j, why) in &found {
        println!("{}  <->  {}   mismo PC probable ({why})", items[*i].0, items[*j].0);
    }
    if found.is_empty() {
        println!("Sin coincidencias entre {} informes.", items.len());
        Ok(0)
    } else {
        Ok(3)
    }
}

fn main() -> ExitCode {
    let r = match Cli::parse().cmd {
        Cmd::Keygen { out } => keygen(out),
        Cmd::Read { informe, key } => read(informe, key),
        Cmd::Compare { informes, key } => compare(informes, key),
    };
    match r {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(1)
        }
    }
}
