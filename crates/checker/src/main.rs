mod hwid_sources;
mod report;
mod smbios;

use astral_core::{compute_hwid, findings_hash, seal, Finding, IdPayload, Status};
use clap::Parser;
use std::{fs, io::BufRead, path::PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");
// Clave pública de PRUEBAS. Reemplazar por la de producción antes de una Release.
const PUBKEY: &str = include_str!("../pubkey.txt");

#[derive(Parser)]
#[command(name = "AstralChecks", version, about = "Comprobador de PC antes de una SS de AstralMC")]
struct Args {
    /// Dónde guardar el informe HTML
    #[arg(long)]
    out: Option<PathBuf>,
    /// No abrir el navegador al terminar
    #[arg(long)]
    no_open: bool,
    /// No pedir administrador (resultados incompletos)
    #[arg(long)]
    no_elevate: bool,
    /// No esperar Enter al final
    #[arg(long)]
    no_pause: bool,
}

/// Segundos Unix → fecha ISO-8601 UTC, sin dependencias.
fn utc_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn run(args: &Args) -> Result<PathBuf, String> {
    let findings = vec![Finding {
        cat: "General".into(),
        title: "Versión de AstralChecks".into(),
        status: Status::Info,
        detail: VERSION.into(),
        fix: String::new(),
    }];
    let h = compute_hwid(&hwid_sources::read_raw_sources());
    let payload = IdPayload {
        v: 1,
        hwid: h.hwid,
        low_reliability: h.low_reliability,
        sources: h.sources,
        findings_hash: findings_hash(&findings),
        utc: utc_now(),
        checker: VERSION.into(),
    };
    let token = seal(&payload, PUBKEY).map_err(|e| e.to_string())?;
    let path = args.out.clone().unwrap_or_else(|| PathBuf::from(format!("AstralChecks_{}.html", utc_now().replace(':', "-"))));
    fs::write(&path, report::build_report(&findings, &token)).map_err(|e| format!("no se pudo guardar el informe: {e}"))?;
    Ok(path)
}

fn main() {
    let args = Args::parse();
    let code = match run(&args) {
        Ok(path) => {
            println!("Informe guardado en {}", path.display());
            #[cfg(windows)]
            if !args.no_open {
                let _ = std::process::Command::new("cmd").args(["/C", "start", ""]).arg(&path).status();
            }
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };
    if !args.no_pause {
        println!("Pulsa Enter para salir...");
        let _ = std::io::stdin().lock().read_line(&mut String::new());
    }
    let _ = args.no_elevate; // la elevación llega en la fase 2
    std::process::exit(code);
}
