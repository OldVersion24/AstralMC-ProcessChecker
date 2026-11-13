mod elevate;
mod extras;
mod folders;
mod history;
mod hwid_sources;
mod journal;
mod network;
mod reg;
mod registry;
mod report;
mod services;
mod smbios;
mod timecheck;
mod util;

use astral_core::{compute_hwid, findings_hash, seal, Finding, IdPayload, Status};
use clap::Parser;
use std::{fs, io::BufRead, path::PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");
// Clave pública de PRUEBAS. Reemplazar por la de producción antes de una Release.
const PUBKEY: &str = include_str!("../pubkey.txt");

#[derive(Parser)]
#[command(name = "AstralChecks", version, about = "Comprobador de PC antes de una SS de AstralMC (solo lectura)")]
struct Args {
    /// Dónde guardar el informe HTML
    #[arg(long)]
    out: Option<PathBuf>,
    /// Guarda también el informe en .json
    #[arg(long)]
    json: bool,
    /// Salta la lectura del journal USN (más rápido)
    #[arg(long)]
    skip_journal: bool,
    /// Ruta de tu javalauncher.log si usas otro launcher
    #[arg(long)]
    launcher_log: Option<String>,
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

type Step<'a> = (&'a str, Box<dyn Fn(&mut Vec<Finding>) + 'a>);

fn run(args: &Args) -> Result<PathBuf, String> {
    let sid = registry::current_sid().unwrap_or_default();
    let mut steps: Vec<Step> = vec![
        ("Registro", Box::new(registry::check)),
        ("Servicios e integridad", Box::new(services::check)),
        ("Carpetas y permisos", Box::new(|o| folders::check(o, &sid))),
    ];
    if !args.skip_journal {
        steps.push(("Journaling USN (puede tardar)", Box::new(journal::check)));
    }
    steps.push(("PowerShell y launcher", Box::new(|o| history::check(o, &sid, args.launcher_log.as_deref()))));
    steps.push(("Hora del sistema", Box::new(timecheck::check)));
    steps.push(("Red, hosts y navegadores", Box::new(network::check)));
    steps.push(("Sistema (Secure Boot, VM, Amcache)", Box::new(extras::check)));

    let mut findings: Vec<Finding> = Vec::new();
    for (name, f) in &steps {
        println!("[*] {name}...");
        // Un módulo que falla no tumba el informe: se anota como información.
        let mut part = Vec::new();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut part)));
        findings.extend(part);
        if let Err(e) = r {
            let msg = e.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| e.downcast_ref::<String>().cloned()).unwrap_or_default();
            findings.push(util::finding("Errores internos", format!("El módulo «{name}» falló"), Status::Info, msg, ""));
        }
    }

    let h = compute_hwid(&hwid_sources::read_raw_sources());
    let payload = IdPayload {
        v: 1,
        hwid: h.hwid,
        low_reliability: h.low_reliability,
        sources: h.sources,
        findings_hash: findings_hash(&findings),
        utc: util::unix_to_utc(util::now_secs()),
        checker: VERSION.into(),
    };
    let token = seal(&payload, PUBKEY).map_err(|e| e.to_string())?;
    let os = match reg::reg_val(reg::Hive::Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName") {
        Some(reg::RegValue::Str(s)) => s,
        _ => "Windows".into(),
    };
    let meta = report::Meta {
        when: util::unix_to_utc(util::now_secs()).replace('T', " ").trim_end_matches('Z').to_string() + " UTC",
        host: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "?".into()),
        os,
        admin: elevate::is_admin(),
    };
    let path = args.out.clone().unwrap_or_else(|| {
        let base = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default();
        base.join(format!("AstralChecks_{}.html", util::unix_to_utc(util::now_secs()).replace([':', '-'], "").replace('T', "_").trim_end_matches('Z')))
    });
    fs::write(&path, report::build_report(&findings, &token, &meta)).map_err(|e| format!("no se pudo guardar el informe: {e}"))?;
    if args.json {
        let j = serde_json::to_string_pretty(&findings).map_err(|e| e.to_string())?;
        fs::write(path.with_extension("json"), j).map_err(|e| format!("no se pudo guardar el .json: {e}"))?;
    }
    let c = |s| findings.iter().filter(|f| f.status == s).count();
    println!("\nCríticos: {} | Avisos: {} | Info: {} | OK: {}\nInforme: {}", c(Status::Fail), c(Status::Warn), c(Status::Info), c(Status::Ok), path.display());
    Ok(path)
}

fn main() {
    let args = Args::parse();
    if !cfg!(windows) {
        eprintln!("AstralChecks solo funciona en Windows (esta compilación no puede leer servicios ni registro).");
    } else if !elevate::is_admin() && !args.no_elevate {
        println!("Pidiendo permisos de administrador...");
        elevate::relaunch_elevated();
        return;
    }
    println!("== AstralChecks v{VERSION} ==  (solo lectura)\n");
    let code = match run(&args) {
        Ok(path) => {
            #[cfg(windows)]
            if !args.no_open {
                let _ = std::process::Command::new(util::resolve("cmd")).args(["/C", "start", ""]).arg(&path).status();
            }
            let _ = path;
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };
    if !args.no_pause {
        println!("\nEnter para salir...");
        let _ = std::io::stdin().lock().read_line(&mut String::new());
    }
    std::process::exit(code);
}
