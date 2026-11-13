//! Historial de PowerShell, perfiles y `javalauncher.log`.
use crate::folders::{acl_info, acl_issues, worst, ACL_FIX};
use crate::util::{finding, psj};
use astral_core::{Finding, Status};

const CAT: &str = "PowerShell y launcher";
const SUSPICIOUS: [&str; 6] = ["SaveNothing", "HistorySavePath", "Clear-History", "Remove-Item", "ConsoleHost_history", "Set-PSReadLineOption"];

/// Palabras sospechosas encontradas en el texto de un perfil de PowerShell.
pub fn scan_profile(path: &str, txt: &str) -> Vec<String> {
    let l = txt.to_lowercase();
    SUSPICIOUS.iter().filter(|k| l.contains(&k.to_lowercase())).map(|k| format!("{path}: contiene «{k}»")).collect()
}

fn short(t: &str) -> String {
    t.replace('T', " ").chars().take(16).collect()
}

fn file_status(out: &mut Vec<Finding>, title: &str, p: &str, i: &crate::folders::AclInfo, sid: &str) {
    let mut iss = acl_issues(i, sid);
    let size = std::fs::metadata(p).map_or(-1, |m| m.len() as i64);
    if size == 0 {
        iss.push((Status::Warn, "Archivo vacío (0 bytes).".into()));
    }
    let st = worst(&iss);
    let body: Vec<String> = iss.iter().map(|(_, t)| t.clone()).collect();
    out.push(finding(CAT, title, st,
        format!("{p}\n{size} bytes · modificado {} · creado {}\n{}", short(&i.modified), short(&i.created), body.join("\n")),
        if st >= Status::Warn { format!("{}\nattrib -r \"{p}\"", ACL_FIX.replace("{p}", p)) } else { String::new() }));
}

pub fn check(out: &mut Vec<Finding>, sid: &str, extra_launcher: Option<&str>) {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let (appdata, local) = (env("APPDATA"), env("LOCALAPPDATA"));
    let hist = format!("{appdata}\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt");
    let mut launch: Vec<String> = Vec::new();
    for pat in [
        format!("{appdata}\\.minecraft\\*javalauncher*.log"),
        format!("{appdata}\\.minecraft\\logs\\*javalauncher*.log"),
        format!("{appdata}\\.minecraft\\launcher\\*javalauncher*.log"),
        format!("{local}\\Packages\\Microsoft.4297127D64EC6_*\\LocalCache\\Local\\*\\*javalauncher*.log"),
    ] {
        launch.extend(glob::glob(&pat).into_iter().flatten().flatten().map(|p| p.to_string_lossy().into_owned()));
    }
    if let Some(e) = extra_launcher {
        launch.push(e.to_string());
    }
    launch.sort();
    launch.dedup();
    let mut all = vec![hist.clone()];
    all.extend(launch.iter().cloned());
    let acls = acl_info(&all);

    match acls.get(&hist.to_lowercase()).filter(|i| i.exists) {
        None => out.push(finding(CAT, "ConsoleHost_history.txt no existe", Status::Warn, format!("{hist}\nPuede haberse borrado, o nunca usaste PowerShell."),
            "Si lo borraste: abre PowerShell, escribe algunos comandos y comprueba que se crea de nuevo.")),
        Some(i) => file_status(out, "ConsoleHost_history.txt", &hist, i, sid),
    }

    if let Some(o) = psj("Import-Module PSReadLine -ErrorAction SilentlyContinue; $o=Get-PSReadLineOption; [pscustomobject]@{Style=[string]$o.HistorySaveStyle;Path=[string]$o.HistorySavePath}").first() {
        let (style, path) = (o["Style"].as_str().unwrap_or(""), o["Path"].as_str().unwrap_or(""));
        let mut probs = Vec::new();
        if style == "SaveNothing" {
            probs.push("HistorySaveStyle = SaveNothing (no se guarda historial).".to_string());
        }
        if !path.is_empty() && !path.eq_ignore_ascii_case(&hist) {
            probs.push(format!("HistorySavePath = {path} (redirigido; el estándar es {hist})."));
        }
        if probs.is_empty() {
            out.push(finding(CAT, "Opciones de PSReadLine correctas", Status::Ok, format!("Style = {style}"), ""));
        } else {
            out.push(finding(CAT, "PSReadLine modificado", Status::Fail, probs.join("\n"),
                format!("Set-PSReadLineOption -HistorySaveStyle SaveIncrementally\nSet-PSReadLineOption -HistorySavePath '{hist}'\nQuita esas líneas de tu perfil de PowerShell (ver abajo).")));
        }
    }

    let mut docs = vec![format!("{}\\Documents", env("USERPROFILE"))];
    docs.push(format!("{}\\Documents", if env("OneDrive").is_empty() { "?".into() } else { env("OneDrive") }));
    let mut profs: Vec<String> = Vec::new();
    for d in &docs {
        for sub in ["WindowsPowerShell", "PowerShell"] {
            profs.extend(glob::glob(&format!("{d}\\{sub}\\*profile*.ps1")).into_iter().flatten().flatten().map(|p| p.to_string_lossy().into_owned()));
        }
    }
    let root = env("SystemRoot");
    let root = if root.is_empty() { r"C:\Windows".to_string() } else { root };
    profs.extend(glob::glob(&format!("{root}\\System32\\WindowsPowerShell\\v1.0\\*profile*.ps1")).into_iter().flatten().flatten().map(|p| p.to_string_lossy().into_owned()));
    profs.sort();
    profs.dedup();
    let sus: Vec<String> = profs.iter().filter_map(|p| std::fs::read(p).ok().map(|b| scan_profile(p, &String::from_utf8_lossy(&b)))).flatten().collect();
    if !sus.is_empty() {
        out.push(finding(CAT, "Perfil de PowerShell con comandos sospechosos", Status::Fail, sus.join("\n"),
            "Abre el .ps1 indicado, elimina esas líneas y guarda. (Si no sabes qué hacen, renómbralo a .bak.)"));
    } else if !profs.is_empty() {
        out.push(finding(CAT, "Perfiles de PowerShell revisados", Status::Ok, profs.join("\n"), ""));
    }

    if launch.is_empty() {
        out.push(finding(CAT, "javalauncher.log no encontrado", Status::Info, "No existe en las rutas habituales. Es normal si usas otro launcher. Usa --launcher-log RUTA para indicarlo.", ""));
    }
    for p in &launch {
        let name = p.rsplit('\\').next().unwrap_or(p);
        match acls.get(&p.to_lowercase()).filter(|i| i.exists) {
            Some(i) => file_status(out, name, p, i, sid),
            None => out.push(finding(CAT, name, Status::Warn, format!("{p}\nNo se pudo leer."), "")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_scan_is_case_insensitive() {
        let r = scan_profile("p.ps1", "set-psreadlineoption -HistorySaveStyle SAVENOTHING");
        assert_eq!(r.len(), 2);
        assert!(r[0].contains("SaveNothing") || r[1].contains("SaveNothing"));
        assert!(scan_profile("p.ps1", "Write-Host hola").is_empty());
    }
}
