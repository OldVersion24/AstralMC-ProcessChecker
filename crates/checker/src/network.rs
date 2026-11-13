//! hosts, firewall, opciones de Internet, políticas y extensiones de navegador.
use crate::reg::{reg_subkeys, reg_val, reg_values, Hive, RegValue};
use crate::util::{finding, psj};
use astral_core::{Finding, Status};
use regex::Regex;
use std::collections::BTreeSet;

const CAT: &str = "Firewall, hosts e Internet";
const RISKY: [&str; 8] = ["webRequestBlocking", "declarativeNetRequest", "declarativeNetRequestWithHostAccess", "proxy", "downloads", "management", "debugger", "webRequest"];
const BLOCKERS: [&str; 4] = ["webRequestBlocking", "declarativeNetRequest", "declarativeNetRequestWithHostAccess", "proxy"];

/// Todos los valores de una clave y subclaves → (ruta relativa, nombre, valor).
fn reg_tree(h: Hive, path: &str, rel: &str) -> Vec<(String, String, RegValue)> {
    let mut res: Vec<_> = reg_values(h, path).unwrap_or_default().into_iter().map(|(n, v)| (rel.to_string(), n, v)).collect();
    for sk in reg_subkeys(h, path).unwrap_or_default() {
        let r = if rel.is_empty() { sk.clone() } else { format!("{rel}\\{sk}") };
        res.extend(reg_tree(h, &format!("{path}\\{sk}"), &r));
    }
    res
}

/// Líneas activas del archivo hosts (sin vacías ni comentarios).
pub fn active_hosts(txt: &str) -> Vec<String> {
    txt.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from).collect()
}

/// (permisos de riesgo encontrados, ¿alguno puede bloquear/redirigir tráfico?)
pub fn risky_permissions(perms: &BTreeSet<String>) -> (Vec<String>, bool) {
    (perms.iter().filter(|p| RISKY.contains(&p.as_str())).cloned().collect(), BLOCKERS.iter().any(|b| perms.contains(*b)))
}

/// Nombre de la extensión; resuelve `__MSG_clave__` con los _locales del manifiesto.
pub fn ext_name(ver_dir: &str, man: &serde_json::Value) -> String {
    let n = man["name"].as_str().unwrap_or("").to_string();
    if let Some(key) = n.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) {
        let key = key.to_lowercase();
        let dl = man["default_locale"].as_str().unwrap_or("en").to_string();
        for loc in [dl.as_str(), "en", "en_US", "es"] {
            let p = format!("{ver_dir}\\_locales\\{loc}\\messages.json");
            let Ok(txt) = std::fs::read_to_string(&p) else { continue };
            let Ok(j) = serde_json::from_str::<serde_json::Value>(txt.trim_start_matches('\u{feff}')) else { continue };
            if let Some(o) = j.as_object() {
                if let Some(v) = o.iter().find(|(k, _)| k.to_lowercase() == key) {
                    return v.1["message"].as_str().unwrap_or(&n).to_string();
                }
            }
        }
    }
    n
}

pub fn check(out: &mut Vec<Finding>) {
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let tcpip = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    if let Some(RegValue::Str(dbp)) = reg_val(Hive::Hklm, tcpip, "DataBasePath") {
        let exp = dbp.to_lowercase().replace("%systemroot%", &win.to_lowercase());
        if exp != format!("{}\\system32\\drivers\\etc", win.to_lowercase()) {
            out.push(finding(CAT, "Ruta del archivo hosts redirigida", Status::Fail, format!("DataBasePath = {dbp}"),
                "reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\" /v DataBasePath /t REG_EXPAND_SZ /d \"%SystemRoot%\\System32\\drivers\\etc\" /f"));
        }
    }
    let hp = format!("{win}\\System32\\drivers\\etc\\hosts");
    match std::fs::read(&hp) {
        Err(e) => out.push(finding(CAT, "No se puede leer el archivo hosts", Status::Fail, e.to_string(), format!("Comprueba permisos de {hp}"))),
        Ok(b) => {
            let lines = active_hosts(&String::from_utf8_lossy(&b));
            if lines.is_empty() {
                out.push(finding(CAT, "hosts limpio", Status::Ok, "Sin entradas activas.", ""));
            } else {
                out.push(finding(CAT, format!("hosts con {} entradas activas", lines.len()), Status::Warn, lines.iter().take(40).cloned().collect::<Vec<_>>().join("\n"),
                    format!("1) Abre el Bloc de notas como administrador\n2) Abre {hp}\n3) Borra las líneas anteriores (deja solo comentarios con #)\n4) Guarda\n5) ipconfig /flushdns")));
            }
        }
    }

    let prof = psj("Get-NetFirewallProfile | Select-Object Name,Enabled,@{n='In';e={[string]$_.DefaultInboundAction}},@{n='Out';e={[string]$_.DefaultOutboundAction}}");
    let enabled = |p: &serde_json::Value| p["Enabled"].as_bool().unwrap_or_else(|| p["Enabled"].as_i64() != Some(0));
    let desc = |p: &serde_json::Value| format!("{}: Enabled={}, Out={}", p["Name"].as_str().unwrap_or("?"), enabled(p), p["Out"].as_str().unwrap_or("?"));
    let bad: Vec<String> = prof.iter().filter(|p| p["Out"] == "Block" || !enabled(p)).map(|p| format!("Perfil {}", desc(p))).collect();
    if !bad.is_empty() {
        out.push(finding(CAT, "Firewall desactivado o con salida bloqueada", Status::Fail, bad.join("\n"),
            "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True\nSet-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow"));
    } else if !prof.is_empty() {
        out.push(finding(CAT, "Perfiles de firewall correctos", Status::Ok, prof.iter().map(desc).collect::<Vec<_>>().join("\n"), ""));
    }
    let rules = psj("Get-NetFirewallRule -Enabled True -Action Block -Direction Outbound -ErrorAction SilentlyContinue | ForEach-Object{ $a=$_ | Get-NetFirewallApplicationFilter; [pscustomobject]@{Name=$_.DisplayName;Group=[string]$_.Group;Program=[string]$a.Program} }");
    if rules.is_empty() {
        out.push(finding(CAT, "Sin reglas de firewall que bloqueen salida", Status::Ok, "", ""));
    } else {
        let re = Regex::new(r"(?i)java|minecraft|launcher|browser|chrome|brave|edge").unwrap();
        let java = rules.iter().any(|r| re.is_match(&format!("{}{}", r["Program"].as_str().unwrap_or(""), r["Name"].as_str().unwrap_or(""))));
        let nogroup = rules.iter().any(|r| r["Group"].as_str().unwrap_or("").is_empty());
        out.push(finding(CAT, format!("{} reglas de firewall que BLOQUEAN salida", rules.len()), if java || nogroup { Status::Warn } else { Status::Info },
            rules.iter().take(40).map(|r| format!("{}  ->  {}", r["Name"].as_str().unwrap_or(""), r["Program"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("\n"),
            "Elimina las que no reconozcas:\nRemove-NetFirewallRule -DisplayName \"NOMBRE\"\n(o wf.msc -> Reglas de salida)"));
    }

    // Opciones de Internet
    let is = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let pol_is = r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
    let mut probs = Vec::new();
    for hv in [Hive::Hkcu, Hive::Hklm] {
        let v = reg_values(hv, is).unwrap_or_default();
        let get = |n: &str| v.iter().find(|(k, _)| k == n).map(|(_, x)| x.clone());
        if get("ProxyEnable") == Some(RegValue::Dword(1)) {
            probs.push(format!("{}: proxy activo -> {}", hv.name(), get("ProxyServer").map_or("?".into(), |x| x.show())));
        }
        if let Some(RegValue::Str(u)) = get("AutoConfigURL").filter(|x| !matches!(x, RegValue::Str(s) if s.is_empty())) {
            probs.push(format!("{}: AutoConfigURL = {u}", hv.name()));
        }
        for z in 0..4 {
            for base in [is, pol_is] {
                if reg_val(hv, &format!(r"{base}\Zones\{z}"), "1803") == Some(RegValue::Dword(3)) {
                    probs.push(format!("{}\\{base}\\Zones\\{z}: 1803 = 3 (descargas de archivos BLOQUEADAS)", hv.name()));
                }
            }
        }
        for sub in ["Domains", "EscDomains"] {
            for (r, _n, v) in reg_tree(hv, &format!(r"{is}\ZoneMap\{sub}"), "") {
                if v == RegValue::Dword(4) {
                    probs.push(format!("{}: sitio en zona RESTRINGIDA -> {r}", hv.name()));
                }
            }
        }
    }
    if probs.is_empty() {
        out.push(finding(CAT, "Opciones de Internet correctas", Status::Ok, "Sin proxy, sin descargas bloqueadas ni sitios restringidos.", ""));
    } else {
        probs.truncate(40);
        out.push(finding(CAT, "Opciones de Internet modificadas", Status::Fail, probs.join("\n"),
            "Panel de control -> Opciones de Internet:\n - Conexiones -> Configuración de LAN -> desmarca el proxy\n - Seguridad -> «Restablecer todas las zonas al nivel predeterminado»\n - Seguridad -> Sitios restringidos -> Sitios -> elimina los de la lista\nO borra los valores con reg delete (ver rutas del detalle)."));
    }

    // Políticas de navegadores
    for (name, base) in [("Brave", r"Software\Policies\BraveSoftware\Brave"), ("Chrome", r"Software\Policies\Google\Chrome"), ("Edge", r"Software\Policies\Microsoft\Edge")] {
        let mut items = Vec::new();
        for hv in [Hive::Hkcu, Hive::Hklm] {
            for (r, n, v) in reg_tree(hv, base, "") {
                items.push(format!("{}\\{base}\\{r}\\{n} = {}", hv.name(), v.show()).replace("\\\\", "\\"));
            }
        }
        if items.is_empty() {
            out.push(finding(CAT, format!("{name}: sin políticas (URLBlocklist, descargas, extensiones forzadas)"), Status::Ok, "", ""));
        } else {
            out.push(finding(CAT, format!("{name}: políticas activas ({})", items.len()), Status::Warn, items.iter().take(30).cloned().collect::<Vec<_>>().join("\n"),
                format!("Si NO son de tu empresa/colegio, bórralas:\nreg delete \"HKCU\\{base}\" /f\nreg delete \"HKLM\\{base}\" /f\nReinicia el navegador y comprueba {}://policy", name.to_lowercase())));
        }
    }

    // Extensiones Chromium
    let la = std::env::var("LOCALAPPDATA").unwrap_or_default();
    for (bn, root) in [("Brave", format!("{la}\\BraveSoftware\\Brave-Browser\\User Data")), ("Chrome", format!("{la}\\Google\\Chrome\\User Data")), ("Edge", format!("{la}\\Microsoft\\Edge\\User Data"))] {
        if !std::path::Path::new(&root).is_dir() {
            continue;
        }
        let (mut total, mut flagged, mut hard) = (0, Vec::new(), false);
        let mut profiles = vec![format!("{root}\\Default")];
        profiles.extend(glob::glob(&format!("{root}\\Profile *")).into_iter().flatten().flatten().map(|p| p.to_string_lossy().into_owned()));
        for prof in profiles {
            for ext in glob::glob(&format!("{prof}\\Extensions\\*")).into_iter().flatten().flatten() {
                let mut vers: Vec<_> = glob::glob(&format!("{}\\*", ext.display())).into_iter().flatten().flatten().collect();
                vers.sort();
                let Some(ver) = vers.last() else { continue };
                let Ok(txt) = std::fs::read_to_string(ver.join("manifest.json")) else { continue };
                let Ok(man) = serde_json::from_str::<serde_json::Value>(txt.trim_start_matches('\u{feff}')) else { continue };
                total += 1;
                let perms: BTreeSet<String> = ["permissions", "host_permissions"].iter().filter_map(|k| man[*k].as_array()).flatten().filter_map(|p| p.as_str().map(String::from)).collect();
                let (hit, h) = risky_permissions(&perms);
                if !hit.is_empty() {
                    let id = ext.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    flagged.push(format!("{} [{id}] -> {}", ext_name(&ver.to_string_lossy(), &man), hit.join(", ")));
                    hard |= h;
                }
            }
        }
        if flagged.is_empty() {
            out.push(finding(CAT, format!("{bn}: extensiones sin permisos de riesgo"), Status::Ok, format!("{total} extensiones revisadas"), ""));
        } else {
            out.push(finding(CAT, format!("{bn}: {} extensiones con permisos para bloquear/filtrar webs o descargas", flagged.len()), if hard { Status::Warn } else { Status::Info },
                flagged.iter().take(30).cloned().collect::<Vec<_>>().join("\n"),
                format!("Es normal en bloqueadores de anuncios y gestores de scripts (uBlock, AdBlock, Tampermonkey...). Solo asegúrate de reconocer cada una: abre {}://extensions y elimina las que no sepas qué son.", bn.to_lowercase())));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_ignores_comments_and_blanks() {
        let t = "# comentario\n\n127.0.0.1 localhost\n  # otro\n0.0.0.0 anticheat.example\n";
        assert_eq!(active_hosts(t), vec!["127.0.0.1 localhost", "0.0.0.0 anticheat.example"]);
        assert!(active_hosts("# solo\n").is_empty());
    }

    #[test]
    fn risky_permissions_flags_blockers() {
        let p: BTreeSet<String> = ["storage", "downloads", "proxy"].iter().map(|s| s.to_string()).collect();
        let (hit, hard) = risky_permissions(&p);
        assert_eq!(hit, vec!["downloads", "proxy"]);
        assert!(hard);
        let p: BTreeSet<String> = ["downloads"].iter().map(|s| s.to_string()).collect();
        assert!(!risky_permissions(&p).1);
    }

    #[test]
    fn ext_name_plain_when_no_msg_key() {
        let man = serde_json::json!({"name": "uBlock Origin"});
        assert_eq!(ext_name("C:\\nada", &man), "uBlock Origin");
        let man = serde_json::json!({"name": "__MSG_appName__"});
        assert_eq!(ext_name("C:\\no\\existe", &man), "__MSG_appName__");
    }
}
