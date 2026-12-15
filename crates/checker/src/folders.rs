//! Carpetas y permisos: ACL (vía PowerShell, sin API nativa razonable), contenido y Papelera.
use crate::reg::{reg_val, Hive};
use crate::util::{ago, filetime_to_unix, finding, now_secs, psj, psq, unix_to_utc};
use astral_core::{Finding, Status};
use serde_json::Value;
use std::{collections::HashMap, time::UNIX_EPOCH};

const CAT: &str = "Carpetas y permisos";
pub const ACL_FIX: &str = "Clic derecho -> Propiedades -> Seguridad -> Opciones avanzadas -> quita las entradas «Denegar».\nAtajo (CMD admin):  icacls \"{p}\" /reset";
const OWNER_OK_PREFIX: [&str; 3] = ["S-1-5-18", "S-1-5-32-544", "S-1-5-80-"];

const ACL_PS: &str = r#"
foreach($p in @(@@ARR@@)){
 if(-not (Test-Path -LiteralPath $p)){ [pscustomobject]@{Path=$p;Exists=$false}; continue }
 $i=Get-Item -LiteralPath $p -Force
 try{ $a=Get-Acl -LiteralPath $p; $own=$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  $deny=@($a.Access | Where-Object {$_.AccessControlType -eq 'Deny'} | ForEach-Object { '{0} -> {1}' -f $_.IdentityReference,$_.FileSystemRights })
 }catch{ $own='?'; $deny=@() }
 [pscustomobject]@{Path=$p;Exists=$true;IsDir=$i.PSIsContainer;AttrInt=[int]$i.Attributes;Owner=$own;Deny=$deny;
  Created=$i.CreationTime.ToUniversalTime().ToString('s');Modified=$i.LastWriteTime.ToUniversalTime().ToString('s')}
}"#;

#[derive(Debug, Default, Clone)]
pub struct AclInfo {
    pub exists: bool,
    pub is_dir: bool,
    pub attr: u32,
    pub owner: String,
    pub deny: Vec<String>,
    pub created: String,
    pub modified: String,
}

impl AclInfo {
    fn from_json(v: &Value) -> AclInfo {
        let deny = match &v["Deny"] {
            Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
            Value::String(s) => vec![s.clone()],
            _ => vec![],
        };
        AclInfo {
            exists: v["Exists"].as_bool().unwrap_or(false),
            is_dir: v["IsDir"].as_bool().unwrap_or(false),
            attr: v["AttrInt"].as_u64().unwrap_or(0) as u32,
            owner: v["Owner"].as_str().unwrap_or("?").into(),
            deny,
            created: v["Created"].as_str().unwrap_or("").into(),
            modified: v["Modified"].as_str().unwrap_or("").into(),
        }
    }
}

pub fn acl_info(paths: &[String]) -> HashMap<String, AclInfo> {
    if paths.is_empty() {
        return HashMap::new();
    }
    let arr = paths.iter().map(|p| psq(p)).collect::<Vec<_>>().join(",");
    psj(&ACL_PS.replace("@@ARR@@", &arr))
        .iter()
        .filter_map(|r| Some((r["Path"].as_str()?.to_lowercase(), AclInfo::from_json(r))))
        .collect()
}

pub fn acl_issues(i: &AclInfo, user_sid: &str) -> Vec<(Status, String)> {
    let mut out = Vec::new();
    if !i.exists {
        return out;
    }
    for d in &i.deny {
        out.push((Status::Fail, format!("Permiso «Denegar»: {d}")));
    }
    if i.attr & 0x400 != 0 {
        out.push((Status::Fail, "Es un enlace/junction (REPARSE_POINT): puede estar redirigida a otra ruta.".into()));
    }
    if i.attr & 0x1 != 0 && !i.is_dir {
        out.push((Status::Fail, "Archivo de solo lectura (impide que se escriba/actualice).".into()));
    }
    if i.owner != "?" && !OWNER_OK_PREFIX.iter().any(|p| i.owner.starts_with(p)) && i.owner != user_sid {
        out.push((Status::Warn, format!("Propietario inesperado (SID {}).", i.owner)));
    }
    out
}

pub fn worst(issues: &[(Status, String)]) -> Status {
    issues.iter().map(|(s, _)| *s).max().unwrap_or(Status::Ok)
}

pub struct Stats {
    pub n: usize,
    pub matching: usize,
    pub newest: Option<i64>,
    pub oldest: Option<i64>,
    pub future: usize,
}

pub fn folder_stats(path: &str, ext: Option<&str>) -> Option<Stats> {
    let now = now_secs();
    let mut s = Stats { n: 0, matching: 0, newest: None, oldest: None, future: 0 };
    for e in std::fs::read_dir(path).ok()? {
        let Ok(e) = e else { continue };
        let Ok(m) = e.metadata().and_then(|m| m.modified()) else { continue };
        let t = m.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        s.n += 1;
        if ext.is_some_and(|x| e.file_name().to_string_lossy().to_lowercase().ends_with(x)) {
            s.matching += 1;
        }
        s.newest = Some(s.newest.map_or(t, |n| n.max(t)));
        s.oldest = Some(s.oldest.map_or(t, |o| o.min(t)));
        if t > now + 300 {
            s.future += 1;
        }
    }
    Some(s)
}

fn fmt(t: Option<i64>) -> String {
    t.map_or("?".into(), |t| unix_to_utc(t).replace('T', " ").trim_end_matches('Z').chars().take(16).collect())
}

pub fn check(out: &mut Vec<Finding>, user_sid: &str) {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let appdata = env("APPDATA");
    let j = |parts: &[&str]| parts.iter().fold(String::new(), |a, p| if a.is_empty() { p.to_string() } else { format!("{a}\\{p}") });
    let folders: Vec<(&str, String, &str)> = vec![
        ("Prefetch", j(&[&win, "Prefetch"]), "pf"),
        ("Windows\\Temp", j(&[&win, "Temp"]), "temp"),
        ("%TEMP%", env("TEMP"), "temp"),
        ("Recent (shell:recent)", j(&[&appdata, "Microsoft", "Windows", "Recent"]), "recent"),
        ("Jumplist Automatic", j(&[&appdata, "Microsoft", "Windows", "Recent", "AutomaticDestinations"]), "jump"),
        ("Jumplist Custom", j(&[&appdata, "Microsoft", "Windows", "Recent", "CustomDestinations"]), "jump"),
        ("Logs de eventos (winevt)", j(&[&win, "System32", "winevt", "Logs"]), "acl"),
        ("Carpeta del hosts", j(&[&win, "System32", "drivers", "etc"]), "acl"),
        ("PSReadLine", j(&[&appdata, "Microsoft", "Windows", "PowerShell", "PSReadLine"]), "acl"),
        (".minecraft", j(&[&appdata, ".minecraft"]), "acl"),
    ];
    let acls = acl_info(&folders.iter().filter(|f| !f.1.is_empty()).map(|f| f.1.clone()).collect::<Vec<_>>());
    let pf = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
    let prefetcher = reg_val(Hive::Hklm, pf, "EnablePrefetcher").and_then(|v| v.as_u32());
    for (label, path, kind) in &folders {
        if path.is_empty() {
            continue;
        }
        let info = acls.get(&path.to_lowercase()).filter(|i| i.exists);
        let Some(info) = info else {
            let sev = if *kind == "pf" { Status::Fail } else if *label == ".minecraft" { Status::Info } else { Status::Warn };
            out.push(finding(CAT, format!("{label}: no existe"), sev, path.as_str(), if *kind != "acl" { "Si la borraste, recréala y reinicia." } else { "" }));
            continue;
        };
        let mut issues = acl_issues(info, user_sid);
        let mut fixes: Vec<String> = Vec::new();
        let afix = ACL_FIX.replace("{p}", path);
        if issues.iter().any(|(s, _)| *s == Status::Fail) || issues.iter().any(|(_, t)| t.contains("Propietario")) {
            fixes.push(afix.clone());
        }
        let mut detail = vec![path.clone()];
        if *kind != "acl" {
            match folder_stats(path, if *kind == "pf" { Some(".pf") } else { None }) {
                None => {
                    issues.push((Status::Fail, "No se puede leer la carpeta (acceso denegado).".into()));
                    fixes.push(afix);
                }
                Some(st) => {
                    detail.push(format!("{} elementos · más reciente {} · más antiguo {}", st.n, fmt(st.newest), fmt(st.oldest)));
                    if st.future > 0 {
                        issues.push((Status::Warn, format!("{} elementos con fecha FUTURA (posible manipulación del reloj).", st.future)));
                        fixes.push("w32tm /resync   (y no vuelvas a cambiar la hora manualmente)".into());
                    }
                    if *kind == "pf" {
                        detail.push(format!("{} archivos .pf", st.matching));
                        if prefetcher == Some(3) && st.matching == 0 {
                            issues.push((Status::Fail, "Prefetch activo pero SIN archivos .pf: carpeta vaciada.".into()));
                            fixes.push("Se regenera solo al usar el PC. Si la vaciaste, avísalo al staff.".into());
                        } else if st.matching < 20 {
                            issues.push((Status::Warn, format!("Solo {} .pf (lo normal son cientos): posible limpieza reciente.", st.matching)));
                        }
                        if st.newest.is_some_and(|n| now_secs() - n > 6 * 3600) {
                            issues.push((Status::Warn, format!("El .pf más reciente es {}: el Prefetch no se está actualizando.", ago(st.newest.unwrap()))));
                            fixes.push(format!("{}\nsc config SysMain start= auto\nnet start SysMain\nReinicia el PC.", crate::services::reg_set("HKLM", pf, "EnablePrefetcher", 3)));
                        }
                    } else if (*kind == "recent" || *kind == "jump") && st.n == 0 {
                        issues.push((Status::Warn, "Carpeta vacía: puede haberse limpiado el historial reciente.".into()));
                    }
                }
            }
        }
        fixes.dedup();
        detail.extend(issues.iter().map(|(_, t)| t.clone()));
        out.push(finding(CAT, *label, worst(&issues), detail.join("\n"), fixes.join("\n\n")));
    }
    recycle(out);
}

/// Un archivo `$I` de la Papelera → (fecha de borrado en segundos Unix, ruta original).
pub fn parse_recycle_i(d: &[u8]) -> Option<(i64, String)> {
    if d.len() < 28 {
        return None;
    }
    let ver = i64::from_le_bytes(d[..8].try_into().ok()?);
    let ft = u64::from_le_bytes(d[16..24].try_into().ok()?);
    let bytes: &[u8] = if ver == 2 {
        let ln = i32::from_le_bytes(d[24..28].try_into().ok()?).max(0) as usize;
        d.get(28..(28 + ln * 2).min(d.len()))?
    } else {
        d.get(24..d.len().min(544))?
    };
    let u: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some((filetime_to_unix(ft), String::from_utf16_lossy(&u).trim_matches('\0').to_string()))
}

fn recycle(out: &mut Vec<Finding>) {
    let root = format!("{}\\$Recycle.Bin", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()));
    let Ok(dirs) = std::fs::read_dir(&root) else {
        out.push(finding(CAT, "Papelera de reciclaje", Status::Info, "No se pudo leer (¿administrador?).", ""));
        return;
    };
    let limit = now_secs() - 3 * 86400;
    let mut lines: Vec<(i64, String)> = Vec::new();
    for sd in dirs.flatten() {
        let Ok(files) = std::fs::read_dir(sd.path()) else { continue };
        for f in files.flatten() {
            if !f.file_name().to_string_lossy().starts_with("$I") {
                continue;
            }
            let Ok(data) = std::fs::read(f.path()) else { continue };
            if let Some((when, p)) = parse_recycle_i(&data[..data.len().min(700)]) {
                if when > limit {
                    lines.push((when, p));
                }
            }
        }
    }
    lines.sort_by(|a, b| b.cmp(a));
    let sus = lines.iter().filter(|(_, p)| [".exe", ".dll", ".jar", ".sys", ".bat", ".ps1", ".cmd"].iter().any(|e| p.to_lowercase().ends_with(e))).count();
    let body = lines.iter().take(25).map(|(w, p)| format!("{}  {p}", fmt(Some(*w)))).collect::<Vec<_>>().join("\n");
    out.push(finding(CAT, "Papelera: elementos borrados en los últimos 3 días", if sus > 0 { Status::Warn } else { Status::Info },
        format!("{} elementos, {sus} ejecutables/scripts.\n{body}", lines.len()),
        if sus > 0 { "Informativo. Que sea tuyo y lo reconozcas es normal; el staff puede preguntar por ellos." } else { "" }));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> AclInfo {
        AclInfo { exists: true, owner: "S-1-5-18".into(), ..Default::default() }
    }

    #[test]
    fn clean_folder_has_no_issues() {
        assert!(acl_issues(&base(), "S-1-5-21-1").is_empty());
    }

    #[test]
    fn deny_junction_readonly_and_owner() {
        let mut i = base();
        i.deny = vec!["Everyone -> Delete".into()];
        i.attr = 0x400 | 0x1;
        i.owner = "S-1-5-21-999".into();
        let r = acl_issues(&i, "S-1-5-21-1");
        assert_eq!(r.len(), 4);
        assert_eq!(worst(&r), Status::Fail);
        assert!(r[0].1.contains("Denegar"));
        assert_eq!(r[3].0, Status::Warn);
        i.owner = "S-1-5-21-1".into();
        assert_eq!(acl_issues(&i, "S-1-5-21-1").len(), 3);
        i.is_dir = true; // en una carpeta, solo lectura no cuenta
        assert_eq!(acl_issues(&i, "S-1-5-21-1").len(), 2);
    }

    #[test]
    fn missing_path_has_no_issues() {
        assert!(acl_issues(&AclInfo::default(), "x").is_empty());
    }

    #[test]
    fn recycle_v2_entry() {
        let mut d = vec![0u8; 28];
        d[0] = 2;
        d[16..24].copy_from_slice(&(133_444_736_000_000_000u64).to_le_bytes());
        let name: Vec<u16> = "C:\\a.exe\0".encode_utf16().collect();
        d[24..28].copy_from_slice(&(name.len() as i32).to_le_bytes());
        for c in name { d.extend(c.to_le_bytes()); }
        assert_eq!(parse_recycle_i(&d), Some((1_700_000_000, "C:\\a.exe".into())));
        assert_eq!(parse_recycle_i(&[0; 5]), None);
    }
}
