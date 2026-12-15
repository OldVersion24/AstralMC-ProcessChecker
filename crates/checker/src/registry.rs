//! Reglas de registro de la v0.4. La decisión es pura (`is_bad`); la lectura está en `reg`.
use crate::reg::{reg_subkeys, reg_val, reg_values, Hive, RegValue};
use crate::services::reg_set;
use crate::util::{now_secs, unix_to_utc};
use astral_core::{Finding, Status};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Debe valer uno de `vals`.
    Must,
    /// No puede valer ninguno de `vals`.
    Bad,
    /// No debe existir.
    Absent,
}

pub struct Rule {
    pub hive: Hive,
    pub path: String,
    pub name: &'static str,
    pub mode: Mode,
    pub vals: &'static [u32],
    pub sev: Status,
    pub why: &'static str,
    pub fix: String,
}

pub fn reg_del(hive: &str, path: &str, name: &str) -> String {
    format!("reg delete \"{hive}\\{path}\" /v {name} /f")
}

pub fn is_bad(mode: Mode, vals: &[u32], v: Option<&RegValue>) -> bool {
    let n = v.and_then(RegValue::as_u32);
    match mode {
        Mode::Must => !n.is_some_and(|x| vals.contains(&x)),
        Mode::Bad => n.is_some_and(|x| vals.contains(&x)),
        Mode::Absent => v.is_some(),
    }
}

const PF: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
const EXPP: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
const DEF_FIX: &str = "Windows Security -> Protección antivirus y contra amenazas -> activa la protección en tiempo real.\n";

fn rule(hive: Hive, path: &str, name: &'static str, mode: Mode, vals: &'static [u32], sev: Status, why: &'static str, fix: String) -> Rule {
    Rule { hive, path: path.into(), name, mode, vals, sev, why, fix }
}

pub fn rules() -> Vec<Rule> {
    use Hive::*;
    use Mode::*;
    use Status::*;
    let mut r = vec![
        rule(Hklm, PF, "EnablePrefetcher", Must, &[3], Fail, "El Prefetch debe estar en 3. Con 0, 1 o 2 Windows no registra todas las ejecuciones y se pierde evidencia.", format!("{}\nReinicia el PC después.", reg_set("HKLM", PF, "EnablePrefetcher", 3))),
        rule(Hklm, PF, "EnableSuperfetch", Bad, &[0], Warn, "Superfetch/Prefetch de arranque desactivado.", format!("{}\nReinicia el PC.", reg_set("HKLM", PF, "EnableSuperfetch", 3))),
    ];
    let sbl = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging";
    r.push(rule(Hklm, sbl, "EnableScriptBlockLogging", Bad, &[0], Warn, "ScriptBlockLogging desactivado por política: PowerShell deja de registrar scripts.", format!("{}\n(o ponlo a 1)", reg_del("HKLM", sbl, "EnableScriptBlockLogging"))));
    let ml = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging";
    r.push(rule(Hklm, ml, "EnableModuleLogging", Bad, &[0], Warn, "ModuleLogging desactivado por política.", reg_del("HKLM", ml, "EnableModuleLogging")));
    let def_p = r"SOFTWARE\Policies\Microsoft\Windows Defender";
    let def_rtp_p = format!(r"{def_p}\Real-Time Protection");
    let def_rtp = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection";
    for n in ["DisableAntiSpyware", "DisableAntiVirus"] {
        r.push(rule(Hklm, def_p, n, Bad, &[1], Warn, "Defender desactivado por política (ignora esto si usas otro antivirus).", format!("{DEF_FIX}{}", reg_del("HKLM", def_p, n))));
    }
    for n in ["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable"] {
        r.push(rule(Hklm, &def_rtp_p, n, Bad, &[1], Warn, "Protección de Defender desactivada por política.", format!("{DEF_FIX}{}", reg_del("HKLM", &def_rtp_p, n))));
        r.push(rule(Hklm, def_rtp, n, Bad, &[1], Warn, "Protección de Defender desactivada (puede estar protegida por Tamper Protection).", DEF_FIX.to_string()));
    }
    let cp = r"SOFTWARE\Microsoft\Command Processor";
    r.push(rule(Hklm, cp, "AutoRun", Absent, &[], Fail, "CMD ejecuta un comando automático (AutoRun) cada vez que se abre.", reg_del("HKLM", cp, "AutoRun")));
    let cpu = r"Software\Microsoft\Command Processor";
    r.push(rule(Hkcu, cpu, "AutoRun", Absent, &[], Fail, "CMD ejecuta un comando automático (AutoRun) cada vez que se abre.", reg_del("HKCU", cpu, "AutoRun")));
    let sysp = r"Software\Policies\Microsoft\Windows\System";
    r.push(rule(Hkcu, sysp, "DisableCMD", Bad, &[1, 2], Fail, "El símbolo del sistema está bloqueado por política.", reg_del("HKCU", sysp, "DisableCMD")));
    r.push(rule(Hkcu, EXPP, "DisallowRun", Bad, &[1], Fail, "Hay programas bloqueados por política (DisallowRun).", format!("{}\nreg delete \"HKCU\\{EXPP}\\DisallowRun\" /f", reg_del("HKCU", EXPP, "DisallowRun"))));
    let polsys = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";
    r.push(rule(Hkcu, polsys, "DisableRegistryTools", Bad, &[1, 2], Fail, "El editor del registro está bloqueado.", reg_del("HKCU", polsys, "DisableRegistryTools")));
    r.push(rule(Hkcu, polsys, "DisableTaskMgr", Bad, &[1], Fail, "El Administrador de tareas está bloqueado.", reg_del("HKCU", polsys, "DisableTaskMgr")));
    for (ch, why) in [("Microsoft-Windows-PowerShell/Operational", ()), ("Security", ()), ("System", ())] {
        let _ = why;
        let p = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\{ch}");
        let why: &'static str = Box::leak(format!("El canal de eventos «{ch}» está desactivado.").into_boxed_str());
        r.push(rule(Hklm, &p, "Enabled", Bad, &[0], Fail, why, format!("wevtutil sl \"{ch}\" /e:true")));
    }
    r
}

fn f(title: impl Into<String>, status: Status, detail: impl Into<String>, fix: impl Into<String>) -> Finding {
    Finding { cat: "Registro".into(), title: title.into(), status, detail: detail.into(), fix: fix.into() }
}

pub fn current_sid() -> Option<String> {
    let (_, o) = crate::util::run("whoami", &["/user", "/fo", "csv", "/nh"]);
    o.trim().split(',').nth(1).map(|s| s.trim().trim_matches('"').to_string()).filter(|s| s.starts_with("S-1-"))
}

pub fn check(out: &mut Vec<Finding>) {
    let mut oks = Vec::new();
    for r in rules() {
        let v = reg_val(r.hive, &r.path, r.name);
        let full = format!("{}\\{}\\{}", r.hive.name(), r.path, r.name);
        if is_bad(r.mode, r.vals, v.as_ref()) {
            let exp = match r.mode {
                Mode::Must => format!("debe valer {:?}", r.vals),
                Mode::Bad => format!("no puede valer {:?}", r.vals),
                Mode::Absent => "no debe existir".into(),
            };
            let shown = v.as_ref().map_or("None".into(), RegValue::show);
            out.push(f(format!("{} incorrecto", r.name), r.sev, format!("{full} = {shown} ({exp}). {}", r.why), r.fix));
        } else {
            oks.push(format!("{} = {}", r.name, v.as_ref().map_or("None".into(), RegValue::show)));
        }
    }
    out.push(f(format!("{} reglas de registro en orden", oks.len()), Status::Ok, oks.join("\n"), ""));

    // Image File Execution Options (hijack de ejecutables)
    let ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let mut bad = Vec::new();
    for sk in reg_subkeys(Hive::Hklm, ifeo).unwrap_or_default() {
        for (k, v) in reg_values(Hive::Hklm, &format!("{ifeo}\\{sk}")).unwrap_or_default() {
            if ["Debugger", "GlobalFlag", "VerifierDlls"].contains(&k.as_str()) {
                bad.push(format!("{sk}: {k} = {}", v.show()));
            }
        }
    }
    if bad.is_empty() {
        out.push(f("Image File Execution Options limpio", Status::Ok, "", ""));
    } else {
        out.push(f("Image File Execution Options modificado", Status::Fail, bad.join("\n"),
            format!("Borra el valor en regedit o con:\nreg delete \"HKLM\\{ifeo}\\<programa>\" /v Debugger /f")));
    }

    // DisallowRun (lista de programas bloqueados)
    if let Some(dr) = reg_values(Hive::Hkcu, &format!(r"{EXPP}\DisallowRun")).filter(|v| !v.is_empty()) {
        out.push(f("Programas bloqueados (DisallowRun)", Status::Fail,
            dr.iter().map(|(k, v)| format!("{k} = {}", v.show())).collect::<Vec<_>>().join("\n"),
            format!("reg delete \"HKCU\\{EXPP}\\DisallowRun\" /f\n{}", reg_del("HKCU", EXPP, "DisallowRun"))));
    }

    // OpenSavePidlMRU
    let mru = reg_subkeys(Hive::Hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU").unwrap_or_default();
    if mru.is_empty() {
        out.push(f("OpenSavePidlMRU vacío o inexistente", Status::Warn,
            "Este historial se rellena con el uso normal; si está vacío puede haberse limpiado.",
            "No se puede 'arreglar': se rellena solo con el uso. Si lo limpiaste tú, avísalo al staff."));
    } else {
        out.push(f("OpenSavePidlMRU con datos", Status::Ok, format!("{} subclaves", mru.len()), ""));
    }

    // BAM
    if let Some(sid) = current_sid() {
        let mut found = false;
        for base in [r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", r"SYSTEM\CurrentControlSet\Services\bam\UserSettings"] {
            let Some(sids) = reg_subkeys(Hive::Hklm, base) else { continue };
            found = true;
            let mine = sids.contains(&sid).then(|| reg_values(Hive::Hklm, &format!("{base}\\{sid}"))).flatten();
            let n = mine.as_ref().map_or(0, |m| m.iter().filter(|(k, _)| k != "Version" && k != "SequenceNumber").count());
            if n == 0 {
                out.push(f("BAM sin entradas para tu usuario", Status::Warn,
                    format!("{base}\\{sid}: {n} entradas. BAM guarda la última ejecución de cada programa; vacío = posible limpieza."),
                    "No hay arreglo técnico (se rellena al usar el PC). Si fue accidental, avísalo al staff."));
            } else {
                out.push(f("BAM con datos", Status::Ok, format!("{n} ejecutables registrados"), ""));
            }
            break;
        }
        if !found {
            out.push(f("BAM no encontrado en el registro", Status::Fail, "No existe Services\\bam\\State\\UserSettings.",
                format!("{}\nReinicia el PC.", reg_set("HKLM", r"SYSTEM\CurrentControlSet\Services\bam", "Start", 1))));
        }
    }

    // Instalación reciente de Windows
    if let Some(RegValue::Dword(t)) = reg_val(Hive::Hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallDate") {
        let days = (now_secs() - i64::from(t)) / 86400;
        let recent = days < 7;
        out.push(f("Fecha de instalación de Windows", if recent { Status::Warn } else { Status::Info },
            format!("{} (hace {days} días).{}", unix_to_utc(i64::from(t)), if recent { " Una instalación o reseteo muy reciente borra el historial de Windows." } else { "" }),
            if recent { "Si reinstalaste/reseteaste Windows hace poco, avísalo al staff antes de la SS." } else { "" }));
    }

    // Tamaño y ruta de los logs de eventos
    let mut probs = Vec::new();
    for lg in ["Security", "System", "Application"] {
        let vals = reg_values(Hive::Hklm, &format!(r"SYSTEM\CurrentControlSet\Services\EventLog\{lg}")).unwrap_or_default();
        for (k, v) in &vals {
            match (k.as_str(), v) {
                ("MaxSize", RegValue::Dword(ms)) if *ms < 1_048_576 => probs.push(format!("{lg}: MaxSize = {ms} bytes (muy pequeño, el log se sobrescribe enseguida)")),
                ("File", RegValue::Str(p)) if !p.to_lowercase().contains("winevt\\logs") => probs.push(format!("{lg}: File = {p} (ruta no estándar)")),
                _ => {}
            }
        }
    }
    if probs.is_empty() {
        out.push(f("Configuración de logs de eventos correcta", Status::Ok, "", ""));
    } else {
        out.push(f("Logs de eventos con configuración sospechosa", Status::Fail, probs.join("\n"),
            "wevtutil sl Security /ms:20971520\nwevtutil sl System /ms:20971520\nwevtutil sl Application /ms:20971520"));
    }

    // Defender: exclusiones (solo registro; sin PowerShell)
    let mut ex = Vec::new();
    for sub in ["Paths", "Processes", "Extensions"] {
        for (n, _) in reg_values(Hive::Hklm, &format!(r"SOFTWARE\Microsoft\Windows Defender\Exclusions\{sub}")).unwrap_or_default() {
            ex.push(format!("{sub}: {n}"));
        }
    }
    if ex.is_empty() {
        out.push(f("Sin exclusiones de Defender", Status::Ok, "", ""));
    } else {
        ex.truncate(40);
        out.push(f("Exclusiones de Windows Defender", Status::Warn, ex.join("\n"),
            "Windows Security -> Protección antivirus -> Administrar la configuración -> Exclusiones -> quita las que no reconozcas.\nO en PowerShell (admin): Remove-MpPreference -ExclusionPath 'RUTA'"));
    }

    // FileSystem (informativo)
    let fs = reg_values(Hive::Hklm, r"SYSTEM\CurrentControlSet\Control\FileSystem").unwrap_or_default();
    let keys: Vec<String> = fs.iter().filter(|(k, _)| ["NtfsDisableLastAccessUpdate", "NtfsDisable8dot3NameCreation", "NtfsMftZoneReservation"].contains(&k.as_str())).map(|(k, v)| format!("{k} = {}", v.show())).collect();
    out.push(f("FileSystem (informativo)", Status::Info, if keys.is_empty() { "Sin valores relevantes".into() } else { keys.join("\n") }, ""));

    // Shell Icons (informativo)
    if let Some(si) = reg_values(Hive::Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons").filter(|v| !v.is_empty()) {
        out.push(f("Shell Icons con valores", Status::Info, si.iter().map(|(k, v)| format!("{k} = {}", v.show())).collect::<Vec<_>>().join("\n"), ""));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: u32) -> RegValue { RegValue::Dword(n) }

    #[test]
    fn must_requires_listed_value_and_missing_is_bad() {
        assert!(!is_bad(Mode::Must, &[3], Some(&d(3))));
        assert!(is_bad(Mode::Must, &[3], Some(&d(1))));
        assert!(is_bad(Mode::Must, &[3], None));
        assert!(is_bad(Mode::Must, &[3], Some(&RegValue::Str("3".into()))));
    }

    #[test]
    fn bad_flags_only_listed_values() {
        assert!(is_bad(Mode::Bad, &[1, 2], Some(&d(2))));
        assert!(!is_bad(Mode::Bad, &[1, 2], Some(&d(0))));
        assert!(!is_bad(Mode::Bad, &[1], None));
    }

    #[test]
    fn absent_flags_any_existing_value() {
        assert!(is_bad(Mode::Absent, &[], Some(&RegValue::Str("cmd /c x".into()))));
        assert!(!is_bad(Mode::Absent, &[], None));
    }

    #[test]
    fn rules_table_matches_v04() {
        let r = rules();
        assert_eq!(r.len(), 2 + 1 + 1 + 2 + 10 + 2 + 1 + 1 + 2 + 3);
        let p = r.iter().find(|x| x.name == "EnablePrefetcher").unwrap();
        assert_eq!((p.mode, p.vals, p.sev), (Mode::Must, &[3][..], Status::Fail));
        assert!(p.fix.contains("reg add \"HKLM\\SYSTEM") && p.fix.contains("Reinicia el PC"));
    }
}
