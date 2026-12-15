//! Los 9 servicios obligatorios. La decisión es una función pura (`evaluate`);
//! la lectura del SCM está en `scm`.
use crate::reg::{reg_val, Hive, RegValue};
use astral_core::{Finding, Status};
use std::cmp::max;

pub struct Spec {
    pub name: &'static str,
    pub dll: Option<&'static str>,
    pub starts: &'static [&'static str],
    pub sev: Status,
    pub sc_arg: &'static str,
    pub start_num: u32,
}

pub const SVC: [Spec; 9] = [
    Spec { name: "bam", dll: None, starts: &["System", "Boot"], sev: Status::Fail, sc_arg: "System", start_num: 1 },
    Spec { name: "PcaSvc", dll: Some("pcasvc.dll"), starts: &["Auto", "Manual"], sev: Status::Warn, sc_arg: "auto", start_num: 2 },
    Spec { name: "SysMain", dll: Some("sysmain.dll"), starts: &["Auto"], sev: Status::Fail, sc_arg: "auto", start_num: 2 },
    Spec { name: "BFE", dll: Some("bfe.dll"), starts: &["Auto"], sev: Status::Fail, sc_arg: "auto", start_num: 2 },
    Spec { name: "DiagTrack", dll: Some("diagtrack.dll"), starts: &["Auto"], sev: Status::Fail, sc_arg: "auto", start_num: 2 },
    Spec { name: "DPS", dll: Some("dps.dll"), starts: &["Auto"], sev: Status::Fail, sc_arg: "auto", start_num: 2 },
    Spec { name: "DcomLaunch", dll: Some("rpcss.dll"), starts: &["Auto"], sev: Status::Fail, sc_arg: "auto", start_num: 2 },
    Spec { name: "EventLog", dll: Some("wevtsvc.dll"), starts: &["Auto"], sev: Status::Fail, sc_arg: "auto", start_num: 2 },
    Spec { name: "PlugPlay", dll: Some("umpnpmgr.dll"), starts: &["Auto", "Manual"], sev: Status::Fail, sc_arg: "demand", start_num: 3 },
];

#[derive(Debug, Clone)]
pub struct SvcInfo {
    pub state: String,      // "Running", "Stopped", ...
    pub start_mode: String, // "Boot", "System", "Auto", "Manual", "Disabled"
    pub pid: u32,
    pub path: String,
}

pub struct Eval {
    pub status: Status,
    pub issues: Vec<String>,
    pub fixes: Vec<String>,
}

pub fn reg_set(hive: &str, path: &str, name: &str, data: u32) -> String {
    format!("reg add \"{hive}\\{path}\" /v {name} /t REG_DWORD /d {data} /f")
}

/// Sustituye `%SystemRoot%` (sin distinguir mayúsculas) y pasa a minúsculas.
pub fn expand_sysroot(s: &str, sysroot: &str) -> String {
    let l = s.to_lowercase();
    match l.find("%systemroot%") {
        Some(i) => format!("{}{}{}", &l[..i], sysroot.to_lowercase(), &l[i + 12..]),
        None => l,
    }
}

/// `service_dll`: valor de `Parameters\ServiceDll`. `modules`: DLL cargadas en el
/// proceso del servicio (en minúsculas), o `None` si Windows no deja leerlas.
pub fn evaluate(sp: &Spec, info: &SvcInfo, service_dll: Option<&str>, modules: Option<&[String]>, sysroot: &str) -> Eval {
    let mut issues = Vec::new();
    let mut fixes: Vec<String> = Vec::new();
    let key = format!("SYSTEM\\CurrentControlSet\\Services\\{}", sp.name);
    let fixc = format!(
        "sc config {n} start= {a}\nnet start {n}\nSi da «acceso denegado»:\n{r}\nDespués, SIEMPRE: reinicia el PC y vuelve a ejecutar AstralChecks.",
        n = sp.name, a = sp.sc_arg, r = reg_set("HKLM", &key, "Start", sp.start_num)
    );
    let mut st = Status::Ok;
    if info.start_mode == "Disabled" || !sp.starts.contains(&info.start_mode.as_str()) {
        issues.push(format!("Tipo de inicio = {} (esperado: {})", info.start_mode, { let mut v = sp.starts.to_vec(); v.sort(); v.join("/") }));
        st = if info.start_mode == "Disabled" { Status::Fail } else { Status::Warn };
        fixes.push(fixc.clone());
    }
    if info.state != "Running" {
        issues.push(format!("Estado = {} (debe estar en ejecución)", info.state));
        st = if sp.sev == Status::Fail { Status::Fail } else { max(st, sp.sev) };
        fixes.push(fixc);
    }
    if let Some(dll) = sp.dll {
        match service_dll {
            None => {
                issues.push("Sin ServiceDll en Parameters".into());
                st = Status::Fail;
            }
            Some(sd) => {
                let exp = expand_sysroot(sd, sysroot);
                let sysdir = format!("{}\\system32", sysroot.to_lowercase());
                let base = exp.rsplit('\\').next().unwrap_or("");
                if base != dll || !exp.starts_with(&sysdir) {
                    issues.push(format!("ServiceDll = {sd} (esperada: %SystemRoot%\\system32\\{dll})"));
                    st = Status::Fail;
                    fixes.push(format!("Restaura la ruta:\nreg add \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}\\Parameters\" /v ServiceDll /t REG_EXPAND_SZ /d \"%SystemRoot%\\system32\\{dll}\" /f\nReinicia el PC.", sp.name));
                }
            }
        }
        if !info.path.to_lowercase().contains("svchost.exe") {
            issues.push(format!("ImagePath = {} (debería usar svchost.exe)", info.path));
            st = Status::Fail;
        }
        if info.state == "Running" && info.pid != 0 {
            if let Some(m) = modules {
                if !m.is_empty() && !m.iter().any(|x| x == dll) {
                    issues.push(format!("{dll} NO está cargada en el proceso del servicio (PID {}): posible unload.", info.pid));
                    st = Status::Fail;
                    fixes.push(format!("Reinicia el servicio:  net stop {n} && net start {n}\nSi persiste, reinicia el PC y ejecuta: sfc /scannow", n = sp.name));
                }
            }
        }
    }
    fixes.dedup();
    Eval { status: st, issues, fixes }
}

#[cfg(windows)]
pub(crate) mod scm {
    use super::SvcInfo;
    use std::ptr::null;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Services::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn query(name: &str) -> Option<SvcInfo> {
        unsafe {
            let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if scm.is_null() {
                return None;
            }
            let h = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
            CloseServiceHandle(scm);
            if h.is_null() {
                return None;
            }
            let mut st: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut need = 0u32;
            let ok = QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (&mut st as *mut SERVICE_STATUS_PROCESS).cast(), std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32, &mut need);
            let mut cfg_size = 0u32;
            QueryServiceConfigW(h, std::ptr::null_mut(), 0, &mut cfg_size);
            let mut buf = vec![0u8; cfg_size.max(8192) as usize];
            let ok2 = QueryServiceConfigW(h, buf.as_mut_ptr().cast(), buf.len() as u32, &mut cfg_size);
            CloseServiceHandle(h);
            if ok == 0 || ok2 == 0 {
                return None;
            }
            let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
            let mut path = String::new();
            if !cfg.lpBinaryPathName.is_null() {
                let mut n = 0;
                while *cfg.lpBinaryPathName.add(n) != 0 {
                    n += 1;
                }
                path = String::from_utf16_lossy(std::slice::from_raw_parts(cfg.lpBinaryPathName, n));
            }
            Some(SvcInfo {
                state: match st.dwCurrentState {
                    SERVICE_RUNNING => "Running",
                    SERVICE_STOPPED => "Stopped",
                    SERVICE_START_PENDING => "Start Pending",
                    SERVICE_STOP_PENDING => "Stop Pending",
                    SERVICE_PAUSED => "Paused",
                    _ => "Unknown",
                }
                .into(),
                start_mode: match cfg.dwStartType {
                    SERVICE_BOOT_START => "Boot",
                    SERVICE_SYSTEM_START => "System",
                    SERVICE_AUTO_START => "Auto",
                    SERVICE_DEMAND_START => "Manual",
                    _ => "Disabled",
                }
                .into(),
                pid: st.dwProcessId,
                path,
            })
        }
    }

    /// DLL cargadas en el proceso (minúsculas); `None` si no se puede abrir.
    pub fn modules(pid: u32) -> Option<Vec<String>> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                return None;
            }
            let mut e: MODULEENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
            let mut out = Vec::new();
            let mut ok = Module32FirstW(snap, &mut e);
            while ok != 0 {
                let n = e.szModule.iter().position(|&c| c == 0).unwrap_or(e.szModule.len());
                out.push(String::from_utf16_lossy(&e.szModule[..n]).to_lowercase());
                ok = Module32NextW(snap, &mut e);
            }
            windows_sys::Win32::Foundation::CloseHandle(snap);
            Some(out)
        }
    }
}

#[cfg(not(windows))]
pub(crate) mod scm {
    use super::SvcInfo;
    pub fn query(_: &str) -> Option<SvcInfo> { None }
    pub fn modules(_: u32) -> Option<Vec<String>> { None }
}

fn f(title: String, status: Status, detail: String, fix: String) -> Finding {
    Finding { cat: "Servicios".into(), title, status, detail, fix }
}

pub fn check(out: &mut Vec<Finding>) {
    let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    for sp in &SVC {
        let Some(info) = scm::query(sp.name) else {
            out.push(f(format!("{}: no encontrado", sp.name), Status::Fail, "El servicio/driver no existe.".into(),
                "Ejecuta en CMD admin:  sfc /scannow  y  DISM /Online /Cleanup-Image /RestoreHealth".into()));
            continue;
        };
        let dll = reg_val(Hive::Hklm, &format!(r"SYSTEM\CurrentControlSet\Services\{}\Parameters", sp.name), "ServiceDll");
        let dll = match dll { Some(RegValue::Str(s)) => Some(s), _ => None };
        let mods = if info.state == "Running" && info.pid != 0 && sp.dll.is_some() { scm::modules(info.pid) } else { None };
        let ev = evaluate(sp, &info, dll.as_deref(), mods.as_deref(), &sysroot);
        if ev.issues.is_empty() {
            out.push(f(format!("{}: correcto", sp.name), Status::Ok, format!("Estado {}, inicio {}", info.state, info.start_mode), String::new()));
        } else {
            out.push(f(format!("{}: problema", sp.name), ev.status, ev.issues.join("\n"), ev.fixes.join("\n\n")));
        }
    }
    integrity(out, &sysroot);
}

/// Firma de `sysmain.dll`/`fileinfo.sys` (única parte que usa PowerShell: Authenticode
/// de archivos catalogados no tiene una API simple) y comprobación de `fileinfo` en fltmc.
fn integrity(out: &mut Vec<Finding>, sysroot: &str) {
    for rel in [r"System32\sysmain.dll", r"System32\drivers\fileinfo.sys"] {
        let path = format!("{sysroot}\\{rel}");
        let name = rel.rsplit('\\').next().unwrap();
        let script = format!("$s=Get-AuthenticodeSignature -LiteralPath '{path}'; $s.Status; $s.SignerCertificate.Subject");
        let (_, o) = crate::util::run("powershell", &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script]);
        let (status, signer) = parse_signature(&o);
        if status == "Valid" && signer.to_lowercase().contains("microsoft") {
            out.push(f(format!("Integridad de {name}"), Status::Ok, "Firma válida de Microsoft.".into(), String::new()));
        } else {
            out.push(f(format!("Integridad de {name}"), Status::Fail, format!("Firma = {status} · {signer}\n{path}"),
                format!("CMD admin:\nsfc /verifyfile={path}\nsfc /scannow\nDISM /Online /Cleanup-Image /RestoreHealth\nReinicia el PC.")));
        }
    }
    let fi = scm::query("FileInfo");
    let (rc, flt) = crate::util::run("fltmc", &["filters"]);
    let loaded = flt.to_lowercase().contains("fileinfo");
    match fi {
        Some(i) if i.state == "Running" && loaded => out.push(f("fileinfo.sys cargado (System / minifiltro)".into(), Status::Ok,
            format!("Driver en ejecución, inicio {}, visible en fltmc.", i.start_mode), String::new())),
        other => {
            let mut why = format!("Driver: {}, inicio {}; en fltmc: {}", other.as_ref().map_or("no encontrado", |i| i.state.as_str()), other.as_ref().map_or("?", |i| i.start_mode.as_str()), if loaded { "sí" } else { "NO" });
            if rc != 0 {
                why.push_str(" (fltmc falló: ¿ejecutas como administrador?)");
            }
            out.push(f("fileinfo.sys NO está cargado".into(), Status::Fail, why,
                format!("{}\nfltmc load FileInfo\nReinicia el PC.", reg_set("HKLM", r"SYSTEM\CurrentControlSet\Services\FileInfo", "Start", 0))));
        }
    }
}

/// Primera línea = estado de la firma; segunda = sujeto del certificado.
pub fn parse_signature(out: &str) -> (String, String) {
    let mut l = out.lines().map(str::trim).filter(|l| !l.is_empty());
    let st = l.next().unwrap_or("Unknown").to_string();
    (st, l.next().unwrap_or("").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(state: &str, start: &str) -> SvcInfo {
        SvcInfo { state: state.into(), start_mode: start.into(), pid: 100, path: r"C:\Windows\system32\svchost.exe -k netsvcs".into() }
    }
    const ROOT: &str = r"C:\Windows";
    fn sysmain() -> &'static Spec { &SVC[2] }
    fn good_dll() -> &'static str { r"%SystemRoot%\system32\sysmain.dll" }
    fn mods(m: &[&str]) -> Vec<String> { m.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn healthy_service_has_no_issues() {
        let e = evaluate(sysmain(), &info("Running", "Auto"), Some(good_dll()), Some(&mods(&["sysmain.dll"])), ROOT);
        assert!(e.issues.is_empty());
        assert_eq!(e.status, Status::Ok);
    }

    #[test]
    fn disabled_and_stopped_is_fail_with_fix() {
        let e = evaluate(sysmain(), &info("Stopped", "Disabled"), Some(good_dll()), None, ROOT);
        assert_eq!(e.status, Status::Fail);
        assert_eq!(e.issues.len(), 2);
        assert!(e.fixes[0].contains("sc config SysMain start= auto"));
        assert!(e.fixes[0].contains("reinicia el PC"));
    }

    #[test]
    fn wrong_start_mode_is_warn_and_stopped_pca_is_warn() {
        let e = evaluate(&SVC[1], &info("Running", "Boot"), Some(r"%SystemRoot%\system32\pcasvc.dll"), None, ROOT);
        assert_eq!(e.status, Status::Warn);
        let e = evaluate(&SVC[1], &info("Stopped", "Auto"), Some(r"%SystemRoot%\system32\pcasvc.dll"), None, ROOT);
        assert_eq!(e.status, Status::Warn);
    }

    #[test]
    fn hijacked_service_dll_is_fail() {
        let e = evaluate(sysmain(), &info("Running", "Auto"), Some(r"C:\Temp\sysmain.dll"), None, ROOT);
        assert_eq!(e.status, Status::Fail);
        assert!(e.issues[0].contains("ServiceDll"));
        let e = evaluate(sysmain(), &info("Running", "Auto"), None, None, ROOT);
        assert!(e.issues[0].contains("Sin ServiceDll"));
    }

    #[test]
    fn non_svchost_image_is_fail() {
        let mut i = info("Running", "Auto");
        i.path = r"C:\evil.exe".into();
        assert_eq!(evaluate(sysmain(), &i, Some(good_dll()), None, ROOT).status, Status::Fail);
    }

    #[test]
    fn unloaded_dll_detected_but_unreadable_modules_ignored() {
        let e = evaluate(sysmain(), &info("Running", "Auto"), Some(good_dll()), Some(&mods(&["ntdll.dll"])), ROOT);
        assert_eq!(e.status, Status::Fail);
        assert!(e.issues[0].contains("posible unload"));
        let e = evaluate(sysmain(), &info("Running", "Auto"), Some(good_dll()), Some(&[]), ROOT);
        assert_eq!(e.status, Status::Ok);
    }

    #[test]
    fn bam_driver_has_no_dll_checks() {
        let e = evaluate(&SVC[0], &info("Running", "System"), None, None, ROOT);
        assert!(e.issues.is_empty());
    }

    #[test]
    fn signature_parsing() {
        assert_eq!(parse_signature("Valid\r\nCN=Microsoft Windows\r\n"), ("Valid".into(), "CN=Microsoft Windows".into()));
        assert_eq!(parse_signature(""), ("Unknown".into(), "".into()));
    }
}
