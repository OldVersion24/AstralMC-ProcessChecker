//! Checks nuevos de la v1.0 (sin PowerShell).
use crate::reg::{reg_val, Hive, RegValue};
use crate::util::{ago, finding, run};
use astral_core::{Finding, Status};
use std::time::UNIX_EPOCH;

const CAT: &str = "Sistema (nuevo en v1.0)";

/// ¿Fabricante/modelo de BIOS típico de una máquina virtual?
pub fn is_vm(manufacturer: &str, product: &str) -> bool {
    let s = format!("{manufacturer} {product}").to_lowercase();
    ["vmware", "virtualbox", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve"].iter().any(|k| s.contains(k))
        || (s.contains("microsoft corporation") && s.contains("virtual machine"))
}

/// `bcdedit /enum` con testsigning o nointegritychecks activados.
pub fn bcd_flags(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let (k, v) = (it.next()?.to_lowercase(), it.next()?.to_lowercase());
            (["testsigning", "nointegritychecks"].contains(&k.as_str()) && ["yes", "sí", "si", "true"].contains(&v.as_str())).then_some(k)
        })
        .collect()
}

fn s(v: Option<RegValue>) -> String {
    match v {
        Some(RegValue::Str(x)) => x,
        _ => String::new(),
    }
}

pub fn check(out: &mut Vec<Finding>) {
    // Secure Boot
    match reg_val(Hive::Hklm, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Some(RegValue::Dword(1)) => out.push(finding(CAT, "Secure Boot activo", Status::Ok, "", "")),
        Some(_) => out.push(finding(CAT, "Secure Boot desactivado", Status::Info, "Con Secure Boot apagado se pueden cargar drivers sin firmar.", "Actívalo en la BIOS/UEFI (opcional).")),
        None => out.push(finding(CAT, "Secure Boot no disponible", Status::Info, "BIOS heredada (Legacy) o no se pudo leer.", "")),
    }
    // Modo de pruebas / integridad de drivers
    let (rc, bcd) = run("bcdedit", &["/enum"]);
    if rc == 0 {
        let f = bcd_flags(&bcd);
        if f.is_empty() {
            out.push(finding(CAT, "Firma de drivers en modo normal", Status::Ok, "", ""));
        } else {
            out.push(finding(CAT, "Windows en modo de pruebas / sin comprobar firmas", Status::Fail, format!("Activado: {}", f.join(", ")),
                "bcdedit /set testsigning off\nbcdedit /set nointegritychecks off\nReinicia el PC."));
        }
    }
    // Máquina virtual
    let bios = r"HARDWARE\DESCRIPTION\System\BIOS";
    let (m, p) = (s(reg_val(Hive::Hklm, bios, "SystemManufacturer")), s(reg_val(Hive::Hklm, bios, "SystemProductName")));
    if is_vm(&m, &p) {
        out.push(finding(CAT, "Parece una máquina virtual", Status::Warn, format!("{m} · {p}"), "Si no es una VM, avisa al staff."));
    } else {
        out.push(finding(CAT, "No es una máquina virtual", Status::Ok, format!("{m} · {p}"), ""));
    }
    // ShimCache y Amcache
    let shim = reg_val(Hive::Hklm, r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache", "AppCompatCache");
    out.push(finding(CAT, if shim.is_some() { "ShimCache (AppCompatCache) presente" } else { "ShimCache (AppCompatCache) no encontrado" },
        if shim.is_some() { Status::Ok } else { Status::Warn }, "", if shim.is_some() { "" } else { "No hay arreglo técnico. Si lo limpiaste, avísalo al staff." }));
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    match std::fs::metadata(format!("{win}\\AppCompat\\Programs\\Amcache.hve")) {
        Ok(md) => {
            let t = md.modified().ok().and_then(|m| m.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
            out.push(finding(CAT, "Amcache presente", Status::Ok, format!("{} bytes · modificado {}", md.len(), ago(t)), ""));
        }
        Err(_) => out.push(finding(CAT, "Amcache.hve no encontrado", Status::Warn, "Amcache guarda qué programas se ejecutaron.", "No hay arreglo técnico. Si lo borraste, avísalo al staff.")),
    }
    // Carpeta mods
    let mods = format!("{}\\.minecraft\\mods", std::env::var("APPDATA").unwrap_or_default());
    if let Ok(rd) = std::fs::read_dir(&mods) {
        let jars: Vec<String> = rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.to_lowercase().ends_with(".jar")).collect();
        out.push(finding(CAT, format!("Carpeta mods: {} mods", jars.len()), Status::Info, jars.join("\n"), "Informativo: el staff revisa los mods durante la SS."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_detection() {
        assert!(is_vm("VMware, Inc.", "VMware7,1"));
        assert!(is_vm("Microsoft Corporation", "Virtual Machine"));
        assert!(is_vm("innotek GmbH", "VirtualBox"));
        assert!(!is_vm("Microsoft Corporation", "Surface Laptop 5"));
        assert!(!is_vm("ASUS", "ROG STRIX"));
    }

    #[test]
    fn bcd_flags_parse_es_and_en() {
        let o = "identifier {current}\ntestsigning             Yes\nnointegritychecks       No\n";
        assert_eq!(bcd_flags(o), vec!["testsigning"]);
        assert_eq!(bcd_flags("testsigning   Sí"), vec!["testsigning"]);
        assert!(bcd_flags("testsigning No").is_empty());
    }
}
