//! Hora del sistema: desfase NTP (UDP nativo), servicio W32Time y eventos de cambio de hora/borrado de logs.
use crate::util::{ago, finding, parse_iso_utc, ps, psj, unix_to_utc};
use astral_core::{Finding, Status};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CAT: &str = "Hora del sistema";

/// Desfase en segundos (servidor - local) a partir de una respuesta NTP de 48 bytes.
pub fn ntp_offset_from(resp: &[u8], t0: f64, t1: f64) -> Option<f64> {
    if resp.len() < 48 {
        return None;
    }
    let w = |i: usize| u32::from_be_bytes([resp[i * 4], resp[i * 4 + 1], resp[i * 4 + 2], resp[i * 4 + 3]]) as f64;
    let (sec, frac) = (w(10), w(11));
    if sec == 0.0 {
        return None;
    }
    Some(sec - 2_208_988_800.0 + frac / 4_294_967_296.0 - (t0 + t1) / 2.0)
}

fn now_f() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

fn ntp_offset() -> Option<(f64, &'static str)> {
    for srv in ["time.windows.com", "time.cloudflare.com", "pool.ntp.org"] {
        let Some(addr) = (srv, 123).to_socket_addrs().ok().and_then(|mut a| a.find(|x| x.is_ipv4())) else { continue };
        let Ok(s) = UdpSocket::bind("0.0.0.0:0") else { continue };
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        let mut pkt = [0u8; 48];
        pkt[0] = 0x1b;
        let t0 = now_f();
        if s.send_to(&pkt, addr).is_err() {
            continue;
        }
        let mut buf = [0u8; 48];
        if s.recv_from(&mut buf).is_err() {
            continue;
        }
        if let Some(o) = ntp_offset_from(&buf, t0, now_f()) {
            return Some((o, srv));
        }
    }
    None
}

/// Estado según el desfase absoluto: (>60 s fallo, >5 s aviso, resto correcto).
pub fn offset_status(off: f64) -> Status {
    match off.abs() {
        a if a > 60.0 => Status::Fail,
        a if a > 5.0 => Status::Warn,
        _ => Status::Ok,
    }
}

/// Un evento 4616 es sospechoso si el salto supera 120 s o no lo hizo svchost.exe.
pub fn is_suspicious_time_change(delta: f64, proc_: &str) -> bool {
    delta.abs() > 120.0 || !proc_.to_lowercase().ends_with("svchost.exe")
}

pub fn check(out: &mut Vec<Finding>) {
    match ntp_offset() {
        None => out.push(finding(CAT, "No se pudo comparar con un servidor NTP", Status::Info, "Sin acceso a internet/UDP 123.", "")),
        Some((off, srv)) => match offset_status(off) {
            Status::Fail => out.push(finding(CAT, "Reloj MUY desfasado", Status::Fail, format!("Desfase de {off:+.0} s respecto a {srv}."),
                "net start w32time\nw32tm /resync /force\n(o Ajustes -> Hora e idioma -> Sincronizar ahora)")),
            Status::Warn => out.push(finding(CAT, "Reloj desfasado", Status::Warn, format!("Desfase de {off:+.1} s respecto a {srv}."), "net start w32time\nw32tm /resync /force")),
            _ => out.push(finding(CAT, "Reloj sincronizado", Status::Ok, format!("Desfase de {off:+.2} s respecto a {srv}."), "")),
        },
    }
    if crate::services::scm::query("W32Time").is_some_and(|i| i.start_mode == "Disabled") {
        out.push(finding(CAT, "Servicio de hora (W32Time) deshabilitado", Status::Warn, "El reloj no se sincroniza solo.", "sc config W32Time start= auto\nnet start W32Time\nw32tm /resync"));
    }
    let boot = ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('s')");
    if let Some(b) = parse_iso_utc(&boot) {
        out.push(finding(CAT, "Último arranque", Status::Info, format!("{} ({})", unix_to_utc(b), ago(b)), ""));
    }

    let ev = psj("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4616;StartTime=(Get-Date).AddDays(-30)} -ErrorAction SilentlyContinue | Select-Object -First 25 | \
ForEach-Object{[pscustomobject]@{T=$_.TimeCreated.ToUniversalTime().ToString('s');Prev=([datetime]$_.Properties[4].Value).ToString('s');New=([datetime]$_.Properties[5].Value).ToString('s');\
Delta=[math]::Round((([datetime]$_.Properties[5].Value)-([datetime]$_.Properties[4].Value)).TotalSeconds);Proc=[string]$_.Properties[7].Value}}");
    let sus: Vec<_> = ev.iter().filter(|e| is_suspicious_time_change(e["Delta"].as_f64().unwrap_or(0.0), e["Proc"].as_str().unwrap_or(""))).collect();
    if sus.is_empty() {
        out.push(finding(CAT, "Sin cambios de hora sospechosos (30 días)", Status::Ok, format!("{} eventos 4616, todos del servicio de hora.", ev.len()), ""));
    } else {
        let lines: Vec<String> = sus.iter().take(15).map(|e| format!("{}  {} -> {}  Δ{}s  por {}",
            e["T"].as_str().unwrap_or("").replace('T', " "), e["Prev"].as_str().unwrap_or("").get(11..).unwrap_or(""), e["New"].as_str().unwrap_or("").get(11..).unwrap_or(""),
            e["Delta"], e["Proc"].as_str().unwrap_or(""))).collect();
        out.push(finding(CAT, "Cambios de hora del sistema (Evento 4616)", Status::Warn, lines.join("\n"),
            "No hay arreglo técnico. Deja el reloj en automático (w32tm /resync) y explica al staff el motivo."));
    }

    for (log, eid, name) in [("Security", 1102, "Security"), ("System", 104, "System")] {
        let cl = psj(&format!("Get-WinEvent -FilterHashtable @{{LogName='{log}';Id={eid}}} -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object{{[pscustomobject]@{{T=$_.TimeCreated.ToUniversalTime().ToString('s')}}}}"));
        let times: Vec<i64> = cl.iter().filter_map(|c| parse_iso_utc(c["T"].as_str()?)).collect();
        if let Some(&last) = times.first() {
            let days = (crate::util::now_secs() - last) / 86400;
            let st = if days <= 7 { Status::Fail } else if days <= 90 { Status::Warn } else { Status::Info };
            out.push(finding(CAT, format!("Log de eventos «{name}» borrado (ID {eid})"), st,
                format!("Fechas: {}\nÚltimo borrado {}.", times.iter().map(|t| unix_to_utc(*t)).collect::<Vec<_>>().join(", "), ago(last)),
                if st != Status::Info { "No hay arreglo técnico: el log no se puede recuperar. Avísalo al staff." } else { "" }));
        } else {
            out.push(finding(CAT, format!("Log «{name}» no ha sido borrado"), Status::Ok, "", ""));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(secs_since_1900: u32) -> Vec<u8> {
        let mut r = vec![0u8; 48];
        r[40..44].copy_from_slice(&secs_since_1900.to_be_bytes());
        r
    }

    #[test]
    fn offset_is_server_minus_local_midpoint() {
        let server = 1_700_000_000u32 + 2_208_988_800;
        let off = ntp_offset_from(&resp(server), 1_699_999_990.0, 1_699_999_992.0).unwrap();
        assert!((off - 9.0).abs() < 1e-6);
        assert_eq!(ntp_offset_from(&[0; 10], 0.0, 0.0), None);
        assert_eq!(ntp_offset_from(&resp(0), 0.0, 0.0), None);
    }

    #[test]
    fn thresholds() {
        assert_eq!(offset_status(-61.0), Status::Fail);
        assert_eq!(offset_status(5.5), Status::Warn);
        assert_eq!(offset_status(0.2), Status::Ok);
    }

    #[test]
    fn suspicious_time_changes() {
        assert!(!is_suspicious_time_change(3.0, r"C:\Windows\System32\svchost.exe"));
        assert!(is_suspicious_time_change(3.0, r"C:\Tools\timechanger.exe"));
        assert!(is_suspicious_time_change(-500.0, r"C:\Windows\System32\svchost.exe"));
    }
}
