use std::process::Command;

/// Carpeta System32 según Windows (`GetSystemDirectoryW`), no según variables de entorno.
#[cfg(windows)]
fn system_dir() -> String {
    let mut buf = [0u16; 260];
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() { r"C:\Windows\System32".into() } else { String::from_utf16_lossy(&buf[..n]) }
}

/// Ruta absoluta de una herramienta del sistema, para no ejecutar un .exe plantado junto
/// al programa o en el directorio actual mientras corremos como administrador.
pub fn resolve(prog: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let sys = system_dir();
        return match prog {
            "powershell" => format!("{sys}\\WindowsPowerShell\\v1.0\\powershell.exe").into(),
            p => format!("{sys}\\{p}.exe").into(),
        };
    }
    #[cfg(not(windows))]
    {
        prog.into()
    }
}

/// Ejecuta una herramienta del sistema sin ventana y devuelve (código, stdout). Código -1 si no se pudo lanzar.
pub fn run(prog: &str, args: &[&str]) -> (i32, String) {
    let mut c = Command::new(resolve(prog));
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    match c.output() {
        Ok(o) => (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned()),
        Err(_) => (-1, String::new()),
    }
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// Segundos Unix → "AAAA-MM-DDTHH:MM:SSZ".
pub fn unix_to_utc(secs: i64) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utc_formatting() {
        assert_eq!(unix_to_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}

pub fn finding(cat: &str, title: impl Into<String>, status: astral_core::Status, detail: impl Into<String>, fix: impl Into<String>) -> astral_core::Finding {
    astral_core::Finding { cat: cat.into(), title: title.into(), status, detail: detail.into(), fix: fix.into() }
}

/// "AAAA-MM-DDTHH:MM:SS" (con o sin `Z`) interpretado como UTC → segundos Unix.
pub fn parse_iso_utc(s: &str) -> Option<i64> {
    let b = s.trim().trim_end_matches('Z');
    let (d, t) = b.split_once('T').or_else(|| b.split_once(' '))?;
    let n = |x: &str| x.parse::<i64>().ok();
    let mut dp = d.split('-');
    let (y, m, day) = (n(dp.next()?)?, n(dp.next()?)?, n(dp.next()?)?);
    let mut tp = t.split(':');
    let (h, mi, se) = (n(tp.next()?)?, n(tp.next()?)?, n(tp.next()?.split('.').next()?)?);
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2.rem_euclid(400);
    let doy = (153 * m2 + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + se)
}

/// "hace N días/horas/minutos"
pub fn ago(secs: i64) -> String {
    let d = (now_secs() - secs).max(0);
    match d {
        0..=3599 => format!("hace {} min", d / 60),
        3600..=86399 => format!("hace {} h", d / 3600),
        _ => format!("hace {} días", d / 86400),
    }
}

/// FILETIME (100 ns desde 1601) → segundos Unix.
pub fn filetime_to_unix(ft: u64) -> i64 {
    (ft / 10_000_000) as i64 - 11_644_473_600
}

pub fn ps(script: &str) -> String {
    run("powershell", &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]).1.trim().to_string()
}

/// Ejecuta PowerShell y devuelve la salida JSON como lista (un objeto suelto → lista de uno).
pub fn psj(script: &str) -> Vec<serde_json::Value> {
    let wrapped = format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; @(& {{ {script} }}) | ConvertTo-Json -Compress -Depth 4");
    let out = ps(&wrapped);
    match serde_json::from_str::<serde_json::Value>(&out) {
        Ok(serde_json::Value::Array(a)) => a,
        Ok(serde_json::Value::Null) | Err(_) => vec![],
        Ok(v) => vec![v],
    }
}

/// Literal de PowerShell entre comillas simples. PowerShell trata también ‘ ’ ‚ ‛ como comilla simple, así que se duplican todas.
pub fn psq(s: &str) -> String {
    let mut o = String::from("'");
    for c in s.chars() {
        o.push(c);
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            o.push(c);
        }
    }
    o.push('\'');
    o
}

#[cfg(test)]
mod tests2 {
    use super::*;
    #[test]
    fn iso_and_filetime() {
        assert_eq!(parse_iso_utc("2023-11-14T22:13:20"), Some(1_700_000_000));
        assert_eq!(parse_iso_utc("2023-11-14T22:13:20Z"), Some(1_700_000_000));
        assert_eq!(parse_iso_utc("basura"), None);
        assert_eq!(filetime_to_unix(133_444_736_000_000_000), 1_700_000_000);
        assert_eq!(psq("a'b"), "'a''b'");
        assert_eq!(psq("a\u{2019}; calc \u{2019}"), "'a\u{2019}\u{2019}; calc \u{2019}\u{2019}'");
    }
}
