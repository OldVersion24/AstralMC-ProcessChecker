//! Journal USN de NTFS (vía `fsutil`, que es de Windows y no usa PowerShell).
use crate::util::{ago, filetime_to_unix, finding, now_secs, run, unix_to_utc};
use astral_core::{Finding, Status};
use regex::Regex;
use std::io::BufRead;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CAT: &str = "Journaling (USN)";

/// (ID del journal, primer USN, siguiente USN) a partir de `fsutil usn queryjournal`.
pub fn parse_query(out: &str) -> Option<(u64, u64, u64)> {
    let re = Regex::new(r"0x([0-9a-fA-F]+)").unwrap();
    let v: Vec<u64> = re.captures_iter(out).filter_map(|c| u64::from_str_radix(&c[1], 16).ok()).collect();
    (v.len() >= 3).then(|| (v[0], v[1], v[2]))
}

pub struct Analysis {
    pub pf_del: Vec<String>,
    pub lnk_del: Vec<String>,
    pub crit: Vec<String>,
}

pub fn analyze(hits: &[String]) -> Analysis {
    let ci = |p: &str| Regex::new(&format!("(?i){p}")).unwrap();
    let (pf, del, ren, lnk, tmp, crit) = (
        ci(r"\.pf(\W|$)"),
        ci("delete|elimin|borrad|supr"),
        ci("rename|renombr|cambio de nombre"),
        ci(r"\.lnk(\W|$)|destinations-ms"),
        ci(r"~RF[0-9a-f]+\.TMP"),
        ci(r"consolehost_history|javalauncher|\.evtx|sysmain|fileinfo\.sys"),
    );
    Analysis {
        pf_del: hits.iter().filter(|h| pf.is_match(h) && del.is_match(h)).cloned().collect(),
        // Los ~RFxxxx.TMP son copias temporales que Windows crea y borra solo al actualizar jumplists
        lnk_del: hits.iter().filter(|h| lnk.is_match(h) && del.is_match(h) && !tmp.is_match(h)).cloned().collect(),
        crit: hits.iter().filter(|h| crit.is_match(h) && (del.is_match(h) || ren.is_match(h))).cloned().collect(),
    }
}

fn read_journal(drive: &str, start: u64, maxlines: usize, maxsec: u64) -> (usize, Vec<String>) {
    let key = Regex::new(r"(?i)\.pf(\W|$)|consolehost_history|javalauncher|\.evtx|automaticdestinations-ms|customdestinations-ms|sysmain|fileinfo\.sys|\.lnk(\W|$)").unwrap();
    let mut cmd = Command::new(crate::util::resolve("fsutil"));
    cmd.args(["usn", "readjournal", drive, &format!("startusn={start}"), "csv"]).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(mut child) = cmd.spawn() else { return (0, vec![]) };
    let Some(stdout) = child.stdout.take() else { return (0, vec![]) };
    let (mut total, mut hits, t0) = (0usize, Vec::new(), Instant::now());
    let mut r = std::io::BufReader::new(stdout);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
            break;
        }
        total += 1;
        let line = String::from_utf8_lossy(&buf);
        if key.is_match(&line) {
            hits.push(line.trim().to_string());
        }
        if total >= maxlines || t0.elapsed() > Duration::from_secs(maxsec) {
            let _ = child.kill();
            break;
        }
    }
    let _ = child.wait();
    (total, hits)
}

pub fn check(out: &mut Vec<Finding>) {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let (rc, o) = run("fsutil", &["usn", "queryjournal", &drive]);
    let Some((jid, first, next)) = parse_query(&o).filter(|_| rc == 0) else {
        let msg: String = o.trim().chars().take(300).collect();
        out.push(finding(CAT, "USN Journal no disponible", Status::Fail, if msg.is_empty() { "fsutil falló (¿administrador?)".into() } else { msg }, format!("fsutil usn createjournal m=33554432 a=8388608 {drive}")));
        return;
    };
    let created = filetime_to_unix(jid);
    let year: i64 = unix_to_utc(created)[..4].parse().unwrap_or(0);
    let this_year: i64 = unix_to_utc(now_secs())[..4].parse().unwrap_or(0);
    if year > 2005 && year <= this_year {
        let days = (now_secs() - created) / 86400;
        let when = format!("{} ({})", unix_to_utc(created), ago(created));
        if days < 7 {
            out.push(finding(CAT, "USN Journal recreado recientemente", Status::Warn,
                format!("El ID del journal indica creación el {when}. Borrar y recrear el journal oculta el historial de archivos."),
                "No hay arreglo técnico: el historial anterior se perdió. Avísalo al staff."));
        } else {
            out.push(finding(CAT, "Fecha de creación del USN Journal", Status::Ok, when, ""));
        }
    }
    out.push(finding(CAT, "Tamaño del journal", Status::Info, format!("{:.0} MB de registros disponibles en {drive}", (next.saturating_sub(first)) as f64 / 1_048_576.0), ""));

    let start = first.max(next.saturating_sub(300 * 1_048_576));
    let (mut total, mut hits) = read_journal(&drive, start, 6_000_000, 120);
    if total < 3 && start != first {
        (total, hits) = read_journal(&drive, first, 6_000_000, 120);
    }
    if total < 3 {
        out.push(finding(CAT, "No se pudo leer el journal", Status::Warn, "fsutil readjournal no devolvió datos.", ""));
        return;
    }
    let a = analyze(&hits);
    let last = |v: &[String], n: usize| v[v.len().saturating_sub(n)..].join("\n");
    out.push(finding(CAT, "Registros analizados", Status::Info, format!("{total} entradas del journal revisadas (últimos ~300 MB)."), ""));
    if a.pf_del.len() >= 30 {
        out.push(finding(CAT, "Borrado masivo de archivos .pf", Status::Warn, format!("{} eliminaciones de .pf.\n{}", a.pf_del.len(), last(&a.pf_del, 10)),
            "Windows borra .pf antiguos solo de uno en uno. Si limpiaste el Prefetch tú, avísalo al staff."));
    } else {
        out.push(finding(CAT, "Eliminaciones de .pf", Status::Ok, format!("{} (normal: Windows recorta el Prefetch)", a.pf_del.len()), ""));
    }
    if a.lnk_del.len() >= 100 {
        out.push(finding(CAT, "Borrado masivo de accesos recientes (.lnk / jumplists)", Status::Warn, format!("{} eliminaciones.\n{}", a.lnk_del.len(), last(&a.lnk_del, 10)), "Avisa al staff si limpiaste «Recientes»."));
    }
    if a.crit.is_empty() {
        out.push(finding(CAT, "Sin borrados/renombrados de archivos sensibles", Status::Ok, "ConsoleHost_history, javalauncher.log, .evtx, sysmain, fileinfo.sys", ""));
    } else {
        out.push(finding(CAT, "Archivos sensibles borrados/renombrados", Status::Fail, last(&a.crit, 30),
            "ConsoleHost_history, javalauncher.log, .evtx, sysmain y fileinfo no deberían borrarse ni renombrarse. Restáuralos si puedes y avisa al staff."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_output_in_any_language() {
        let o = "ID de diario USN : 0x01d9a1b2c3d4e5f6\nPrimer USN : 0x0000000000000000\nSiguiente USN : 0x0000000012345678\n";
        assert_eq!(parse_query(o), Some((0x01d9a1b2c3d4e5f6, 0, 0x12345678)));
        assert_eq!(parse_query("error"), None);
    }

    #[test]
    fn analysis_classifies_hits() {
        let h: Vec<String> = [
            "x,CHROME.EXE-1.pf,File delete",
            "x,CHROME.EXE-1.pf,File create",
            "x,a.lnk,Delete",
            "x,~RF1a2b.TMP.lnk,Delete",
            "x,ConsoleHost_history.txt,Rename old name",
            "x,ConsoleHost_history.txt,Data extend",
            "x,Microsoft-Windows-X.evtx,Borrado",
        ].iter().map(|s| s.to_string()).collect();
        let a = analyze(&h);
        assert_eq!(a.pf_del.len(), 1);
        assert_eq!(a.lnk_del.len(), 1);
        assert_eq!(a.crit.len(), 2);
    }
}
