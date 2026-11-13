use astral_core::{render_block, render_findings_json, Finding, Status};

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn label(s: Status) -> &'static str {
    match s {
        Status::Ok => "OK",
        Status::Info => "INFO",
        Status::Warn => "AVISO",
        Status::Fail => "ERROR",
    }
}

/// HTML completo: resultados, bloque de ID visible y resultados en JSON (para `staff read`).
pub fn build_report(findings: &[Finding], token: &str) -> String {
    let rows: String = findings
        .iter()
        .map(|f| {
            let fix = if f.fix.is_empty() { String::new() } else { format!("<br><code>{}</code>", esc(&f.fix)) };
            format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}{}</td></tr>\n", label(f.status), esc(&f.cat), esc(&f.title), esc(&f.detail), fix)
        })
        .collect();
    format!(
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>AstralChecks</title></head><body>\
<h1>AstralChecks</h1><table>{rows}</table>{}{}</body></html>",
        render_block(token),
        render_findings_json(findings)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_core::*;

    fn findings() -> Vec<Finding> {
        vec![Finding { cat: "Info".into(), title: "versión <1>".into(), status: Status::Info, detail: "1.0.0".into(), fix: String::new() }]
    }

    #[test]
    fn report_contains_visible_id_block_and_findings_json() {
        let html = build_report(&findings(), "AST1-xx");
        assert!(extract_token(&html).as_deref() == Some("AST1-xx"));
        assert_eq!(extract_findings(&html), Some(findings()));
        assert!(html.contains("versión &lt;1&gt;"));
    }

    #[test]
    fn report_roundtrips_through_staff_read_logic() {
        let sk = include_str!("../../core/tests/dev-staff.key");
        let pk = include_str!("../pubkey.txt");
        let f = findings();
        let h = compute_hwid(&[("bios_uuid", Some("u".into())), ("board_serial", Some("b".into())), ("disk_serial", None), ("machine_guid", Some("g".into()))]);
        let p = IdPayload { v: 1, hwid: h.hwid.clone(), low_reliability: h.low_reliability, sources: h.sources, findings_hash: findings_hash(&f), utc: "t".into(), checker: "1.0.0".into() };
        let html = build_report(&f, &seal(&p, pk).unwrap());
        let opened = open(&extract_token(&html).unwrap(), sk).unwrap();
        assert_eq!(opened.hwid, h.hwid);
        assert_eq!(findings_hash(&extract_findings(&html).unwrap()), opened.findings_hash);
    }
}
