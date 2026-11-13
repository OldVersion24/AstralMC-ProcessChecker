use astral_core::{render_block, render_findings_json, Finding, Status};

pub struct Meta {
    pub when: String,
    pub host: String,
    pub os: String,
    pub admin: bool,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;")
}

fn code(s: Status) -> &'static str {
    match s {
        Status::Ok => "OK",
        Status::Info => "INFO",
        Status::Warn => "WARN",
        Status::Fail => "FAIL",
    }
}

fn label(s: Status) -> &'static str {
    match s {
        Status::Ok => "OK",
        Status::Info => "INFO",
        Status::Warn => "AVISO",
        Status::Fail => "CRÍTICO",
    }
}

const CSS: &str = r#"
:root{--bg:#f6f7fb;--card:#fff;--fg:#1b1f2a;--mut:#636b7e;--bd:#dfe3ee;--ok:#1a9d55;--info:#3b7ddd;--warn:#d98a00;--fail:#d6353f;--code:#eef0f6}
@media(prefers-color-scheme:dark){:root{--bg:#0f121a;--card:#171b26;--fg:#e8ebf3;--mut:#9aa3b8;--bd:#272d3d;--code:#0c0f16}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
.w{max-width:980px;margin:0 auto;padding:28px 18px 60px}h1{margin:0 0 4px;font-size:26px}.mut{color:var(--mut)}
.sum{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:18px 0}.sum div{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:12px 14px}
.sum b{font-size:26px;display:block}.verdict{padding:14px 16px;border-radius:12px;margin:14px 0;font-weight:600;border:1px solid var(--bd);background:var(--card)}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 4px}.bar button{border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:20px;padding:5px 14px;cursor:pointer}
.bar button.on{background:var(--fg);color:var(--bg)}h2{margin:30px 0 10px;font-size:19px}
.f{background:var(--card);border:1px solid var(--bd);border-left:5px solid var(--bd);border-radius:10px;padding:10px 14px;margin:8px 0}
.f.OK{border-left-color:var(--ok)}.f.INFO{border-left-color:var(--info)}.f.WARN{border-left-color:var(--warn)}.f.FAIL{border-left-color:var(--fail)}
.t{display:flex;gap:10px;align-items:center;font-weight:600}.badge{font-size:11px;padding:2px 8px;border-radius:10px;color:#fff}
.badge.OK{background:var(--ok)}.badge.INFO{background:var(--info)}.badge.WARN{background:var(--warn)}.badge.FAIL{background:var(--fail)}
pre,code#astral-id{background:var(--code);border-radius:8px;padding:9px 11px;overflow:auto;white-space:pre-wrap;word-break:break-all;font:12.5px/1.45 Consolas,monospace;margin:8px 0 0;display:block}
pre{word-break:break-word}
.fixl{font-size:12px;color:var(--mut);margin-top:10px;display:flex;justify-content:space-between;align-items:center}.fixl button{border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:6px;cursor:pointer;padding:2px 8px}
.astral-id{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:6px 16px 14px;margin-top:30px}
@media(max-width:640px){.sum{grid-template-columns:repeat(2,1fr)}}
"#;

const JS: &str = r#"
document.querySelectorAll('.bar button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.bar button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
const s=b.dataset.s;document.querySelectorAll('.f').forEach(f=>f.style.display=(s==='ALL'||f.classList.contains(s))?'':'none');});
document.querySelectorAll('.cp').forEach(b=>b.onclick=()=>{navigator.clipboard.writeText(b.closest('.f').querySelector('.fx').innerText);b.textContent='¡Copiado!';setTimeout(()=>b.textContent='Copiar',1500)});
"#;

pub fn verdict(fail: usize, warn: usize) -> String {
    if fail > 0 {
        format!("Se han encontrado {fail} problema(s) importante(s). Arregla cada punto en rojo (tú mismo o con ayuda del SS Team por ticket), REINICIA EL PC y vuelve a ejecutar AstralChecks para comprobar que todo quedó en verde.")
    } else if warn > 0 {
        format!("No hay fallos críticos, pero hay {warn} aviso(s) que conviene revisar.")
    } else {
        "Todo correcto: no se han detectado problemas.".into()
    }
}

/// HTML completo: resultados, bloque de ID visible y resultados en JSON (para `staff read`).
pub fn build_report(findings: &[Finding], token: &str, meta: &Meta) -> String {
    let cnt = |s: Status| findings.iter().filter(|f| f.status == s).count();
    let mut cats: Vec<&str> = Vec::new();
    for f in findings {
        if !cats.contains(&f.cat.as_str()) {
            cats.push(&f.cat);
        }
    }
    let mut h = format!(
        "<!doctype html><html lang='es'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>AstralChecks · Informe</title><style>{CSS}</style></head><body><div class='w'>\
<h1>AstralChecks</h1><div class='mut'>Informe generado el {} · {} · {} · administrador: {}</div><div class='verdict'>{}</div>\
<div class='verdict' style='border-left:5px solid var(--fail)'>&#128257; OBLIGATORIO: después de arreglar cualquier punto (con los comandos del informe o con ayuda del SS Team), <u>reinicia el PC</u> y vuelve a ejecutar AstralChecks para comprobar que todo quedó encendido. Hazlo ANTES de abrir Minecraft: un servicio encendido o reiniciado en la misma sesión, sin reiniciar el PC, puede ser motivo de sanción.</div>\
<div class='sum'><div><b style='color:var(--fail)'>{}</b>Críticos</div><div><b style='color:var(--warn)'>{}</b>Avisos</div><div><b style='color:var(--info)'>{}</b>Información</div><div><b style='color:var(--ok)'>{}</b>Correctos</div></div>\
<div class='bar'><button class='on' data-s='ALL'>Todos</button><button data-s='FAIL'>Críticos</button><button data-s='WARN'>Avisos</button><button data-s='INFO'>Info</button><button data-s='OK'>Correctos</button></div>",
        esc(&meta.when), esc(&meta.host), esc(&meta.os), if meta.admin { "sí" } else { "NO (resultados incompletos)" },
        esc(&verdict(cnt(Status::Fail), cnt(Status::Warn))), cnt(Status::Fail), cnt(Status::Warn), cnt(Status::Info), cnt(Status::Ok)
    );
    for c in cats {
        h.push_str(&format!("<h2>{}</h2>", esc(c)));
        let mut items: Vec<&Finding> = findings.iter().filter(|f| f.cat == c).collect();
        items.sort_by(|a, b| b.status.cmp(&a.status)); // crítico primero; el orden previo se conserva (sort estable)
        for f in items {
            h.push_str(&format!("<div class='f {}'><div class='t'><span class='badge {}'>{}</span>{}</div>", code(f.status), code(f.status), label(f.status), esc(&f.title)));
            if !f.detail.is_empty() {
                h.push_str(&format!("<pre>{}</pre>", esc(&f.detail)));
            }
            if !f.fix.is_empty() {
                h.push_str(&format!("<div class='fixl'><span>Cómo arreglarlo (CMD o PowerShell como administrador):</span><button class='cp'>Copiar</button></div><pre class='fx'>{}</pre>", esc(&f.fix)));
            }
            h.push_str("</div>");
        }
    }
    h.push_str(&render_block(token));
    h.push_str("<p class='mut' style='margin-top:30px'>AstralChecks solo lee el estado del sistema; no modifica nada. Los comandos de «Cómo arreglarlo» los ejecutas tú, bajo tu responsabilidad.<br>¿Dudas? Abre un ticket en el Discord de AstralMC y adjunta este informe: el staff te ayuda.</p>");
    h.push_str(&format!("<script>{JS}</script>{}</div></body></html>", render_findings_json(findings)));
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use astral_core::*;

    fn findings() -> Vec<Finding> {
        vec![
            Finding { cat: "Info".into(), title: "versión <1>".into(), status: Status::Info, detail: "1.0.0".into(), fix: String::new() },
            Finding { cat: "Info".into(), title: "roto".into(), status: Status::Fail, detail: String::new(), fix: "reg add x".into() },
        ]
    }

    fn meta() -> Meta {
        Meta { when: "2026-11-13 10:00:00".into(), host: "PC<1>".into(), os: "Windows 11".into(), admin: true }
    }

    #[test]
    fn report_contains_visible_id_block_and_findings_json() {
        let html = build_report(&findings(), "AST1-xx", &meta());
        assert!(extract_token(&html).as_deref() == Some("AST1-xx"));
        assert_eq!(extract_findings(&html), Some(findings()));
        assert!(html.contains("versión &lt;1&gt;") && html.contains("PC&lt;1&gt;"));
        assert!(html.contains("OBLIGATORIO") && html.contains("reinicia el PC"));
    }

    #[test]
    fn critical_findings_are_listed_first_and_have_copy_button() {
        let html = build_report(&findings(), "AST1-xx", &meta());
        assert!(html.find("roto").unwrap() < html.find("versión").unwrap());
        assert!(html.contains("class='cp'") && html.contains("class='f FAIL'"));
    }

    #[test]
    fn verdict_texts() {
        assert!(verdict(2, 0).contains("2 problema(s)"));
        assert!(verdict(0, 3).contains("3 aviso(s)"));
        assert!(verdict(0, 0).contains("Todo correcto"));
    }

    #[test]
    fn report_roundtrips_through_staff_read_logic() {
        let sk = include_str!("../../core/tests/dev-staff.key");
        let pk = include_str!("../pubkey.txt");
        let f = findings();
        let h = compute_hwid(&[("bios_uuid", Some("u".into())), ("board_serial", Some("b".into())), ("disk_serial", None), ("machine_guid", Some("g".into()))]);
        let p = IdPayload { v: 1, hwid: h.hwid.clone(), low_reliability: h.low_reliability, sources: h.sources, findings_hash: findings_hash(&f), utc: "t".into(), checker: "1.0.0".into() };
        let html = build_report(&f, &seal(&p, pk).unwrap(), &meta());
        let opened = open(&extract_token(&html).unwrap(), sk).unwrap();
        assert_eq!(opened.hwid, h.hwid);
        assert_eq!(findings_hash(&extract_findings(&html).unwrap()), opened.findings_hash);
    }
}
