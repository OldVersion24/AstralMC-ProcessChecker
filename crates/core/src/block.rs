const OPEN: &str = "<code id=\"astral-id\">";
const COMMENT: &str = "<!--astral-id:";

/// Bloque visible con el ID cifrado, más un comentario con el mismo token.
pub fn render_block(token: &str) -> String {
    format!(
        "<section class=\"astral-id\"><h2>ID de informe</h2>\
<p>Este informe incluye un identificador cifrado de tu PC. Solo el staff de AstralMC puede leerlo.</p>\
{OPEN}{token}</code>{COMMENT}{token}-->\n</section>"
    )
}

pub fn extract_token(html: &str) -> Option<String> {
    let start = html.find(OPEN)? + OPEN.len();
    let end = html[start..].find("</code>")? + start;
    let t = html[start..end].trim();
    (!t.is_empty()).then(|| t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_finds_token_from_rendered_block() {
        let html = format!("<html>{}</html>", render_block("AST1-abc_DEF-123"));
        assert_eq!(extract_token(&html).as_deref(), Some("AST1-abc_DEF-123"));
    }

    #[test]
    fn extract_returns_none_without_block() {
        assert_eq!(extract_token("<html><code>x</code></html>"), None);
    }

    #[test]
    fn extract_ignores_other_code_elements() {
        let html = format!("<code>otro</code>{}", render_block("AST1-zz"));
        assert_eq!(extract_token(&html).as_deref(), Some("AST1-zz"));
    }

    #[test]
    fn block_text_is_visible_to_the_player() {
        let b = render_block("AST1-zz");
        assert!(b.contains("Solo el staff de AstralMC puede leerlo"));
        let visible = b.split("<!--").next().unwrap();
        assert!(visible.contains("AST1-zz"));
    }
}

const FOPEN: &str = "<script type=\"application/json\" id=\"astral-findings\">";

/// Resultados incrustados como JSON (con `<` escapado) para poder verificar el hash.
pub fn render_findings_json(f: &[crate::Finding]) -> String {
    let json = serde_json::to_string(f).expect("Finding siempre serializa").replace('<', "\\u003c");
    format!("{FOPEN}{json}</script>")
}

pub fn extract_findings(html: &str) -> Option<Vec<crate::Finding>> {
    let start = html.find(FOPEN)? + FOPEN.len();
    let end = html[start..].find("</script>")? + start;
    serde_json::from_str(&html[start..end]).ok()
}

#[cfg(test)]
mod findings_tests {
    use super::*;
    use crate::{Finding, Status};

    #[test]
    fn findings_json_roundtrips_even_with_markup() {
        let f = vec![Finding { cat: "a".into(), title: "</script><b>".into(), status: Status::Fail, detail: "d".into(), fix: "x".into() }];
        let html = render_findings_json(&f);
        assert_eq!(html.matches("</script>").count(), 1);
        assert_eq!(extract_findings(&html), Some(f));
    }
}
