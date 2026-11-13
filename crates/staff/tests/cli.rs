use assert_cmd::Command;
use astral_core::*;
use std::fs;

fn report(pk: &str, tamper: bool) -> String {
    let f = vec![Finding { cat: "Servicios".into(), title: "bam".into(), status: Status::Ok, detail: "ok".into(), fix: String::new() }];
    let h = compute_hwid(&[("bios_uuid", Some("u1".into())), ("board_serial", Some("s1".into())), ("disk_serial", None), ("machine_guid", Some("g1".into()))]);
    let p = IdPayload { v: 1, hwid: h.hwid, low_reliability: h.low_reliability, sources: h.sources, findings_hash: findings_hash(&f), utc: "2026-11-13T00:00:00Z".into(), checker: "1.0.0".into() };
    let token = seal(&p, pk).unwrap();
    let mut shown = f;
    if tamper {
        shown[0].detail = "editado".into();
    }
    format!("<html>{}{}</html>", render_block(&token), render_findings_json(&shown))
}

fn staff() -> Command {
    Command::cargo_bin("staff").unwrap()
}

fn setup() -> (tempfile::TempDir, String) {
    let d = tempfile::tempdir().unwrap();
    let out = staff().args(["keygen", "--out"]).arg(d.path()).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let pk = stdout.lines().last().unwrap().trim().to_string();
    (d, pk)
}

#[test]
fn keygen_writes_key_and_prints_public() {
    let (d, pk) = setup();
    assert!(d.path().join("astral-staff.key").exists());
    assert_eq!(pk.len(), 44);
}

#[test]
fn read_prints_hwid_for_valid_report() {
    let (d, pk) = setup();
    let r = d.path().join("ticket-1.html");
    fs::write(&r, report(&pk, false)).unwrap();
    let out = staff().arg("read").arg(&r).arg("--key").arg(d.path().join("astral-staff.key")).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("HWID:") && s.contains("no fiable") && s.contains("1.0.0"));
}

#[test]
fn read_warns_when_html_was_edited() {
    let (d, pk) = setup();
    let r = d.path().join("t.html");
    fs::write(&r, report(&pk, true)).unwrap();
    let out = staff().arg("read").arg(&r).arg("--key").arg(d.path().join("astral-staff.key")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr).unwrap().contains("los resultados no coinciden con el bloque"));
}

#[test]
fn read_fails_cleanly_with_wrong_key() {
    let (d, pk) = setup();
    let other = tempfile::tempdir().unwrap();
    staff().args(["keygen", "--out"]).arg(other.path()).output().unwrap();
    let r = d.path().join("t.html");
    fs::write(&r, report(&pk, false)).unwrap();
    let out = staff().arg("read").arg(&r).arg("--key").arg(other.path().join("astral-staff.key")).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stderr).unwrap().contains("no se pudo descifrar"));
}

#[test]
fn read_fails_cleanly_without_block() {
    let (d, _) = setup();
    let r = d.path().join("t.html");
    fs::write(&r, "<html></html>").unwrap();
    let out = staff().arg("read").arg(&r).arg("--key").arg(d.path().join("astral-staff.key")).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn read_flags_hwid_not_matching_sources_and_strips_escapes() {
    let (d, pk) = setup();
    let f: Vec<Finding> = vec![];
    let p = IdPayload { v: 1, hwid: "\x1b[31mfalso".into(), low_reliability: false, sources: vec![], findings_hash: findings_hash(&f), utc: "\x1b]0;x\x07".into(), checker: "1".into() };
    let html = format!("{}{}", render_block(&seal(&p, &pk).unwrap()), render_findings_json(&f));
    let r = d.path().join("t.html");
    fs::write(&r, html).unwrap();
    let out = staff().arg("read").arg(&r).arg("--key").arg(d.path().join("astral-staff.key")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!String::from_utf8(out.stdout).unwrap().contains('\x1b'));
    assert!(String::from_utf8(out.stderr).unwrap().contains("no coincide con sus fuentes"));
}
