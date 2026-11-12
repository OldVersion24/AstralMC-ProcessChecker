#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AstralChecks v0.4 - Autochequeo de PC antes de una screenshare (Minecraft).
SOLO LECTURA: no modifica nada. Genera un informe HTML con instrucciones de arreglo.

Uso:   python AstralChecks.py [--out informe.html] [--no-open] [--skip-journal]
                              [--launcher-log RUTA] [--json] [--no-elevate] [--no-pause]
Requiere Windows 10/11 y permisos de administrador (se auto-eleva).
Compilar:  pip install pyinstaller  ->  pyinstaller --onefile --uac-admin AstralChecks.py
"""
import argparse, base64, csv, ctypes, datetime as dt, glob, html, io, json, os, re
import socket, struct, subprocess, sys, time, webbrowser
from dataclasses import dataclass

OK, INFO, WARN, FAIL = "OK", "INFO", "WARN", "FAIL"
NOWIN = 0x08000000  # CREATE_NO_WINDOW


@dataclass
class Finding:
    cat: str
    title: str
    status: str
    detail: str = ""
    fix: str = ""


FINDINGS = []


def add(cat, title, status, detail="", fix=""):
    FINDINGS.append(Finding(cat, title, status, detail, fix))


# ----------------------------------------------------------------- utilidades
def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NOWIN)
        return p.returncode, p.stdout.decode("oem", "replace")
    except Exception as e:
        return -1, str(e)


def ps(script, timeout=120):
    # Todos los scripts de PowerShell están en texto plano en este archivo. Se pasan con -EncodedCommand
    # (Base64 de UTF-16) solo para que las comillas y los saltos de línea no se rompan, y con
    # -ExecutionPolicy Bypass porque no se ejecuta ningún .ps1 del disco. No se descarga nada.
    full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8;$ProgressPreference='SilentlyContinue';" + script
    enc = base64.b64encode(full.encode("utf-16le")).decode()
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-EncodedCommand", enc], capture_output=True, timeout=timeout, creationflags=NOWIN)
        return p.stdout.decode("utf-8", "replace").strip()
    except Exception:
        return ""


def psj(script, timeout=120):
    out = ps("@(" + script + ") | ConvertTo-Json -Depth 4 -Compress", timeout)
    if not out:
        return []
    try:
        d = json.loads(out)
    except Exception:
        return []
    return d if isinstance(d, list) else [d]


def psq(s):
    return "'" + s.replace("'", "''") + "'"


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def parse_dt(s):
    try:
        return dt.datetime.fromisoformat(s)
    except Exception:
        return None


def ago(d):
    if not d:
        return "?"
    delta = dt.datetime.now() - d
    if delta.days >= 1:
        return f"hace {delta.days} d"
    h = delta.seconds // 3600
    return f"hace {h} h" if h else f"hace {delta.seconds // 60} min"


def fmt(d):
    return d.strftime("%Y-%m-%d %H:%M") if d else "?"


# ------------------------------------------------------------------- registro
import winreg  # noqa: E402  (solo Windows)

HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
RF = winreg.KEY_READ | winreg.KEY_WOW64_64KEY


def reg_val(hive, path, name):
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, RF) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def reg_values(hive, path):
    out = {}
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, RF) as k:
            i = 0
            while True:
                try:
                    n, v, _ = winreg.EnumValue(k, i)
                    out[n] = v
                    i += 1
                except OSError:
                    break
    except OSError:
        return None
    return out


def reg_subkeys(hive, path):
    out = []
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, RF) as k:
            i = 0
            while True:
                try:
                    out.append(winreg.EnumKey(k, i))
                    i += 1
                except OSError:
                    break
    except OSError:
        return None
    return out


def reg_tree(hive, path, rel=""):
    """Todos los valores de una clave y subclaves -> [(ruta_relativa, nombre, valor)]"""
    res = []
    vals = reg_values(hive, path)
    if vals is None:
        return res
    for n, v in vals.items():
        res.append((rel, n, v))
    for sk in reg_subkeys(hive, path) or []:
        res += reg_tree(hive, path + "\\" + sk, (rel + "\\" if rel else "") + sk)
    return res


def fx_set(hive, path, name, data, typ="REG_DWORD"):
    return f'reg add "{hive}\\{path}" /v {name} /t {typ} /d {data} /f'


def fx_del(hive, path, name):
    return f'reg delete "{hive}\\{path}" /v {name} /f'


# Reglas: (hive, ruta, valor, modo, valores, severidad, motivo, arreglo)
#   modo "must": debe valer uno de `valores` | "bad": no puede valer `valores` | "absent": no debe existir
RULES = []


def R(hive, path, name, mode, vals, sev, why, fix):
    RULES.append((hive, path, name, mode, vals, sev, why, fix))


PF = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
R("HKLM", PF, "EnablePrefetcher", "must", {3}, FAIL,
  "El Prefetch debe estar en 3. Con 0, 1 o 2 Windows no registra todas las ejecuciones y se pierde evidencia.",
  fx_set("HKLM", PF, "EnablePrefetcher", 3) + "\nReinicia el PC después.")
R("HKLM", PF, "EnableSuperfetch", "bad", {0}, WARN,
  "Superfetch/Prefetch de arranque desactivado.", fx_set("HKLM", PF, "EnableSuperfetch", 3) + "\nReinicia el PC.")
SBL = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
R("HKLM", SBL, "EnableScriptBlockLogging", "bad", {0}, WARN,
  "ScriptBlockLogging desactivado por política: PowerShell deja de registrar scripts.",
  fx_del("HKLM", SBL, "EnableScriptBlockLogging") + "\n(o ponlo a 1)")
ML = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
R("HKLM", ML, "EnableModuleLogging", "bad", {0}, WARN,
  "ModuleLogging desactivado por política.", fx_del("HKLM", ML, "EnableModuleLogging"))
DEF_P = r"SOFTWARE\Policies\Microsoft\Windows Defender"
DEF_RTP_P = DEF_P + r"\Real-Time Protection"
DEF_RTP = r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
DEF_FIX = "Windows Security -> Protección antivirus y contra amenazas -> activa la protección en tiempo real.\n"
for n in ("DisableAntiSpyware", "DisableAntiVirus"):
    R("HKLM", DEF_P, n, "bad", {1}, WARN, "Defender desactivado por política (ignora esto si usas otro antivirus).",
      DEF_FIX + fx_del("HKLM", DEF_P, n))
for n in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection",
          "DisableOnAccessProtection", "DisableScanOnRealtimeEnable"):
    R("HKLM", DEF_RTP_P, n, "bad", {1}, WARN, "Protección de Defender desactivada por política.",
      DEF_FIX + fx_del("HKLM", DEF_RTP_P, n))
    R("HKLM", DEF_RTP, n, "bad", {1}, WARN, "Protección de Defender desactivada (puede estar protegida por Tamper Protection).",
      DEF_FIX)
R("HKLM", r"SOFTWARE\Microsoft\Command Processor", "AutoRun", "absent", None, FAIL,
  "CMD ejecuta un comando automático (AutoRun) cada vez que se abre.", fx_del("HKLM", r"SOFTWARE\Microsoft\Command Processor", "AutoRun"))
R("HKCU", r"Software\Microsoft\Command Processor", "AutoRun", "absent", None, FAIL,
  "CMD ejecuta un comando automático (AutoRun) cada vez que se abre.", fx_del("HKCU", r"Software\Microsoft\Command Processor", "AutoRun"))
SYSP = r"Software\Policies\Microsoft\Windows\System"
R("HKCU", SYSP, "DisableCMD", "bad", {1, 2}, FAIL, "El símbolo del sistema está bloqueado por política.", fx_del("HKCU", SYSP, "DisableCMD"))
EXPP = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
R("HKCU", EXPP, "DisallowRun", "bad", {1}, FAIL, "Hay programas bloqueados por política (DisallowRun).",
  fx_del("HKCU", EXPP, "DisallowRun") + "\n" + f'reg delete "HKCU\\{EXPP}\\DisallowRun" /f')
POLSYS = r"Software\Microsoft\Windows\CurrentVersion\Policies\System"
R("HKCU", POLSYS, "DisableRegistryTools", "bad", {1, 2}, FAIL, "El editor del registro está bloqueado.", fx_del("HKCU", POLSYS, "DisableRegistryTools"))
R("HKCU", POLSYS, "DisableTaskMgr", "bad", {1}, FAIL, "El Administrador de tareas está bloqueado.", fx_del("HKCU", POLSYS, "DisableTaskMgr"))
for ch in ("Microsoft-Windows-PowerShell/Operational", "Security", "System"):
    R("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels" + "\\" + ch, "Enabled", "bad", {0}, FAIL,
      f"El canal de eventos «{ch}» está desactivado.", f'wevtutil sl "{ch}" /e:true')


def check_registry():
    cat = "Registro"
    oks = []
    for hive, path, name, mode, vals, sev, why, fix in RULES:
        v = reg_val(hive, path, name)
        bad = (mode == "must" and v not in vals) or (mode == "bad" and v in vals) or (mode == "absent" and v is not None)
        full = f"{hive}\\{path}\\{name}"
        if bad:
            exp = {"must": f"debe valer {sorted(vals)}", "bad": f"no puede valer {sorted(vals)}", "absent": "no debe existir"}[mode]
            add(cat, f"{name} incorrecto", sev, f"{full} = {v!r} ({exp}). {why}", fix)
        else:
            oks.append(f"{name} = {v!r}")
    add(cat, f"{len(oks)} reglas de registro en orden", OK, "\n".join(oks))

    # Image File Execution Options (hijack de ejecutables)
    ifeo = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    bad = []
    for sk in reg_subkeys("HKLM", ifeo) or []:
        vals = reg_values("HKLM", ifeo + "\\" + sk) or {}
        for k in ("Debugger", "GlobalFlag", "VerifierDlls"):
            if k in vals:
                bad.append(f"{sk}: {k} = {vals[k]}")
    if bad:
        add(cat, "Image File Execution Options modificado", FAIL, "\n".join(bad),
            'Borra el valor en regedit o con:\nreg delete "HKLM\\' + ifeo + '\\<programa>" /v Debugger /f')
    else:
        add(cat, "Image File Execution Options limpio", OK)

    # DisallowRun (lista de programas bloqueados)
    dr = reg_values("HKCU", EXPP + r"\DisallowRun")
    if dr:
        add(cat, "Programas bloqueados (DisallowRun)", FAIL, "\n".join(f"{k} = {v}" for k, v in dr.items()),
            f'reg delete "HKCU\\{EXPP}\\DisallowRun" /f\n' + fx_del("HKCU", EXPP, "DisallowRun"))

    # ComDlg32 / OpenSavePidlMRU (historial de diálogos abrir/guardar)
    mru = reg_subkeys("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU")
    if not mru:
        add(cat, "OpenSavePidlMRU vacío o inexistente", WARN,
            "Este historial se rellena con el uso normal; si está vacío puede haberse limpiado.",
            "No se puede 'arreglar': se rellena solo con el uso. Si lo limpiaste tú, avísalo al staff.")
    else:
        add(cat, "OpenSavePidlMRU con datos", OK, f"{len(mru)} subclaves")

    # BAM
    cur_sid = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value")
    found = False
    for base in (r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", r"SYSTEM\CurrentControlSet\Services\bam\UserSettings"):
        sids = reg_subkeys("HKLM", base)
        if sids is None:
            continue
        found = True
        mine = reg_values("HKLM", base + "\\" + cur_sid) if cur_sid in sids else None
        n = len([k for k in (mine or {}) if k not in ("Version", "SequenceNumber")])
        if mine is None or n == 0:
            add(cat, "BAM sin entradas para tu usuario", WARN,
                f"{base}\\{cur_sid}: {n} entradas. BAM guarda la última ejecución de cada programa; vacío = posible limpieza.",
                "No hay arreglo técnico (se rellena al usar el PC). Si fue accidental, avísalo al staff.")
        else:
            add(cat, "BAM con datos", OK, f"{n} ejecutables registrados")
        break
    if not found:
        add(cat, "BAM no encontrado en el registro", FAIL, "No existe Services\\bam\\State\\UserSettings.",
            fx_set("HKLM", r"SYSTEM\CurrentControlSet\Services\bam", "Start", 1) + "\nReinicia el PC.")

    # Instalación reciente de Windows
    idate = reg_val("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallDate")
    if isinstance(idate, int):
        d = dt.datetime.fromtimestamp(idate)
        days = (dt.datetime.now() - d).days
        st = WARN if days < 7 else INFO
        add(cat, "Fecha de instalación de Windows", st, f"{fmt(d)} ({ago(d)})."
            + (" Una instalación o reseteo muy reciente borra el historial de Windows." if st == WARN else ""),
            "" if st == INFO else "Si reinstalaste/reseteaste Windows hace poco, avísalo al staff antes de la SS.")

    # Tamaño y ruta de los logs de eventos
    probs = []
    for lg in ("Security", "System", "Application"):
        p = rf"SYSTEM\CurrentControlSet\Services\EventLog\{lg}"
        vals = reg_values("HKLM", p) or {}
        ms = vals.get("MaxSize")
        if isinstance(ms, int) and ms < 1048576:
            probs.append(f"{lg}: MaxSize = {ms} bytes (muy pequeño, el log se sobrescribe enseguida)")
        f = vals.get("File")
        if isinstance(f, str) and "winevt\\logs" not in f.lower():
            probs.append(f"{lg}: File = {f} (ruta no estándar)")
    if probs:
        add(cat, "Logs de eventos con configuración sospechosa", FAIL, "\n".join(probs),
            'wevtutil sl Security /ms:20971520\nwevtutil sl System /ms:20971520\nwevtutil sl Application /ms:20971520')
    else:
        add(cat, "Configuración de logs de eventos correcta", OK)

    # Defender: exclusiones
    ex = psj("$p=Get-MpPreference; [pscustomobject]@{Path=@($p.ExclusionPath);Proc=@($p.ExclusionProcess);Ext=@($p.ExclusionExtension)}")
    lines = []
    if ex:
        e = ex[0]
        for k, lab in (("Path", "Ruta"), ("Proc", "Proceso"), ("Ext", "Extensión")):
            for x in e.get(k) or []:
                # Sin exclusiones PowerShell devuelve null; sin admin, "N/A: Must be an administrator..."
                if x and not str(x).startswith("N/A"):
                    lines.append(f"{lab}: {x}")
    for sub in ("Paths", "Processes", "Extensions"):
        for n in (reg_values("HKLM", r"SOFTWARE\Microsoft\Windows Defender\Exclusions" + "\\" + sub) or {}):
            if f"{sub}: {n}" not in lines and not any(n in l for l in lines):
                lines.append(f"{sub}: {n}")
    if lines:
        add(cat, "Exclusiones de Windows Defender", WARN, "\n".join(lines[:40]),
            "Windows Security -> Protección antivirus -> Administrar la configuración -> Exclusiones -> quita las que no reconozcas.\n"
            "O en PowerShell (admin): Remove-MpPreference -ExclusionPath 'RUTA'")
    else:
        add(cat, "Sin exclusiones de Defender", OK)

    # FileSystem (informativo)
    fs = reg_values("HKLM", r"SYSTEM\CurrentControlSet\Control\FileSystem") or {}
    keys = {k: fs[k] for k in ("NtfsDisableLastAccessUpdate", "NtfsDisable8dot3NameCreation", "NtfsMftZoneReservation") if k in fs}
    add(cat, "FileSystem (informativo)", INFO, "\n".join(f"{k} = {v}" for k, v in keys.items()) or "Sin valores relevantes")

    # ACL de claves críticas
    keys = [r"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings", PF, r"SYSTEM\CurrentControlSet\Services\SysMain",
            r"SYSTEM\CurrentControlSet\Services\PcaSvc", r"SYSTEM\CurrentControlSet\Services\DPS",
            r"SYSTEM\CurrentControlSet\Services\EventLog", r"SYSTEM\CurrentControlSet\Control\FileSystem"]
    arr = ",".join(psq("HKLM:\\" + k) for k in keys)
    rows = psj("foreach($p in @(" + arr + ")){ if(Test-Path -LiteralPath $p){ try{$a=Get-Acl -LiteralPath $p; "
               "$d=@($a.Access|Where-Object{$_.AccessControlType -eq 'Deny'}|ForEach-Object{'{0} -> {1}' -f $_.IdentityReference,$_.RegistryRights}); "
               "[pscustomobject]@{Path=$p;Deny=$d}}catch{} } }")
    bad = [f"{r['Path']}: " + "; ".join(r["Deny"]) for r in rows if r.get("Deny")]
    if bad:
        add(cat, "Claves críticas con permisos «Denegar»", FAIL, "\n".join(bad),
            "regedit -> clic derecho en la clave -> Permisos -> Opciones avanzadas -> elimina las entradas «Denegar».\n"
            "(Si no te deja: toma posesión de la clave como administrador.)")
    else:
        add(cat, "Claves críticas sin permisos «Denegar»", OK)

    # Shell Icons (informativo)
    si = reg_values("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Icons")
    if si:
        add(cat, "Shell Icons con valores", INFO, "\n".join(f"{k} = {v}" for k, v in si.items()))


# ------------------------------------------------------------------- servicios
# nombre, ServiceDll esperada, arranques válidos, severidad si está parado
SVC = [
    ("bam", None, {"System", "Boot"}, FAIL, "System", 1),
    ("PcaSvc", "pcasvc.dll", {"Auto", "Manual"}, WARN, "auto", 2),
    ("SysMain", "sysmain.dll", {"Auto"}, FAIL, "auto", 2),
    ("BFE", "bfe.dll", {"Auto"}, FAIL, "auto", 2),
    ("DiagTrack", "diagtrack.dll", {"Auto"}, FAIL, "auto", 2),
    ("DPS", "dps.dll", {"Auto"}, FAIL, "auto", 2),
    ("DcomLaunch", "rpcss.dll", {"Auto"}, FAIL, "auto", 2),
    ("EventLog", "wevtsvc.dll", {"Auto"}, FAIL, "auto", 2),
    ("PlugPlay", "umpnpmgr.dll", {"Auto", "Manual"}, FAIL, "demand", 3),
]


def pid_modules(pid):
    rc, out = run(["tasklist", "/m", "/fi", f"PID eq {pid}", "/fo", "csv", "/nh"])
    for row in csv.reader(io.StringIO(out)):
        if len(row) >= 3:
            mods = row[2].lower()
            # "N/A" (inglés) o "N/D" (español): Windows no deja leer los módulos -> no se puede comprobar
            return mods if ".dll" in mods else ""
    return ""


def check_services():
    cat = "Servicios"
    rows = psj("Get-CimInstance Win32_Service | Where-Object {$_.Name -in 'PcaSvc','SysMain','BFE','DiagTrack','DPS','DcomLaunch','EventLog','PlugPlay','W32Time'} "
               "| Select-Object Name,State,StartMode,ProcessId,PathName; "
               "Get-CimInstance Win32_SystemDriver | Where-Object {$_.Name -in 'bam','FileInfo'} | Select-Object Name,State,StartMode,PathName")
    info = {r["Name"].lower(): r for r in rows if r.get("Name")}
    for name, dll, starts, sev, scarg, snum in SVC:
        r = info.get(name.lower())
        if not r:
            add(cat, f"{name}: no encontrado", FAIL, "El servicio/driver no existe.",
                "Ejecuta en CMD admin:  sfc /scannow  y  DISM /Online /Cleanup-Image /RestoreHealth")
            continue
        issues, fix = [], []
        svc_key = "SYSTEM\\CurrentControlSet\\Services\\" + name
        fixc = (f"sc config {name} start= {scarg}\nnet start {name}\n"
                "Si da «acceso denegado»:\n" + fx_set("HKLM", svc_key, "Start", snum) +
                "\nDespués, SIEMPRE: reinicia el PC y vuelve a ejecutar AstralChecks.")
        st = OK
        if r["StartMode"] == "Disabled" or r["StartMode"] not in starts:
            issues.append(f"Tipo de inicio = {r['StartMode']} (esperado: {'/'.join(sorted(starts))})")
            st = FAIL if r["StartMode"] == "Disabled" else WARN
            fix.append(fixc)
        if r["State"] != "Running":
            issues.append(f"Estado = {r['State']} (debe estar en ejecución)")
            st = FAIL if sev == FAIL else max_status(st, sev)
            fix.append(fixc)
        if dll:
            sd = reg_val("HKLM", rf"SYSTEM\CurrentControlSet\Services\{name}\Parameters", "ServiceDll")
            if not isinstance(sd, str):
                issues.append("Sin ServiceDll en Parameters")
                st = FAIL
            else:
                exp = os.path.expandvars(sd).lower()
                sysdir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "system32").lower()
                if os.path.basename(exp) != dll or not exp.startswith(sysdir):
                    issues.append(f"ServiceDll = {sd} (esperada: %SystemRoot%\\system32\\{dll})")
                    st = FAIL
                    fix.append(f'Restaura la ruta:\nreg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}\\Parameters" /v ServiceDll /t REG_EXPAND_SZ /d "%SystemRoot%\\system32\\{dll}" /f\nReinicia el PC.')
            pn = (r.get("PathName") or "").lower()
            if "svchost.exe" not in pn:
                issues.append(f"ImagePath = {r.get('PathName')} (debería usar svchost.exe)")
                st = FAIL
            pid = r.get("ProcessId") or 0
            if r["State"] == "Running" and pid:
                mods = pid_modules(pid)
                if mods and dll not in mods:
                    issues.append(f"{dll} NO está cargada en el proceso del servicio (PID {pid}): posible unload.")
                    st = max_status(st, FAIL)
                    fix.append(f"Reinicia el servicio:  net stop {name} && net start {name}\nSi persiste, reinicia el PC y ejecuta: sfc /scannow")
        if issues:
            add(cat, f"{name}: problema", st, "\n".join(issues), "\n\n".join(dict.fromkeys(fix)))
        else:
            add(cat, f"{name}: correcto", OK, f"Estado {r['State']}, inicio {r['StartMode']}")

    # Firmas: sysmain.dll y fileinfo.sys
    win = os.environ.get("SystemRoot", r"C:\Windows")
    paths = [os.path.join(win, "System32", "sysmain.dll"), os.path.join(win, "System32", "drivers", "fileinfo.sys")]
    arr = ",".join(psq(p) for p in paths)
    sg = psj("foreach($p in @(" + arr + ")){ if(Test-Path -LiteralPath $p){ $s=Get-AuthenticodeSignature -LiteralPath $p; $i=Get-Item -LiteralPath $p; "
             "[pscustomobject]@{Path=$p;Status=[string]$s.Status;Signer=[string]$s.SignerCertificate.Subject;Size=$i.Length;"
             "Modified=$i.LastWriteTime.ToString('s');Sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash} } "
             "else { [pscustomobject]@{Path=$p;Status='Missing'} } }")
    for s in sg:
        nm = os.path.basename(s["Path"])
        if s["Status"] == "Valid" and "microsoft" in (s.get("Signer") or "").lower():
            add(cat, f"Integridad de {nm}", OK, f"Firma válida de Microsoft. SHA256 {s.get('Sha256')} · modificado {s.get('Modified')}")
        else:
            add(cat, f"Integridad de {nm}", FAIL, f"Firma = {s['Status']} · {s.get('Signer', '')}\n{s['Path']}",
                "CMD admin:\nsfc /verifyfile=" + s["Path"] + "\nsfc /scannow\nDISM /Online /Cleanup-Image /RestoreHealth\nReinicia el PC.")

    # fileinfo.sys cargado (minifiltro)
    fi = info.get("fileinfo")
    rc, out = run(["fltmc", "filters"])
    loaded = "fileinfo" in out.lower()
    if fi and fi["State"] == "Running" and loaded:
        add(cat, "fileinfo.sys cargado (System / minifiltro)", OK, f"Driver en ejecución, inicio {fi['StartMode']}, visible en fltmc.")
    else:
        why = f"Driver: {fi['State'] if fi else 'no encontrado'}, inicio {fi['StartMode'] if fi else '?'}; en fltmc: {'sí' if loaded else 'NO'}"
        if rc != 0:
            why += " (fltmc falló: ¿ejecutas como administrador?)"
        add(cat, "fileinfo.sys NO está cargado", FAIL, why,
            fx_set("HKLM", r"SYSTEM\CurrentControlSet\Services\FileInfo", "Start", 0) + "\nfltmc load FileInfo\nReinicia el PC.")


def max_status(a, b):
    order = {OK: 0, INFO: 1, WARN: 2, FAIL: 3}
    return a if order[a] >= order[b] else b


# ------------------------------------------------------------ carpetas / ACL
OWNER_OK_PREFIX = ("S-1-5-18", "S-1-5-32-544", "S-1-5-80-")

ACL_PS = r"""
foreach($p in @(@@ARR@@)){
 if(-not (Test-Path -LiteralPath $p)){ [pscustomobject]@{Path=$p;Exists=$false}; continue }
 $i=Get-Item -LiteralPath $p -Force
 try{ $a=Get-Acl -LiteralPath $p; $own=$a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  $deny=@($a.Access | Where-Object {$_.AccessControlType -eq 'Deny'} | ForEach-Object { '{0} -> {1}' -f $_.IdentityReference,$_.FileSystemRights })
 }catch{ $own='?'; $deny=@() }
 [pscustomobject]@{Path=$p;Exists=$true;IsDir=$i.PSIsContainer;AttrInt=[int]$i.Attributes;Owner=$own;Deny=$deny;
  Created=$i.CreationTime.ToString('s');Modified=$i.LastWriteTime.ToString('s')}
}
"""


def acl_info(paths):
    arr = ",".join(psq(p) for p in paths)
    return {r["Path"].lower(): r for r in psj(ACL_PS.replace("@@ARR@@", arr))}


def acl_issues(info, user_sid, user_owned=False):
    """-> lista de (severidad, texto)"""
    out = []
    if not info or not info.get("Exists"):
        return out
    for d in info.get("Deny") or []:
        out.append((FAIL, f"Permiso «Denegar»: {d}"))
    a = info.get("AttrInt", 0)
    if a & 0x400:
        out.append((FAIL, "Es un enlace/junction (REPARSE_POINT): puede estar redirigida a otra ruta."))
    if a & 0x1 and not info.get("IsDir"):
        out.append((FAIL, "Archivo de solo lectura (impide que se escriba/actualice)."))
    own = info.get("Owner", "?")
    if own != "?" and not own.startswith(OWNER_OK_PREFIX) and own != user_sid:
        out.append((WARN, f"Propietario inesperado (SID {own})."))
    return out


ACL_FIX = ('Clic derecho -> Propiedades -> Seguridad -> Opciones avanzadas -> quita las entradas «Denegar».\n'
           'Atajo (CMD admin):  icacls "{p}" /reset')


def folder_stats(path, ext=None):
    n = nmatch = 0
    newest = oldest = None
    future = 0
    now = time.time()
    try:
        for e in os.scandir(path):
            try:
                m = e.stat(follow_symlinks=False).st_mtime
            except OSError:
                continue
            n += 1
            if ext and e.name.lower().endswith(ext):
                nmatch += 1
            newest = m if newest is None or m > newest else newest
            oldest = m if oldest is None or m < oldest else oldest
            if m > now + 300:
                future += 1
    except OSError:
        return None
    f = dt.datetime.fromtimestamp
    return {"n": n, "match": nmatch, "newest": f(newest) if newest else None, "oldest": f(oldest) if oldest else None, "future": future}


def check_folders(user_sid):
    cat = "Carpetas y permisos"
    win = os.environ.get("SystemRoot", r"C:\Windows")
    appdata = os.environ.get("APPDATA", "")
    j = os.path.join
    folders = [
        ("Prefetch", j(win, "Prefetch"), "pf"),
        ("Windows\\Temp", j(win, "Temp"), "temp"),
        ("%TEMP%", os.environ.get("TEMP", ""), "temp"),
        ("Recent (shell:recent)", j(appdata, "Microsoft", "Windows", "Recent"), "recent"),
        ("Jumplist Automatic", j(appdata, "Microsoft", "Windows", "Recent", "AutomaticDestinations"), "jump"),
        ("Jumplist Custom", j(appdata, "Microsoft", "Windows", "Recent", "CustomDestinations"), "jump"),
        ("Logs de eventos (winevt)", j(win, "System32", "winevt", "Logs"), "acl"),
        ("Carpeta del hosts", j(win, "System32", "drivers", "etc"), "acl"),
        ("PSReadLine", j(appdata, "Microsoft", "Windows", "PowerShell", "PSReadLine"), "acl"),
        (".minecraft", j(appdata, ".minecraft"), "acl"),
    ]
    acls = acl_info([p for _, p, _ in folders if p])
    prefetcher = reg_val("HKLM", PF, "EnablePrefetcher")
    for label, path, kind in folders:
        if not path:
            continue
        info = acls.get(path.lower())
        issues, fixes = [], []
        if not info or not info.get("Exists"):
            sev = FAIL if kind == "pf" else (INFO if label == ".minecraft" else WARN)
            add(cat, f"{label}: no existe", sev, path,
                "Si la borraste, recréala y reinicia." if kind != "acl" else "")
            continue
        for sev, t in acl_issues(info, user_sid):
            issues.append((sev, t))
        if any(s == FAIL for s, t in issues) or any("Propietario" in t for s, t in issues):
            fixes.append(ACL_FIX.format(p=path))
        detail = [path]
        if kind != "acl":
            st = folder_stats(path, ".pf" if kind == "pf" else None)
            if st is None:
                issues.append((FAIL, "No se puede leer la carpeta (acceso denegado)."))
                fixes.append(ACL_FIX.format(p=path))
            else:
                detail.append(f"{st['n']} elementos · más reciente {fmt(st['newest'])} · más antiguo {fmt(st['oldest'])}")
                if st["future"]:
                    issues.append((WARN, f"{st['future']} elementos con fecha FUTURA (posible manipulación del reloj)."))
                    fixes.append("w32tm /resync   (y no vuelvas a cambiar la hora manualmente)")
                if kind == "pf":
                    npf = st["match"]
                    detail.append(f"{npf} archivos .pf")
                    if prefetcher == 3 and npf == 0:
                        issues.append((FAIL, "Prefetch activo pero SIN archivos .pf: carpeta vaciada."))
                        fixes.append("Se regenera solo al usar el PC. Si la vaciaste, avísalo al staff.")
                    elif npf < 20:
                        issues.append((WARN, f"Solo {npf} .pf (lo normal son cientos): posible limpieza reciente."))
                    if st["newest"] and (dt.datetime.now() - st["newest"]).total_seconds() > 6 * 3600:
                        issues.append((WARN, f"El .pf más reciente es {ago(st['newest'])}: el Prefetch no se está actualizando."))
                        fixes.append(fx_set("HKLM", PF, "EnablePrefetcher", 3) + "\nsc config SysMain start= auto\nnet start SysMain\nReinicia el PC.")
                elif kind in ("recent", "jump") and st["n"] == 0:
                    issues.append((WARN, "Carpeta vacía: puede haberse limpiado el historial reciente."))
        status = OK
        for s, _ in issues:
            status = max_status(status, s)
        add(cat, f"{label}", status, "\n".join(detail + [t for _, t in issues]), "\n\n".join(dict.fromkeys(fixes)))

    # Papelera: borrados recientes (informativo)
    check_recycle(cat)


def check_recycle(cat):
    root = os.path.join(os.environ.get("SystemDrive", "C:") + "\\", "$Recycle.Bin")
    lines = []
    limit = dt.datetime.now() - dt.timedelta(days=3)
    try:
        for sd in os.scandir(root):
            try:
                for f in os.scandir(sd.path):
                    if not f.name.startswith("$I"):
                        continue
                    try:
                        d = open(f.path, "rb").read(700)
                        ver = struct.unpack("<q", d[:8])[0]
                        ft = struct.unpack("<Q", d[16:24])[0]
                        when = dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=ft // 10)
                        when = when.replace(tzinfo=dt.timezone.utc).astimezone().replace(tzinfo=None)
                        if ver == 2:
                            ln = struct.unpack("<i", d[24:28])[0]
                            p = d[28:28 + ln * 2].decode("utf-16le", "replace")
                        else:
                            p = d[24:544].decode("utf-16le", "replace")
                        if when > limit:
                            lines.append((when, p.strip("\x00")))
                    except Exception:
                        continue
            except OSError:
                continue
    except OSError:
        add(cat, "Papelera de reciclaje", INFO, "No se pudo leer (¿administrador?).")
        return
    lines.sort(reverse=True)
    sus = [l for l in lines if l[1].lower().endswith((".exe", ".dll", ".jar", ".sys", ".bat", ".ps1", ".cmd"))]
    add(cat, "Papelera: elementos borrados en los últimos 3 días", WARN if sus else INFO,
        f"{len(lines)} elementos, {len(sus)} ejecutables/scripts.\n" + "\n".join(f"{fmt(w)}  {p}" for w, p in lines[:25]),
        "Informativo. Que sea tuyo y lo reconozcas es normal; el staff puede preguntar por ellos." if sus else "")


# --------------------------------------------------------------- journaling
KEY_RE = re.compile(r"\.pf(\W|$)|consolehost_history|javalauncher|\.evtx|automaticdestinations-ms|customdestinations-ms|sysmain|fileinfo\.sys|\.lnk(\W|$)", re.I)
DEL_RE = re.compile(r"delete|elimin|borrad|supr", re.I)
REN_RE = re.compile(r"rename|renombr|cambio de nombre", re.I)


def read_journal(drive, start, maxlines=6_000_000, maxsec=120):
    cmd = ["fsutil", "usn", "readjournal", drive, f"startusn={start}", "csv"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NOWIN)
    total, hits, t0 = 0, [], time.time()
    for line in io.TextIOWrapper(p.stdout, encoding="oem", errors="replace"):
        total += 1
        if KEY_RE.search(line):
            hits.append(line.strip())
        if total >= maxlines or time.time() - t0 > maxsec:
            p.kill()
            break
    return total, hits


def check_journal():
    cat = "Journaling (USN)"
    drive = os.environ.get("SystemDrive", "C:")
    rc, out = run(["fsutil", "usn", "queryjournal", drive])
    toks = re.findall(r"0x[0-9a-fA-F]+", out)
    if rc != 0 or len(toks) < 3:
        add(cat, "USN Journal no disponible", FAIL, out.strip()[:300] or "fsutil falló (¿administrador?)",
            f"fsutil usn createjournal m=33554432 a=8388608 {drive}")
        return
    jid, first, nxt = (int(t, 16) for t in toks[:3])
    created = dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=jid / 10)
    if 2005 < created.year <= dt.datetime.now().year:
        created = created.replace(tzinfo=dt.timezone.utc).astimezone().replace(tzinfo=None)
        days = (dt.datetime.now() - created).days
        if days < 7:
            add(cat, "USN Journal recreado recientemente", WARN,
                f"El ID del journal indica creación el {fmt(created)} ({ago(created)}). Borrar y recrear el journal oculta el historial de archivos.",
                "No hay arreglo técnico: el historial anterior se perdió. Avísalo al staff.")
        else:
            add(cat, "Fecha de creación del USN Journal", OK, f"{fmt(created)} ({ago(created)})")
    add(cat, "Tamaño del journal", INFO, f"{(nxt - first) / 1048576:.0f} MB de registros disponibles en {drive}")

    start = max(first, nxt - 300 * 1048576)
    total, hits = read_journal(drive, start)
    if total < 3 and start != first:
        total, hits = read_journal(drive, first)
    if total < 3:
        add(cat, "No se pudo leer el journal", WARN, "fsutil readjournal no devolvió datos.")
        return
    pf = [h for h in hits if re.search(r"\.pf(\W|$)", h, re.I)]
    pf_del = [h for h in pf if DEL_RE.search(h)]
    # Los ~RFxxxx.TMP son copias temporales que Windows crea y borra solo al actualizar los jumplists
    lnk_del = [h for h in hits if re.search(r"\.lnk(\W|$)|destinations-ms", h, re.I) and DEL_RE.search(h)
               and not re.search(r"~RF[0-9a-f]+\.TMP", h, re.I)]
    crit = [h for h in hits if re.search(r"consolehost_history|javalauncher|\.evtx|sysmain|fileinfo\.sys", h, re.I)
            and (DEL_RE.search(h) or REN_RE.search(h))]
    add(cat, "Registros analizados", INFO, f"{total} entradas del journal revisadas (últimos ~300 MB).")
    if len(pf_del) >= 30:
        add(cat, "Borrado masivo de archivos .pf", WARN, f"{len(pf_del)} eliminaciones de .pf.\n" + "\n".join(pf_del[-10:]),
            "Windows borra .pf antiguos solo de uno en uno. Si limpiaste el Prefetch tú, avísalo al staff.")
    else:
        add(cat, "Eliminaciones de .pf", OK, f"{len(pf_del)} (normal: Windows recorta el Prefetch)")
    if len(lnk_del) >= 100:  # Windows recorta «Recientes» poco a poco; cientos de golpe = limpieza
        add(cat, "Borrado masivo de accesos recientes (.lnk / jumplists)", WARN,
            f"{len(lnk_del)} eliminaciones.\n" + "\n".join(lnk_del[-10:]), "Avisa al staff si limpiaste «Recientes».")
    if crit:
        add(cat, "Archivos sensibles borrados/renombrados", FAIL, "\n".join(crit[-30:]),
            "ConsoleHost_history, javalauncher.log, .evtx, sysmain y fileinfo no deberían borrarse ni renombrarse. Restáuralos si puedes y avisa al staff.")
    else:
        add(cat, "Sin borrados/renombrados de archivos sensibles", OK,
            "ConsoleHost_history, javalauncher.log, .evtx, sysmain, fileinfo.sys")
    # Papelera/borrado reciente de ejecutables
    exe_del = [h for h in hits if False]  # reservado


# ------------------------------------------------------ PowerShell / launcher
def check_ps_history(user_sid, extra_launcher):
    cat = "PowerShell y launcher"
    appdata = os.environ.get("APPDATA", "")
    hist = os.path.join(appdata, "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")
    launch = []
    la, ap = os.environ.get("LOCALAPPDATA", ""), appdata
    for pat in (os.path.join(ap, ".minecraft", "*javalauncher*.log"), os.path.join(ap, ".minecraft", "logs", "*javalauncher*.log"),
                os.path.join(ap, ".minecraft", "launcher", "*javalauncher*.log"),
                os.path.join(la, "Packages", "Microsoft.4297127D64EC6_*", "LocalCache", "Local", "*", "*javalauncher*.log")):
        launch += glob.glob(pat)
    if extra_launcher:
        launch.append(extra_launcher)
    launch = list(dict.fromkeys(launch))
    acls = acl_info([hist] + launch)

    # ConsoleHost_history.txt
    i = acls.get(hist.lower())
    if not i or not i.get("Exists"):
        add(cat, "ConsoleHost_history.txt no existe", WARN, hist + "\nPuede haberse borrado, o nunca usaste PowerShell.",
            "Si lo borraste: abre PowerShell, escribe algunos comandos y comprueba que se crea de nuevo.")
    else:
        iss = list(acl_issues(i, user_sid))
        try:
            size = os.path.getsize(hist)
        except OSError:
            size = -1
        if size == 0:
            iss.append((WARN, "Archivo vacío (0 bytes)."))
        iss_status = OK
        for s, _ in iss:
            iss_status = max_status(iss_status, s)
        add(cat, "ConsoleHost_history.txt", iss_status,
            f"{hist}\n{size} bytes · modificado {i['Modified'].replace('T', ' ')[:16]} · creado {i['Created'].replace('T', ' ')[:16]}\n"
            + "\n".join(t for _, t in iss),
            (ACL_FIX.format(p=hist) + f'\nattrib -r "{hist}"') if iss_status in (WARN, FAIL) else "")

    # Opciones de PSReadLine
    o = psj("Import-Module PSReadLine -ErrorAction SilentlyContinue; $o=Get-PSReadLineOption; "
            "[pscustomobject]@{Style=[string]$o.HistorySaveStyle;Path=[string]$o.HistorySavePath}")
    if o:
        o = o[0]
        probs = []
        if o.get("Style") == "SaveNothing":
            probs.append("HistorySaveStyle = SaveNothing (no se guarda historial).")
        if o.get("Path") and os.path.normcase(o["Path"]) != os.path.normcase(hist):
            probs.append(f"HistorySavePath = {o['Path']} (redirigido; el estándar es {hist}).")
        if probs:
            add(cat, "PSReadLine modificado", FAIL, "\n".join(probs),
                "Set-PSReadLineOption -HistorySaveStyle SaveIncrementally\n"
                f"Set-PSReadLineOption -HistorySavePath '{hist}'\nQuita esas líneas de tu perfil de PowerShell (ver abajo).")
        else:
            add(cat, "Opciones de PSReadLine correctas", OK, f"Style = {o.get('Style')}")

    # Perfiles de PowerShell
    docs = [os.path.join(os.environ.get("USERPROFILE", ""), "Documents"), os.path.join(os.environ.get("OneDrive", "") or "?", "Documents")]
    profs = []
    for d in docs:
        for sub in ("WindowsPowerShell", "PowerShell"):
            profs += glob.glob(os.path.join(d, sub, "*profile*.ps1"))
    profs += glob.glob(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "*profile*.ps1"))
    sus = []
    for p in dict.fromkeys(profs):
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for kw in ("SaveNothing", "HistorySavePath", "Clear-History", "Remove-Item", "ConsoleHost_history", "Set-PSReadLineOption"):
            if kw.lower() in txt.lower():
                sus.append(f"{p}: contiene «{kw}»")
    if sus:
        add(cat, "Perfil de PowerShell con comandos sospechosos", FAIL, "\n".join(sus),
            "Abre el .ps1 indicado, elimina esas líneas y guarda. (Si no sabes qué hacen, renómbralo a .bak.)")
    elif profs:
        add(cat, "Perfiles de PowerShell revisados", OK, "\n".join(dict.fromkeys(profs)))

    # javalauncher.log
    if not launch:
        add(cat, "javalauncher.log no encontrado", INFO,
            "No existe en las rutas habituales. Es normal si usas otro launcher. Usa --launcher-log RUTA para indicarlo.")
    for p in launch:
        i = acls.get(p.lower())
        iss = list(acl_issues(i, user_sid))
        try:
            size = os.path.getsize(p)
        except OSError:
            size = -1
        if size == 0:
            iss.append((WARN, "Archivo vacío (0 bytes)."))
        st = OK
        for s, _ in iss:
            st = max_status(st, s)
        add(cat, f"{os.path.basename(p)}", st, f"{p}\n{size} bytes · modificado {i['Modified'].replace('T', ' ')[:16] if i else '?'}\n" + "\n".join(t for _, t in iss),
            (ACL_FIX.format(p=p) + f'\nattrib -r "{p}"') if st in (WARN, FAIL) else "")


# ------------------------------------------------------------------------ hora
def ntp_offset():
    for srv in ("time.windows.com", "time.cloudflare.com", "pool.ntp.org"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            t0 = time.time()
            s.sendto(b"\x1b" + 47 * b"\0", (srv, 123))
            data, _ = s.recvfrom(48)
            t1 = time.time()
            w = struct.unpack("!12I", data)
            return w[10] - 2208988800 + w[11] / 2 ** 32 - (t0 + t1) / 2, srv
        except Exception:
            continue
    return None, None


def check_time():
    cat = "Hora del sistema"
    off, srv = ntp_offset()
    if off is None:
        add(cat, "No se pudo comparar con un servidor NTP", INFO, "Sin acceso a internet/UDP 123.")
    elif abs(off) > 60:
        add(cat, "Reloj MUY desfasado", FAIL, f"Desfase de {off:+.0f} s respecto a {srv}.",
            "net start w32time\nw32tm /resync /force\n(o Ajustes -> Hora e idioma -> Sincronizar ahora)")
    elif abs(off) > 5:
        add(cat, "Reloj desfasado", WARN, f"Desfase de {off:+.1f} s respecto a {srv}.", "net start w32time\nw32tm /resync /force")
    else:
        add(cat, "Reloj sincronizado", OK, f"Desfase de {off:+.2f} s respecto a {srv}.")

    w = psj("Get-Service W32Time | Select-Object @{n='S';e={[string]$_.Status}},@{n='T';e={[string]$_.StartType}}")
    if w and w[0].get("T") == "Disabled":
        add(cat, "Servicio de hora (W32Time) deshabilitado", WARN, "El reloj no se sincroniza solo.", "sc config W32Time start= auto\nnet start W32Time\nw32tm /resync")
    boot = ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('s')")
    if boot:
        add(cat, "Último arranque", INFO, f"{boot.replace('T', ' ')[:16]} ({ago(parse_dt(boot))})")

    ev = psj("Get-WinEvent -FilterHashtable @{LogName='Security';Id=4616;StartTime=(Get-Date).AddDays(-30)} -ErrorAction SilentlyContinue | Select-Object -First 25 | "
             "ForEach-Object{[pscustomobject]@{T=$_.TimeCreated.ToString('s');Prev=([datetime]$_.Properties[4].Value).ToString('s');New=([datetime]$_.Properties[5].Value).ToString('s');"
             "Delta=[math]::Round((([datetime]$_.Properties[5].Value)-([datetime]$_.Properties[4].Value)).TotalSeconds);Proc=[string]$_.Properties[7].Value}}")
    sus = [e for e in ev if abs(e.get("Delta") or 0) > 120 or not (e.get("Proc") or "").lower().endswith("svchost.exe")]
    if sus:
        add(cat, "Cambios de hora del sistema (Evento 4616)", WARN,
            "\n".join(f"{e['T'].replace('T', ' ')}  {e['Prev'][11:]} -> {e['New'][11:]}  Δ{e['Delta']}s  por {e['Proc']}" for e in sus[:15]),
            "No hay arreglo técnico. Deja el reloj en automático (w32tm /resync) y explica al staff el motivo.")
    else:
        add(cat, "Sin cambios de hora sospechosos (30 días)", OK, f"{len(ev)} eventos 4616, todos del servicio de hora.")

    for log, eid, prov, name in (("Security", 1102, "", "Security"), ("System", 104, "Microsoft-Windows-Eventlog", "System")):
        flt = f"@{{LogName='{log}';Id={eid}}}"
        cl = psj(f"Get-WinEvent -FilterHashtable {flt} -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object{{[pscustomobject]@{{T=$_.TimeCreated.ToString('s')}}}}")
        if cl:
            d = parse_dt(cl[0]["T"])
            days = (dt.datetime.now() - d).days if d else 999
            st = FAIL if days <= 7 else (WARN if days <= 90 else INFO)
            add(cat, f"Log de eventos «{name}» borrado (ID {eid})", st,
                "Fechas: " + ", ".join(fmt(parse_dt(c["T"])) for c in cl) + f"\nÚltimo borrado {ago(d)}.",
                "No hay arreglo técnico: el log no se puede recuperar. Avísalo al staff." if st != INFO else "")
        else:
            add(cat, f"Log «{name}» no ha sido borrado", OK)


# -------------------------------------------------------- red / navegadores
def check_network():
    cat = "Firewall, hosts e Internet"
    # hosts
    win = os.environ.get("SystemRoot", r"C:\Windows")
    dbp = reg_val("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "DataBasePath")
    if isinstance(dbp, str) and os.path.normcase(os.path.expandvars(dbp)) != os.path.normcase(os.path.join(win, "System32", "drivers", "etc")):
        add(cat, "Ruta del archivo hosts redirigida", FAIL, f"DataBasePath = {dbp}",
            fx_set("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "DataBasePath", r"%SystemRoot%\System32\drivers\etc", "REG_EXPAND_SZ"))
    hp = os.path.join(win, "System32", "drivers", "etc", "hosts")
    try:
        lines = [l.strip() for l in open(hp, encoding="utf-8", errors="replace") if l.strip() and not l.strip().startswith("#")]
    except OSError as e:
        lines = None
        add(cat, "No se puede leer el archivo hosts", FAIL, str(e), "Comprueba permisos de " + hp)
    if lines is not None:
        if lines:
            add(cat, f"hosts con {len(lines)} entradas activas", WARN, "\n".join(lines[:40]),
                f'1) Abre el Bloc de notas como administrador\n2) Abre {hp}\n3) Borra las líneas anteriores (deja solo comentarios con #)\n4) Guarda\n5) ipconfig /flushdns')
        else:
            add(cat, "hosts limpio", OK, "Sin entradas activas.")

    # Firewall
    prof = psj("Get-NetFirewallProfile | Select-Object Name,Enabled,@{n='In';e={[string]$_.DefaultInboundAction}},@{n='Out';e={[string]$_.DefaultOutboundAction}}")
    bad = [f"Perfil {p['Name']}: Enabled={p['Enabled']}, Out={p['Out']}" for p in prof if p.get("Out") == "Block" or p.get("Enabled") in (False, 0)]
    if bad:
        add(cat, "Firewall desactivado o con salida bloqueada", FAIL, "\n".join(bad),
            "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True\nSet-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow")
    elif prof:
        add(cat, "Perfiles de firewall correctos", OK, "\n".join(f"{p['Name']}: Enabled={p['Enabled']}, Out={p['Out']}" for p in prof))
    rules = psj("Get-NetFirewallRule -Enabled True -Action Block -Direction Outbound -ErrorAction SilentlyContinue | ForEach-Object{ $a=$_ | Get-NetFirewallApplicationFilter; "
                "[pscustomobject]@{Name=$_.DisplayName;Group=[string]$_.Group;Program=[string]$a.Program} }")
    if rules:
        det = "\n".join(f"{r['Name']}  ->  {r['Program']}" for r in rules[:40])
        java = any(re.search(r"java|minecraft|launcher|browser|chrome|brave|edge", (r.get("Program") or "") + (r.get("Name") or ""), re.I) for r in rules)
        add(cat, f"{len(rules)} reglas de firewall que BLOQUEAN salida", WARN if java or any(not r.get("Group") for r in rules) else INFO, det,
            'Elimina las que no reconozcas:\nRemove-NetFirewallRule -DisplayName "NOMBRE"\n(o wf.msc -> Reglas de salida)')
    else:
        add(cat, "Sin reglas de firewall que bloqueen salida", OK)

    # Opciones de Internet
    IS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    probs = []
    for hv in ("HKCU", "HKLM"):
        v = reg_values(hv, IS) or {}
        if v.get("ProxyEnable") == 1:
            probs.append(f"{hv}: proxy activo -> {v.get('ProxyServer')}")
        if v.get("AutoConfigURL"):
            probs.append(f"{hv}: AutoConfigURL = {v['AutoConfigURL']}")
        for z in range(4):
            for base in (IS, r"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"):
                zv = reg_values(hv, base + rf"\Zones\{z}") or {}
                if zv.get("1803") == 3:
                    probs.append(f"{hv}\\{base}\\Zones\\{z}: 1803 = 3 (descargas de archivos BLOQUEADAS)")
        for sub in ("Domains", "EscDomains"):
            for r, n, v in reg_tree(hv, IS + rf"\ZoneMap\{sub}"):
                if n == "*" and v == 4 or (isinstance(v, int) and v == 4):
                    probs.append(f"{hv}: sitio en zona RESTRINGIDA -> {r}")
    if probs:
        add(cat, "Opciones de Internet modificadas", FAIL, "\n".join(probs[:40]),
            "Panel de control -> Opciones de Internet:\n - Conexiones -> Configuración de LAN -> desmarca el proxy\n"
            " - Seguridad -> «Restablecer todas las zonas al nivel predeterminado»\n - Seguridad -> Sitios restringidos -> Sitios -> elimina los de la lista\n"
            "O borra los valores con reg delete (ver rutas del detalle).")
    else:
        add(cat, "Opciones de Internet correctas", OK, "Sin proxy, sin descargas bloqueadas ni sitios restringidos.")

    # Políticas de navegadores
    browsers = [("Brave", r"Software\Policies\BraveSoftware\Brave"), ("Chrome", r"Software\Policies\Google\Chrome"), ("Edge", r"Software\Policies\Microsoft\Edge")]
    for name, base in browsers:
        items = []
        for hv in ("HKCU", "HKLM"):
            for r, n, v in reg_tree(hv, base):
                items.append(f"{hv}\\{base}\\{r}\\{n} = {v}".replace("\\\\", "\\"))
        if items:
            add(cat, f"{name}: políticas activas ({len(items)})", WARN, "\n".join(items[:30]),
                f'Si NO son de tu empresa/colegio, bórralas:\nreg delete "HKCU\\{base}" /f\nreg delete "HKLM\\{base}" /f\nReinicia el navegador y comprueba {name.lower()}://policy')
        else:
            add(cat, f"{name}: sin políticas (URLBlocklist, descargas, extensiones forzadas)", OK)

    # Extensiones de navegador (Chromium)
    la = os.environ.get("LOCALAPPDATA", "")
    roots = {"Brave": os.path.join(la, "BraveSoftware", "Brave-Browser", "User Data"), "Chrome": os.path.join(la, "Google", "Chrome", "User Data"),
             "Edge": os.path.join(la, "Microsoft", "Edge", "User Data")}
    risky = {"webRequestBlocking", "declarativeNetRequest", "declarativeNetRequestWithHostAccess", "proxy", "downloads", "management", "debugger", "webRequest"}
    blockers = {"webRequestBlocking", "declarativeNetRequest", "declarativeNetRequestWithHostAccess", "proxy"}
    for bn, root in roots.items():
        if not os.path.isdir(root):
            continue
        total, flagged, hard = 0, [], False
        for prof in glob.glob(os.path.join(root, "Default")) + glob.glob(os.path.join(root, "Profile *")):
            for ext in glob.glob(os.path.join(prof, "Extensions", "*")):
                vers = sorted(glob.glob(os.path.join(ext, "*")))
                if not vers:
                    continue
                try:
                    man = json.load(open(os.path.join(vers[-1], "manifest.json"), encoding="utf-8-sig"))
                except Exception:
                    continue
                total += 1
                perms = {p for p in (man.get("permissions", []) + man.get("host_permissions", [])) if isinstance(p, str)}
                hit = sorted(perms & risky)
                if hit:
                    nm = ext_name(vers[-1], man)
                    flagged.append(f"{nm} [{os.path.basename(ext)}] -> {', '.join(hit)}")
                    hard = hard or bool(perms & blockers)
        if flagged:
            add(cat, f"{bn}: {len(flagged)} extensiones con permisos para bloquear/filtrar webs o descargas", WARN if hard else INFO, "\n".join(flagged[:30]),
                "Es normal en bloqueadores de anuncios y gestores de scripts (uBlock, AdBlock, Tampermonkey...). "
                f"Solo asegúrate de reconocer cada una: abre {bn.lower()}://extensions y elimina las que no sepas qué son.")
        else:
            add(cat, f"{bn}: extensiones sin permisos de riesgo", OK, f"{total} extensiones revisadas")


def ext_name(ver_dir, man):
    n = str(man.get("name", ""))
    if n.startswith("__MSG_"):
        key = n[6:-2].lower()
        for loc in (man.get("default_locale", "en"), "en", "en_US", "es"):
            p = os.path.join(ver_dir, "_locales", loc, "messages.json")
            if os.path.isfile(p):
                try:
                    for k, v in json.load(open(p, encoding="utf-8-sig")).items():
                        if k.lower() == key:
                            return v.get("message", n)
                except Exception:
                    pass
    return n


# ------------------------------------------------------------------- informe
CSS = """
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
pre{background:var(--code);border-radius:8px;padding:9px 11px;overflow:auto;white-space:pre-wrap;word-break:break-word;font:12.5px/1.45 Consolas,monospace;margin:8px 0 0}
.fixl{font-size:12px;color:var(--mut);margin-top:10px;display:flex;justify-content:space-between;align-items:center}.fixl button{border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:6px;cursor:pointer;padding:2px 8px}
@media(max-width:640px){.sum{grid-template-columns:repeat(2,1fr)}}
"""

JS = """
document.querySelectorAll('.bar button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.bar button').forEach(x=>x.classList.remove('on'));b.classList.add('on');
const s=b.dataset.s;document.querySelectorAll('.f').forEach(f=>f.style.display=(s==='ALL'||f.classList.contains(s))?'':'none');});
document.querySelectorAll('.cp').forEach(b=>b.onclick=()=>{navigator.clipboard.writeText(b.closest('.f').querySelector('.fx').innerText);b.textContent='¡Copiado!';setTimeout(()=>b.textContent='Copiar',1500)});
"""


def build_html(meta):
    e = html.escape
    order = [FAIL, WARN, INFO, OK]
    cnt = {s: sum(1 for f in FINDINGS if f.status == s) for s in order}
    if cnt[FAIL]:
        verdict = (f"Se han encontrado {cnt[FAIL]} problema(s) importante(s). Arregla cada punto en rojo (tú mismo o con ayuda "
                   "del SS Team por ticket), REINICIA EL PC y vuelve a ejecutar AstralChecks para comprobar que todo quedó en verde.")
    elif cnt[WARN]:
        verdict = f"No hay fallos críticos, pero hay {cnt[WARN]} aviso(s) que conviene revisar."
    else:
        verdict = "Todo correcto: no se han detectado problemas."
    cats, seen = [], set()
    for f in FINDINGS:
        if f.cat not in seen:
            seen.add(f.cat)
            cats.append(f.cat)
    parts = [f"<!doctype html><html lang='es'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>AstralChecks · Informe</title><style>{CSS}</style></head><body><div class='w'>"
             f"<h1>AstralChecks</h1><div class='mut'>Informe generado el {e(meta['when'])} · {e(meta['host'])} · {e(meta['os'])} · administrador: {'sí' if meta['admin'] else 'NO (resultados incompletos)'}</div>"
             f"<div class='verdict'>{e(verdict)}</div>"
             "<div class='verdict' style='border-left:5px solid var(--fail)'>&#128257; OBLIGATORIO: después de arreglar cualquier punto "
             "(con los comandos del informe o con ayuda del SS Team), <u>reinicia el PC</u> y vuelve a ejecutar AstralChecks para "
             "comprobar que todo quedó encendido. Hazlo ANTES de abrir Minecraft: un servicio encendido o reiniciado en la misma "
             "sesión, sin reiniciar el PC, puede ser motivo de sanción.</div><div class='sum'>"
             f"<div><b style='color:var(--fail)'>{cnt[FAIL]}</b>Críticos</div><div><b style='color:var(--warn)'>{cnt[WARN]}</b>Avisos</div>"
             f"<div><b style='color:var(--info)'>{cnt[INFO]}</b>Información</div><div><b style='color:var(--ok)'>{cnt[OK]}</b>Correctos</div></div>"
             "<div class='bar'><button class='on' data-s='ALL'>Todos</button><button data-s='FAIL'>Críticos</button><button data-s='WARN'>Avisos</button>"
             "<button data-s='INFO'>Info</button><button data-s='OK'>Correctos</button></div>"]
    lab = {FAIL: "CRÍTICO", WARN: "AVISO", INFO: "INFO", OK: "OK"}
    for c in cats:
        parts.append(f"<h2>{e(c)}</h2>")
        for f in sorted([x for x in FINDINGS if x.cat == c], key=lambda x: order.index(x.status)):
            parts.append(f"<div class='f {f.status}'><div class='t'><span class='badge {f.status}'>{lab[f.status]}</span>{e(f.title)}</div>")
            if f.detail:
                parts.append(f"<pre>{e(f.detail)}</pre>")
            if f.fix:
                parts.append(f"<div class='fixl'><span>Cómo arreglarlo (CMD o PowerShell como administrador):</span><button class='cp'>Copiar</button></div><pre class='fx'>{e(f.fix)}</pre>")
            parts.append("</div>")
    parts.append("<p class='mut' style='margin-top:30px'>AstralChecks solo lee el estado del sistema; no modifica nada. "
                 "Los comandos de «Cómo arreglarlo» los ejecutas tú, bajo tu responsabilidad.<br>"
                 "¿Dudas? Abre un ticket en el Discord de AstralMC y adjunta este informe: el staff te ayuda.</p>"
                 f"<script>{JS}</script></div></body></html>")
    return "".join(parts)


# ---------------------------------------------------------------------- main
def elevate():
    if getattr(sys, "frozen", False):
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        params = " ".join(f'"{a}"' for a in sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--no-open", action="store_true")
    ap.add_argument("--skip-journal", action="store_true")
    ap.add_argument("--launcher-log")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-elevate", action="store_true")
    ap.add_argument("--no-pause", action="store_true")
    a = ap.parse_args()
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    if os.name != "nt":
        print("AstralChecks solo funciona en Windows.")
        return 1
    if not is_admin() and not a.no_elevate:
        print("Pidiendo permisos de administrador...")
        elevate()
        return 0
    print("== AstralChecks v0.4 ==  (solo lectura)\n")
    sid = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value")
    steps = [("Registro", check_registry), ("Servicios e integridad", check_services), ("Carpetas y permisos", lambda: check_folders(sid)),
             ("PowerShell y launcher", lambda: check_ps_history(sid, a.launcher_log)), ("Hora del sistema", check_time), ("Red, hosts y navegadores", check_network)]
    if not a.skip_journal:
        steps.insert(3, ("Journaling USN (puede tardar)", check_journal))
    for name, fn in steps:
        print(f"[*] {name}...", flush=True)
        try:
            fn()
        except Exception as ex:
            add("Errores internos", f"El módulo «{name}» falló", INFO, repr(ex))
    meta = {"when": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "host": os.environ.get("COMPUTERNAME", "?"),
            "os": ps("(Get-CimInstance Win32_OperatingSystem).Caption") or "Windows", "admin": is_admin()}
    base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else sys.argv[0]))
    out = a.out or os.path.join(base, "AstralChecks_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S") + ".html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(build_html(meta))
    if a.json:
        with open(os.path.splitext(out)[0] + ".json", "w", encoding="utf-8") as fh:
            json.dump([f.__dict__ for f in FINDINGS], fh, ensure_ascii=False, indent=2)
    c = {s: sum(1 for f in FINDINGS if f.status == s) for s in (FAIL, WARN, INFO, OK)}
    print(f"\nCríticos: {c[FAIL]} | Avisos: {c[WARN]} | Info: {c[INFO]} | OK: {c[OK]}\nInforme: {out}")
    if not a.no_open:
        webbrowser.open("file:///" + out.replace("\\", "/"))
    if not a.no_pause and sys.stdin and sys.stdin.isatty():
        input("\nEnter para salir...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
