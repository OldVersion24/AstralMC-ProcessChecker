//! Comprobación de administrador y relanzado con UAC.
#[cfg(windows)]
pub fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

#[cfg(not(windows))]
pub fn is_admin() -> bool {
    false
}

/// Relanza el programa con UAC (`runas`) y los mismos argumentos.
#[cfg(windows)]
pub fn relaunch_elevated() {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let args = std::env::args().skip(1).map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(" ");
    unsafe {
        ShellExecuteW(std::ptr::null_mut(), wide("runas").as_ptr(), wide(&exe).as_ptr(), wide(&args).as_ptr(), std::ptr::null(), SW_SHOWNORMAL);
    }
}

#[cfg(not(windows))]
pub fn relaunch_elevated() {}
