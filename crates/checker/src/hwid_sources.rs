//! Lectura de las fuentes del HWID con APIs nativas (nunca PowerShell).

pub fn read_raw_sources() -> Vec<(&'static str, Option<String>)> {
    #[cfg(windows)]
    {
        let (uuid, board) = win::smbios();
        vec![("bios_uuid", uuid), ("board_serial", board), ("disk_serial", win::disk_serial()), ("machine_guid", win::machine_guid())]
    }
    #[cfg(not(windows))]
    {
        vec![("bios_uuid", None), ("board_serial", None), ("disk_serial", None), ("machine_guid", None)]
    }
}

#[cfg(windows)]
mod win {
    use crate::smbios::parse_smbios;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, StorageDeviceProperty, STORAGE_PROPERTY_QUERY};
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;

    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");

    pub fn smbios() -> (Option<String>, Option<String>) {
        unsafe {
            let n = GetSystemFirmwareTable(RSMB, 0, null_mut(), 0);
            if n == 0 {
                return (None, None);
            }
            let mut buf = vec![0u8; n as usize];
            let got = GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr().cast(), n);
            if got == 0 || got > n {
                return (None, None);
            }
            parse_smbios(&buf[..got as usize])
        }
    }

    pub fn machine_guid() -> Option<String> {
        use winreg::{enums::*, RegKey};
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ | KEY_WOW64_64KEY)
            .ok()?
            .get_value::<String, _>("MachineGuid")
            .ok()
    }

    /// Serie del disco físico 0 mediante IOCTL_STORAGE_QUERY_PROPERTY.
    pub fn disk_serial() -> Option<String> {
        unsafe {
            let path: Vec<u16> = r"\\.\PhysicalDrive0".encode_utf16().chain(Some(0)).collect();
            let h = CreateFileW(path.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null_mut(), OPEN_EXISTING, 0, null_mut());
            if h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut q: STORAGE_PROPERTY_QUERY = std::mem::zeroed();
            q.PropertyId = StorageDeviceProperty;
            q.QueryType = PropertyStandardQuery;
            let mut buf = vec![0u8; 1024];
            let mut ret = 0u32;
            let ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32, buf.as_mut_ptr().cast(), buf.len() as u32, &mut ret, null_mut());
            CloseHandle(h);
            if ok == 0 || ret < 28 {
                return None;
            }
            // STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset está en el byte 24
            let off = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) as usize;
            if off == 0 || off >= ret as usize {
                return None;
            }
            let end = buf[off..ret as usize].iter().position(|&b| b == 0).map_or(ret as usize, |p| off + p);
            Some(String::from_utf8_lossy(&buf[off..end]).trim().to_string())
        }
    }
}
