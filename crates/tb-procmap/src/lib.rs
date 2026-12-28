use std::net::SocketAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub process_name: String,
    pub exec_path: String,
    pub app_bundle_path: String,
}

#[derive(Clone)]
struct CachedEntry {
    info: ProcessInfo,
    expires_at: Instant,
}

/// Fast, zero-subprocess local socket-to-process resolver with short-TTL caching.
pub struct ProcessMapper {
    cache: DashMap<(bool, u16), CachedEntry>,
    ttl: Duration,
}

impl Default for ProcessMapper {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessMapper {
    pub fn new() -> Self {
        Self {
            cache: DashMap::new(),
            ttl: Duration::from_millis(2500),
        }
    }

    pub fn lookup_tcp(&self, local_peer: SocketAddr) -> Option<ProcessInfo> {
        if !local_peer.ip().is_loopback() && !local_peer.ip().is_unspecified() {
            // Still valid for TUN local interface addresses (e.g. 198.51.100.1)
        }
        self.lookup(false, local_peer.port())
    }

    pub fn lookup_udp(&self, local_peer: SocketAddr) -> Option<ProcessInfo> {
        self.lookup(true, local_peer.port())
    }

    pub fn lookup(&self, is_udp: bool, src_port: u16) -> Option<ProcessInfo> {
        if src_port == 0 {
            return None;
        }
        let now = Instant::now();
        if let Some(ent) = self.cache.get(&(is_udp, src_port)) {
            if ent.expires_at > now {
                return Some(ent.info.clone());
            }
        }
        if self.cache.len() > 1024 {
            self.cache.retain(|_, v| v.expires_at > now);
        }
        let resolved = platform::find_socket_owner(is_udp, src_port)?;
        self.cache.insert(
            (is_udp, src_port),
            CachedEntry {
                info: resolved.clone(),
                expires_at: now + self.ttl,
            },
        );
        Some(resolved)
    }
}

pub fn build_process_info_from_path(pid: u32, raw_path: &str) -> ProcessInfo {
    let raw_canonical = std::fs::canonicalize(raw_path)
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_else(|| raw_path.to_string());
    let canonical = if let Some(unc) = raw_canonical.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw_canonical.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        raw_canonical
    };

    let process_name = canonical
        .rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();

    let app_bundle_path = extract_macos_app_bundle(&canonical).unwrap_or_default();

    ProcessInfo {
        pid,
        process_name,
        exec_path: canonical,
        app_bundle_path,
    }
}

fn extract_macos_app_bundle(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let idx = lower.find(".app/")?;
    Some(path[..idx + 4].to_string())
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDLISTFDS: libc::c_int = 1;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    const SOCKINFO_IN: libc::c_int = 1;
    const SOCKINFO_TCP: libc::c_int = 2;
    const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    extern "C" {
        fn proc_listpids(
            r#type: u32,
            typeinfo: u32,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidfdinfo(
            pid: libc::c_int,
            fd: i32,
            flavor: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    pub fn find_socket_owner(is_udp: bool, want_port: u16) -> Option<ProcessInfo> {
        unsafe {
            let mut pids = vec![0i32; 2048];
            let bytes = proc_listpids(
                PROC_ALL_PIDS,
                0,
                pids.as_mut_ptr() as *mut libc::c_void,
                (pids.len() * std::mem::size_of::<i32>()) as libc::c_int,
            );
            if bytes <= 0 {
                return None;
            }
            let pid_count = (bytes as usize) / std::mem::size_of::<i32>();
            let want_kind = if is_udp { SOCKINFO_IN } else { SOCKINFO_TCP };
            let want_be_port = want_port.to_be() as libc::c_int;

            let mut fds = vec![
                ProcFdInfo {
                    proc_fd: 0,
                    proc_fdtype: 0
                };
                512
            ];
            // Verified macOS XNU <sys/proc_info.h> `struct socket_fdinfo` ABI layout (64-bit Darwin):
            // - sizeof(socket_fdinfo) = 792
            // - psi.soi_family (c_int) at offset 184
            // - psi.soi_kind   (c_int) at offset 256
            // - psi.soi_proto.{pri_in,pri_tcp.tcpsi_ini}.insi_lport (c_int, network byte order) at offset 268
            const SOCKET_FDINFO_SIZE: libc::c_int = 792;
            let mut sbuf = [0u8; 792];

            for &pid in &pids[..pid_count] {
                if pid <= 0 {
                    continue;
                }
                let fd_bytes = proc_pidinfo(
                    pid,
                    PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr() as *mut libc::c_void,
                    (fds.len() * std::mem::size_of::<ProcFdInfo>()) as libc::c_int,
                );
                if fd_bytes <= 0 {
                    continue;
                }
                let fd_cnt = (fd_bytes as usize) / std::mem::size_of::<ProcFdInfo>();
                for fd_ent in &fds[..fd_cnt] {
                    if fd_ent.proc_fdtype != PROX_FDTYPE_SOCKET {
                        continue;
                    }
                    let got = proc_pidfdinfo(
                        pid,
                        fd_ent.proc_fd,
                        PROC_PIDFDSOCKETINFO,
                        sbuf.as_mut_ptr() as *mut libc::c_void,
                        SOCKET_FDINFO_SIZE,
                    );
                    if got < SOCKET_FDINFO_SIZE {
                        continue;
                    }
                    let fam = i32::from_ne_bytes(sbuf[184..188].try_into().unwrap());
                    if fam != libc::AF_INET && fam != libc::AF_INET6 {
                        continue;
                    }
                    let kind = i32::from_ne_bytes(sbuf[256..260].try_into().unwrap());
                    if kind != want_kind {
                        continue;
                    }
                    let lport = i32::from_ne_bytes(sbuf[268..272].try_into().unwrap());
                    if lport == want_be_port {
                        let mut pbuf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
                        let plen = proc_pidpath(
                            pid,
                            pbuf.as_mut_ptr() as *mut libc::c_void,
                            PROC_PIDPATHINFO_MAXSIZE as u32,
                        );
                        if plen > 0 {
                            let raw_str = String::from_utf8_lossy(&pbuf[..plen as usize]).to_string();
                            return Some(build_process_info_from_path(pid as u32, &raw_str));
                        }
                    }
                }
            }
            None
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub fn find_socket_owner(is_udp: bool, want_port: u16) -> Option<ProcessInfo> {
        let want_be = want_port.to_be() as u32;
        let pid = if is_udp {
            find_udp_pid(want_be)?
        } else {
            find_tcp_pid(want_be)?
        };
        if pid == 0 {
            return None;
        }
        let path = query_win_process_path(pid)?;
        Some(build_process_info_from_path(pid, &path))
    }

    fn find_tcp_pid(want_be_port: u32) -> Option<u32> {
        unsafe {
            let mut size = 0u32;
            let rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize + 256];
            let mut actual = buf.len() as u32;
            if GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut actual,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) != 0
            {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == want_be_port && row.dwOwningPid > 0 {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }

    fn find_udp_pid(want_be_port: u32) -> Option<u32> {
        unsafe {
            let mut size = 0u32;
            let rc = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize + 256];
            let mut actual = buf.len() as u32;
            if GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut actual,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) != 0
            {
                return None;
            }
            let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
            for row in rows {
                if (row.dwLocalPort & 0xFFFF) == want_be_port && row.dwOwningPid > 0 {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }

    fn query_win_process_path(pid: u32) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut wbuf = vec![0u16; 1024];
            let mut len = wbuf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, wbuf.as_mut_ptr(), &mut len);
            let _ = CloseHandle(h);
            if ok == 0 || len == 0 {
                return None;
            }
            Some(String::from_utf16_lossy(&wbuf[..len as usize]))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;
    pub fn find_socket_owner(_is_udp: bool, _want_port: u16) -> Option<ProcessInfo> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn resolves_own_tcp_socket_pid() {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let local_client_addr = client.local_addr().unwrap();
        let _accepted = ln.accept().unwrap();

        let mapper = ProcessMapper::new();
        if let Some(info) = mapper.lookup_tcp(local_client_addr) {
            assert_eq!(info.pid, std::process::id());
            assert!(!info.exec_path.is_empty());
        } else if cfg!(any(target_os = "macos", target_os = "windows")) {
            panic!("expected own TCP socket PID resolved on macOS/Windows");
        }
    }

    #[test]
    fn strips_windows_verbatim_and_unc_prefixes() {
        let info = build_process_info_from_path(
            42,
            r"\\?\C:\Users\Alice\AppData\Local\Programs\Claude\Claude.exe",
        );
        assert_eq!(
            info.exec_path,
            r"C:\Users\Alice\AppData\Local\Programs\Claude\Claude.exe"
        );
        assert_eq!(info.process_name, "Claude.exe");

        let unc = build_process_info_from_path(43, r"\\?\UNC\fileserver\share\tool.exe");
        assert_eq!(unc.exec_path, r"\\fileserver\share\tool.exe");
        assert_eq!(unc.process_name, "tool.exe");
    }
}
