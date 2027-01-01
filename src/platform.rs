//! Cross-platform OS shim for Linux, macOS, and Windows (`#![forbid(unsafe_code)]`, 0 crates).

use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

pub const WINDOWS_UDS_UNSUPPORTED_ERR: &str =
    "unix: domain sockets require Linux or macOS; use 127.0.0.1:<port> on Windows";

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm", target_arch = "powerpc", target_arch = "powerpc64")))]
pub(crate) const O_NOFOLLOW: i32 = 0x8000;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64", target_arch = "riscv32", target_arch = "s390x", target_arch = "loongarch64")))]
pub(crate) const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64", target_arch = "riscv32", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x", target_arch = "loongarch64")))]
pub(crate) const O_NONBLOCK: i32 = 0x800;
#[cfg(all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const O_NONBLOCK: i32 = 0x0004;
#[cfg(all(unix, not(any(
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64", target_arch = "arm", target_arch = "riscv64", target_arch = "riscv32", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x", target_arch = "loongarch64")),
    all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64"))
))))]
compile_error!("Define exact O_NOFOLLOW/O_NONBLOCK constants for this Unix target");

fn open_opts_unix(opts: &mut OpenOptions, mode: Option<u32>, nofollow: bool, nonblock: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(m) = mode {
            opts.mode(m);
        }
        let mut flags = 0;
        if nofollow { flags |= O_NOFOLLOW; }
        if nonblock { flags |= O_NONBLOCK; }
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    #[cfg(not(unix))]
    let _ = (opts, mode, nofollow, nonblock);
}

pub(crate) fn open_read_nofollow_nonblock(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    open_opts_unix(&mut o, None, true, true);
    o.open(path)
}

pub(crate) fn create_new_file_with_mode(path: &Path, mode: u32, nonblock: bool) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    open_opts_unix(&mut o, Some(mode), true, nonblock);
    o.open(path)
}

pub(crate) fn create_new_append_0600(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.append(true).create_new(true);
    open_opts_unix(&mut o, Some(0o600), true, false);
    o.open(path)
}

pub(crate) fn open_append_0600(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true);
    open_opts_unix(&mut o, Some(0o600), true, false);
    o.open(path)
}

pub(crate) fn set_file_mode(file: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    { let _ = (file, mode); Ok(()) }
}

#[allow(dead_code)]
pub(crate) fn set_path_mode(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    { let _ = (path, mode); Ok(()) }
}

pub(crate) fn create_dir_0700(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let mut b = DirBuilder::new();
    #[cfg(not(unix))]
    let b = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

pub(crate) fn create_dir_all_0700(path: &Path) -> io::Result<()> {
    let mut b = DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

pub(crate) struct DirSyncHandle {
    #[cfg(unix)]
    file: File,
}

impl DirSyncHandle {
    pub(crate) fn open(dir: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            let mut o = OpenOptions::new();
            o.read(true);
            open_opts_unix(&mut o, None, true, false);
            Ok(Self { file: o.open(dir)? })
        }
        #[cfg(not(unix))]
        {
            if !std::fs::symlink_metadata(dir)?.file_type().is_dir() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a real directory"));
            }
            Ok(Self {})
        }
    }

    pub(crate) fn sync_all(&self) -> io::Result<()> {
        #[cfg(unix)]
        { self.file.sync_all() }
        #[cfg(not(unix))]
        { Ok(()) }
    }
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    DirSyncHandle::open(dir)?.sync_all()
}

pub(crate) fn metadata_mode(meta: &Metadata) -> Option<u32> {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; Some(meta.permissions().mode()) }
    #[cfg(not(unix))]
    { let _ = meta; None }
}

pub(crate) fn is_private_key_mode_ok(meta: &Metadata) -> bool {
    metadata_mode(meta).map(|m| (m & 0o077) == 0).unwrap_or(true)
}

pub(crate) fn file_identity(meta: &Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    { use std::os::unix::fs::MetadataExt; Some((meta.dev(), meta.ino())) }
    #[cfg(not(unix))]
    { let _ = meta; None }
}

#[allow(dead_code)]
pub(crate) fn metadata_nlink(meta: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    { use std::os::unix::fs::MetadataExt; Some(meta.nlink()) }
    #[cfg(not(unix))]
    { let _ = meta; None }
}

#[allow(dead_code)]
pub(crate) fn metadata_uid(meta: &Metadata) -> Option<u32> {
    #[cfg(unix)]
    { use std::os::unix::fs::MetadataExt; Some(meta.uid()) }
    #[cfg(not(unix))]
    { let _ = meta; None }
}

#[allow(dead_code)]
pub(crate) fn is_unix_socket(meta: &Metadata) -> bool {
    #[cfg(unix)]
    { use std::os::unix::fs::FileTypeExt; meta.file_type().is_socket() }
    #[cfg(not(unix))]
    { let _ = meta; false }
}

#[allow(dead_code)]
pub(crate) fn current_process_euid() -> Result<Option<u32>, String> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("read /proc/self/status: {e}"))?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let s = rest.split_whitespace().nth(1).ok_or("malformed Uid line")?;
                return s.parse::<u32>().map(Some).map_err(|_| format!("invalid euid '{s}'"));
            }
        }
        Err("missing Uid line in /proc/self/status".into())
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let out = std::process::Command::new("/usr/bin/id").arg("-u").output()
            .map_err(|e| format!("run /usr/bin/id -u: {e}"))?;
        if !out.status.success() {
            return Err(format!("/usr/bin/id -u failed: {}", out.status));
        }
        let s = std::str::from_utf8(&out.stdout).map_err(|_| "non-UTF-8 euid")?.trim();
        s.parse::<u32>().map(Some).map_err(|_| format!("invalid euid '{s}'"))
    }
    #[cfg(not(unix))]
    { Ok(None) }
}

pub(crate) fn strip_trailing_separators(dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let raw = dir.as_os_str().as_bytes();
        let mut end = raw.len();
        while end > 1 && raw[end - 1] == b'/' { end -= 1; }
        PathBuf::from(std::ffi::OsStr::from_bytes(&raw[..end]))
    }
    #[cfg(not(unix))]
    {
        let s = dir.to_string_lossy();
        let b = s.as_bytes();
        let mut end = b.len();
        while end > 1 && matches!(b[end - 1], b'/' | b'\\') {
            if end == 3 && b[1] == b':' { break; }
            end -= 1;
        }
        PathBuf::from(&s[..end])
    }
}

pub(crate) fn fill_os_random(out: &mut [u8]) -> Result<(), String> {
    if out.is_empty() { return Ok(()); }
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        f.read_exact(out).map_err(|e| format!("read /dev/urandom: {e}"))?;
        if out.len() >= 16 && out.iter().all(|&b| b == out[0]) {
            return Err("degenerate OS CSPRNG output rejected".into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use std::sync::{Mutex, OnceLock};
        use std::time::{Instant, SystemTime, UNIX_EPOCH};

        fn sample(salt: u64) -> u64 {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(salt);
            h.finish()
        }
        static DRBG: OnceLock<Mutex<([u8; 32], u64)>> = OnceLock::new();
        let mx = DRBG.get_or_init(|| {
            let mut mat = Vec::with_capacity(96);
            mat.extend_from_slice(&std::process::id().to_le_bytes());
            let ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            mat.extend_from_slice(&ns.to_le_bytes());
            let t0 = Instant::now();
            for r in 0..4u64 {
                let (a, b) = std::thread::spawn(move || {
                    let x = sample(r.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                    (x, sample(x ^ 0xBF58_476D_1CE4_E5B9))
                }).join().unwrap_or_else(|_| (sample(r), sample(r ^ 0xA5A5)));
                mat.extend_from_slice(&a.to_le_bytes());
                mat.extend_from_slice(&b.to_le_bytes());
            }
            mat.extend_from_slice(&(t0.elapsed().as_nanos() as u64).to_le_bytes());
            let key = crate::audit::sha256(&mat);
            crate::hash::scrub_bytes(&mut mat);
            Mutex::new((key, 1))
        });
        let mut g = mx.lock().map_err(|_| "OS CSPRNG mutex poisoned".to_string())?;
        let mut off = 0usize;
        while off < out.len() {
            let mut inp = [0u8; 48];
            inp[..32].copy_from_slice(&g.0);
            inp[32..40].copy_from_slice(&g.1.to_le_bytes());
            inp[40..48].copy_from_slice(&sample(g.1).to_le_bytes());
            g.1 = g.1.wrapping_add(1);
            let mut blk = crate::audit::sha256(&inp);
            crate::hash::scrub_bytes(&mut inp);
            let mut rk = [0u8; 40];
            rk[..32].copy_from_slice(&g.0);
            rk[32..40].copy_from_slice(&blk[..8]);
            g.0 = crate::audit::sha256(&rk);
            crate::hash::scrub_bytes(&mut rk);
            let take = (out.len() - off).min(32);
            out[off..off + take].copy_from_slice(&blk[..take]);
            crate::hash::scrub_bytes(&mut blk);
            off += take;
        }
        if out.len() >= 16 && out.iter().all(|&b| b == out[0]) {
            return Err("degenerate OS CSPRNG output rejected".into());
        }
        Ok(())
    }
}

pub fn home_dir() -> Option<PathBuf> {
    std::env::var("HOME").ok().filter(|s| !s.is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.is_empty()))
        .map(PathBuf::from)
}

pub fn appdata_dir() -> Option<PathBuf> {
    std::env::var("APPDATA").ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

pub fn claude_desktop_config_candidates(home: &Path) -> Vec<PathBuf> {
    let mut out = vec![
        home.join("Library").join("Application Support").join("Claude").join("claude_desktop_config.json"),
        home.join(".config").join("Claude").join("claude_desktop_config.json"),
        home.join("AppData").join("Roaming").join("Claude").join("claude_desktop_config.json"),
    ];
    if let Some(ad) = appdata_dir() {
        let p = ad.join("Claude").join("claude_desktop_config.json");
        if !out.contains(&p) { out.push(p); }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_csprng_and_paths() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        fill_os_random(&mut a).unwrap();
        fill_os_random(&mut b).unwrap();
        assert_ne!(a, b);
        let cands = claude_desktop_config_candidates(Path::new("/tmp/np-home"));
        assert!(cands.iter().any(|p| p.ends_with("Library/Application Support/Claude/claude_desktop_config.json")));
        assert!(cands.iter().any(|p| p.ends_with(".config/Claude/claude_desktop_config.json")));
        assert!(cands.iter().any(|p| p.ends_with("AppData/Roaming/Claude/claude_desktop_config.json")));
        assert_eq!(strip_trailing_separators(Path::new("/tmp/foo///")), PathBuf::from("/tmp/foo"));
        assert_eq!(strip_trailing_separators(Path::new("/")), PathBuf::from("/"));
        assert!(WINDOWS_UDS_UNSUPPORTED_ERR.contains("127.0.0.1:<port>"));
    }
}
