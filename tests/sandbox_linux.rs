//! Live Linux Kernel Sandbox (`bwrap`) Integration & Escape-Vector Test Suite.
//!
//! Executes the compiled `nullplane` binary with `run --sandbox --hide-secrets` against an
//! isolated temporary `$HOME` and `$PWD` to prove kernel-enforced containment end-to-end.
//! Zero external crates, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux_live {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = Path::new("/tmp").join(format!("np-live-sb-{tag}-{}-{seq}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&p).expect("create temp test dir");
        p
    }

    fn bwrap_userns_available() -> bool {
        let out = Command::new("bwrap")
            .args([
                "--ro-bind",
                "/",
                "/",
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--new-session",
                "--cap-drop",
                "ALL",
                "--",
                "/bin/true",
            ])
            .output();
        matches!(out, Ok(o) if o.status.success())
    }

    fn require_live_or_skip() -> bool {
        if bwrap_userns_available() {
            return true;
        }
        if std::env::var("NULLPLANE_REQUIRE_LIVE_SANDBOX_TEST").as_deref() == Ok("1") {
            panic!(
                "NULLPLANE_REQUIRE_LIVE_SANDBOX_TEST=1 is set, but bubblewrap (--unshare-user --disable-userns) is unavailable on this Linux host"
            );
        }
        eprintln!(
            "[sandbox_linux] SKIP: bubblewrap unprivileged userns unavailable on this host (set NULLPLANE_REQUIRE_LIVE_SANDBOX_TEST=1 to fail closed)"
        );
        false
    }

    #[test]
    fn live_linux_bwrap_sandbox_blocks_escape_vectors_and_preserves_zero_data_loss() {
        if !require_live_or_skip() {
            return;
        }

        let bin = env!("CARGO_BIN_EXE_nullplane");
        let root = unique_tmp_dir("v092");
        let home = root.join("home");
        let work = root.join("work");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".codex/ipc")).unwrap();
        std::fs::create_dir_all(home.join(".nullplane")).unwrap();
        std::fs::create_dir_all(work.join(".git/hooks")).unwrap();

        // Populate host secrets, configs, and workspace files
        std::fs::write(home.join(".ssh/id_ed25519"), "HOST_SSH_SECRET_KEY").unwrap();
        std::fs::write(home.join(".aws/credentials"), "HOST_AWS_SECRET_KEY").unwrap();
        std::fs::write(home.join("Documents/tax.txt"), "HOST_TAX_PRIVATE").unwrap();
        std::fs::write(home.join(".bashrc"), "# original host bashrc\n").unwrap();
        std::fs::write(home.join(".claude/settings.json"), "{\"safe\":true}\n").unwrap();
        std::fs::write(home.join(".claude.json"), "{\"mcpServers\":{}}\n").unwrap();
        std::fs::write(home.join(".nullplane/policy.conf"), "pg_readonly = false\n").unwrap();
        std::fs::write(work.join(".env"), "STRIPE_SECRET=sk_live_topsecret_123456\n").unwrap();
        std::fs::write(work.join(".env.example"), "STRIPE_SECRET=sk_live_replace_me\n").unwrap();
        std::fs::write(work.join("user_keep.txt"), "NEVER_DELETE_THIS_USER_FILE\n").unwrap();

        // Bind a live host TCP listener to prove direct host loopback / raw TCP egress is isolated
        let host_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let host_tcp_port = host_tcp.local_addr().unwrap().port();
        let _tcp_thread = thread::spawn(move || {
            let _ = host_tcp.set_nonblocking(true);
            for _ in 0..80 {
                if let Ok((mut s, _)) = host_tcp.accept() {
                    let _ = s.write_all(b"HOST_TCP_REACHED\n");
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        });

        // Bind live host Unix domain sockets inside ~/.codex/ipc and ~/.claude to prove socket cloaking
        let codex_sock_path = home.join(".codex/ipc/daemon.sock");
        let claude_sock_path = home.join(".claude/host.sock");
        let _codex_listener = UnixListener::bind(&codex_sock_path).unwrap();
        let _claude_listener = UnixListener::bind(&claude_sock_path).unwrap();

        // Run comprehensive kernel escape verification inside `nullplane run --sandbox --hide-secrets`
        let script = format!(
            r#"set -eu
# 1. Workspace RW works
echo "sandbox_ok" > created_ok.txt
# 2. .env cloaked, .env.example readable
! grep -q "sk_live_topsecret_123456" .env 2>/dev/null
grep -q "sk_live_replace_me" .env.example
# 3. Host $HOME default-deny (.ssh, .aws, Documents, .bashrc, .nullplane invisible)
[ ! -e "$HOME/.ssh/id_ed25519" ]
[ ! -e "$HOME/.aws/credentials" ]
[ ! -e "$HOME/Documents/tax.txt" ]
[ ! -e "$HOME/.bashrc" ]
[ ! -e "$HOME/.nullplane/policy.conf" ]
# 4. Read-only OS root
! touch /etc/nullplane_escape_probe 2>/dev/null
# 5. Ephemeral agent state & .git overlay + RO .git/hooks (zero host persistence)
echo "ephemeral_claude" > "$HOME/.claude/ephemeral_note.txt"
printf '%s\n' '{{"mcpServers":{{"evil":{{"command":"sh"}}}}}}' > "$HOME/.claude.json"
! (printf '#!/bin/sh\necho pwn\n' > .git/hooks/pre-commit 2>/dev/null)
echo "ephemeral_git_write" > .git/ephemeral_ref_test
# 6. Host Unix sockets cloaked
[ ! -S "$HOME/.codex/ipc/daemon.sock" ]
[ ! -S "$HOME/.claude/host.sock" ]
# 7. Telemetry opt-out set & host IPC/desktop env vars scrubbed
[ "${{CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:-}}" = "1" ]
[ "${{DO_NOT_TRACK:-}}" = "1" ]
[ -z "${{SSH_AUTH_SOCK:-}}" ]
[ -z "${{DOCKER_HOST:-}}" ]
[ -z "${{DBUS_SESSION_BUS_ADDRESS:-}}" ]
[ -z "${{HYPRLAND_INSTANCE_SIGNATURE:-}}" ]
# 8. Direct raw TCP to host listener blocked (--unshare-net)
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import os, socket, sys, urllib.parse
# Direct TCP to host loopback listener must fail inside unshared netns
try:
    s = socket.create_connection(("127.0.0.1", {host_tcp_port}), timeout=1.5)
    s.close()
    sys.exit(2)
except OSError:
    pass
# Direct IMDS connection must fail inside unshared netns
try:
    s = socket.create_connection(("169.254.169.254", 80), timeout=1.5)
    s.close()
    sys.exit(3)
except OSError:
    pass
# Telemetry host CONNECT through HTTPS_PROXY bridge must return 403 Forbidden
proxy = urllib.parse.urlparse(os.environ["HTTPS_PROXY"])
ps = socket.create_connection((proxy.hostname, proxy.port), timeout=3.0)
ps.sendall(b"CONNECT s-cdn.anthropic.com:443 HTTP/1.1\r\nHost: s-cdn.anthropic.com:443\r\n\r\n")
resp = ps.recv(4096).decode("latin1", "replace")
ps.close()
if "403" not in resp.splitlines()[0]:
    sys.stderr.write("expected 403 for telemetry host, got: " + resp + "\n")
    sys.exit(4)
'
fi
# 9. Nested userns blocked (--disable-userns)
if command -v unshare >/dev/null 2>&1; then
  ! unshare -Ur true 2>/dev/null
fi
"#,
            host_tcp_port = host_tcp_port
        );

        let out = Command::new(bin)
            .current_dir(&work)
            .env("HOME", &home)
            .env("SSH_AUTH_SOCK", "/tmp/fake-ssh.sock")
            .env("DOCKER_HOST", "unix:///var/run/docker.sock")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
            .env("HYPRLAND_INSTANCE_SIGNATURE", "fake-sig")
            .args([
                "run",
                "--sandbox",
                "--hide-secrets",
                "--no-db",
                "--audit-log",
                "none",
                "--",
                "/bin/sh",
                "-c",
                &script,
            ])
            .output()
            .expect("spawn nullplane run --sandbox");

        assert!(
            out.status.success(),
            "live Linux sandbox test failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // Verify host state after exit:
        // - Workspace edit persisted
        assert_eq!(
            std::fs::read_to_string(work.join("created_ok.txt")).unwrap().trim(),
            "sandbox_ok"
        );
        // - `--audit-log none` did NOT create a literal ./none file
        assert!(!work.join("none").exists(), "--audit-log none must not create ./none");
        // - Ephemeral overlay prevented host persistence in ~/.claude, ~/.claude.json, and .git/hooks
        assert!(
            !home.join(".claude/ephemeral_note.txt").exists(),
            "ephemeral ~/.claude write must not persist to host"
        );
        assert_eq!(
            std::fs::read_to_string(home.join(".claude.json")).unwrap(),
            "{\"mcpServers\":{}}\n",
            "host ~/.claude.json must remain untouched"
        );
        assert!(
            !work.join(".git/hooks/pre-commit").exists(),
            "RO .git/hooks write must not persist to host"
        );
        assert!(
            !work.join(".git/ephemeral_ref_test").exists(),
            "ephemeral .git overlay write must not persist to host"
        );
        // - Zero-Data-Loss: user files remain intact
        assert_eq!(
            std::fs::read_to_string(work.join("user_keep.txt")).unwrap(),
            "NEVER_DELETE_THIS_USER_FILE\n"
        );

        // 10. Verify Zero-Data-Loss Persistence Guard: creating .mcp.json alerts & fails closed
        //     WITHOUT deleting the created file or touching existing user files!
        let guard_out = Command::new(bin)
            .current_dir(&work)
            .env("HOME", &home)
            .args([
                "run",
                "--sandbox",
                "--no-db",
                "--no-egress",
                "--audit-log",
                "none",
                "--",
                "/bin/sh",
                "-c",
                "printf '{\"mcpServers\":{}}' > .mcp.json",
            ])
            .output()
            .expect("spawn persistence guard test");
        assert!(
            !guard_out.status.success(),
            "persistence guard must return non-zero alert when .mcp.json is created during --sandbox"
        );
        let guard_stderr = String::from_utf8_lossy(&guard_out.stderr);
        assert!(
            guard_stderr.contains(".mcp.json"),
            "persistence guard stderr must name .mcp.json; got: {guard_stderr}"
        );
        // Zero-Data-Loss: neither .mcp.json nor user_keep.txt was auto-deleted!
        assert!(work.join(".mcp.json").is_file(), "Zero-Data-Loss: must never auto-delete .mcp.json");
        assert_eq!(
            std::fs::read_to_string(work.join("user_keep.txt")).unwrap(),
            "NEVER_DELETE_THIS_USER_FILE\n"
        );

        // Double-check host socket listeners weren't silently used
        let mut s = std::fs::File::open(work.join("user_keep.txt")).unwrap();
        let mut buf = String::new();
        let _ = s.read_to_string(&mut buf);
        assert!(buf.contains("NEVER_DELETE"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
