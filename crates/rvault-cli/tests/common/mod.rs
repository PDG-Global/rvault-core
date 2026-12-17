// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared pty test driver for CLI integration tests. The interactive
//! password prompts read `/dev/tty` (rpassword), so tests that exercise them
//! drive the compiled `rvault` binary on a pseudo-terminal: the child gets
//! the pty slave as stdin in a fresh session with the slave as its
//! controlling terminal, a background thread drains the master (a process
//! exiting on a pty can block in teardown if the master is never read —
//! observed on macOS), and prompts are answered as they appear. Unix-only by
//! construction.
#![cfg(unix)]

use std::io::Write;
use std::os::unix::io::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

pub const MASTER_PW: &str = "testpw";

pub fn rvault() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rvault"));
    c.env("RVAULT_PASSWORD", MASTER_PW);
    c
}

/// Spawn `rvault` with `args` on a pty (current master password from the
/// `RVAULT_PASSWORD` env default), answering `(prompt, answer)` pairs in
/// order as each prompt appears. Returns (success, stdout, stderr).
pub fn run_on_pty(args: &[std::ffi::OsString], prompts: &[(&str, &str)]) -> (bool, String, String) {
    run_on_pty_as(args, prompts, MASTER_PW)
}

/// `run_on_pty` with an explicit current master password.
pub fn run_on_pty_as(
    args: &[std::ffi::OsString],
    prompts: &[(&str, &str)],
    master_pw: &str,
) -> (bool, String, String) {
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    // SAFETY: openpty fills two fresh fds; null termios/winsize use defaults.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty failed");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rvault"));
    cmd.env("RVAULT_PASSWORD", master_pw);
    cmd.args(args);
    // SAFETY: the slave fd is a live pty slave; ownership moves into the
    // child's stdin. pre_exec runs after the dup2s, before exec: setsid()
    // detaches from the test harness's session and TIOCSCTTY makes the pty
    // slave the child's controlling terminal — exactly what rpassword's
    // `/dev/tty` prompt requires. Both calls are async-signal-safe.
    cmd.stdin(unsafe { Stdio::from_raw_fd(slave) })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // Drop the Command NOW: it owns the parent's copy of the pty slave fd
    // (moved into `stdin` above). While any slave fd stays open, a Linux
    // master read never returns EIO after the child exits, so the drain
    // thread blocks forever and `drain.join()` hangs the whole test job
    // (observed: 75-min CI job timeouts on Linux; macOS tolerates the extra
    // open slave fd). The child holds its own dup of the slave.
    //
    // DO NOT delete this as "redundant": the only failure without it is on
    // Linux, 75 minutes into the job, when the suite hits a pty test. The
    // Linux CI run is the proof arm; the macOS suite cannot see this bug.
    drop(cmd);

    let master_file = unsafe { std::fs::File::from_raw_fd(master) };
    let mut reader = master_file.try_clone().unwrap();
    let transcript: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let transcript2 = std::sync::Arc::clone(&transcript);
    let drain = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match std::io::Read::read(&mut reader, &mut buf) {
                Ok(0) => break,
                Ok(n) => transcript2.lock().unwrap().extend_from_slice(&buf[..n]),
                Err(_) => break, // EIO once the child exits and the slave closes
            }
        }
    });

    let mut writer = master_file;
    for (prompt, answer) in prompts {
        let needle = prompt.as_bytes();
        let mut seen = false;
        for _ in 0..1000 {
            let t = transcript.lock().unwrap();
            if t.windows(needle.len()).any(|w| w == needle) {
                seen = true;
                break;
            }
            drop(t);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(seen, "prompt {prompt:?} never appeared on the pty");
        writeln!(writer, "{answer}").unwrap();
    }

    // Bound the wait: if the child ever blocks (a pty or prompt regression),
    // fail fast with a kill instead of hanging the whole CI job. The child's
    // captured stdout/stderr are far below the pipe-buffer size, so reading
    // them after exit cannot deadlock.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("rvault child did not exit within 90s (blocked pty or prompt?)");
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    };
    drop(writer);
    let _ = drain.join();
    let mut stdout = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut stdout).unwrap();
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    (status.success(), stdout, stderr)
}
