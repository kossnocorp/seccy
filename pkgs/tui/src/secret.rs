//! No-echo readers: credentials never enter widget or display buffers.
use anyhow::{Context, Result, ensure};
use std::{
    fs::OpenOptions,
    io::{IsTerminal, Read, Write},
};
use zeroize::Zeroizing;

pub fn hidden(limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    hidden_prompt("Secret: ", limit)
}

pub fn hidden_prompt(prompt: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::fd::AsRawFd;
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("hidden input requires a controlling terminal")?;
    ensure!(tty.is_terminal(), "secret input requires a terminal");
    let fd = tty.as_raw_fd();
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    ensure!(
        unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } == 0,
        "cannot read terminal settings"
    );
    let original = unsafe { original.assume_init() };
    struct Restore(i32, libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.0, libc::TCSAFLUSH, &self.1);
            }
        }
    }
    let _restore = Restore(fd, original);
    let mut noecho = original;
    noecho.c_lflag &= !(libc::ECHO | libc::ECHONL);
    // Read control-C as a byte so cleanup restores echo before returning.
    noecho.c_lflag &= !(libc::ISIG | libc::ICANON);
    noecho.c_cc[libc::VMIN] = 1;
    noecho.c_cc[libc::VTIME] = 0;
    ensure!(
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &noecho) } == 0,
        "cannot disable terminal echo"
    );
    write!(tty, "{prompt}")?;
    tty.flush()?;
    let mut value = Zeroizing::new(Vec::new());
    loop {
        let mut b = [0];
        tty.read_exact(&mut b)?;
        match b[0] {
            b'\r' | b'\n' => break,
            3 | 4 | 26 => anyhow::bail!("secret input cancelled"),
            8 | 127 => {
                value.pop();
            }
            b => {
                ensure!(value.len() < limit, "secret exceeds {limit} bytes");
                value.push(b);
            }
        }
    }
    writeln!(tty)?;
    Ok(value)
}
#[cfg(target_os = "macos")]
pub fn setup_secret(prompt: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::ffi::{CStr, CString, c_char};
    unsafe extern "C" {
        fn readpassphrase(
            prompt: *const c_char,
            buf: *mut c_char,
            len: usize,
            flags: i32,
        ) -> *mut c_char;
    }
    let prompt = CString::new(prompt)?;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 256]);
    // macOS readpassphrase restores echo on signals/errors. RPP_REQUIRE_TTY
    // never consumes piped input. Allow ample room to detect oversized keys.
    ensure!(
        !unsafe { readpassphrase(prompt.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), 2) }
            .is_null(),
        "credential entry cancelled"
    );
    let len = CStr::from_bytes_until_nul(&buf)?.to_bytes().len();
    buf.truncate(len);
    Ok(buf)
}
