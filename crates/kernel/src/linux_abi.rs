//! Linux x86_64 syscall dispatcher, per-process FD table, and pipes (100% safe Rust).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use hal::mm::SpinLock;
use hal::syscall::{SyscallAction, SyscallArgs};
use hal::uaccess;

use crate::vfs::CowVfs;

// Linux x86_64 syscall numbers
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_CLOSE: u64 = 3;
const SYS_LSEEK: u64 = 8;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_UNAME: u64 = 63;
const SYS_GETCWD: u64 = 79;
const SYS_CHDIR: u64 = 80;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_OPENAT: u64 = 257;
const SYS_MKDIRAT: u64 = 258;
const SYS_UNLINKAT: u64 = 263;
const SYS_PIPE2: u64 = 293;

// Linux errno values
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
const EPIPE: i64 = 32;
const ERANGE: i64 = 34;
const ENOSYS: i64 = 38;

// Linux open flags
const O_CREAT: u64 = 0x40;
const O_TRUNC: u64 = 0x200;
const AT_FDCWD: i64 = -100;

const MAX_FDS: usize = 64;

struct PipeBuf {
    data: VecDeque<u8>,
    writers: usize,
}

#[derive(Clone)]
enum FdEntry {
    ConsoleOut,
    File {
        path: String,
        offset: usize,
        writable: bool,
    },
    PipeRead(Arc<SpinLock<PipeBuf>>),
    PipeWrite(Arc<SpinLock<PipeBuf>>),
}

/// Per-process Linux ABI state (isolated CoW VFS, cwd, and FD table).
pub struct ProcessContext {
    pub pid: i64,
    pub cwd: String,
    pub vfs: CowVfs,
    fds: Vec<Option<FdEntry>>,
}

impl ProcessContext {
    pub fn new(pid: i64, vfs: CowVfs) -> Self {
        let mut fds = alloc::vec![None; MAX_FDS];
        fds[1] = Some(FdEntry::ConsoleOut);
        fds[2] = Some(FdEntry::ConsoleOut);
        Self {
            pid,
            cwd: String::from("/workspace"),
            vfs,
            fds,
        }
    }

    fn alloc_fd(&mut self, entry: FdEntry) -> Result<usize, i64> {
        for (i, slot) in self.fds.iter_mut().enumerate().skip(3) {
            if slot.is_none() {
                *slot = Some(entry);
                return Ok(i);
            }
        }
        Err(-EMFILE)
    }

    /// Create an in-kernel pipe pair, returning `(read_fd, write_fd)`.
    pub fn create_pipe(&mut self) -> Result<(usize, usize), i64> {
        let pipe = Arc::new(SpinLock::new(PipeBuf {
            data: VecDeque::new(),
            writers: 1,
        }));
        let rfd = self.alloc_fd(FdEntry::PipeRead(Arc::clone(&pipe)))?;
        match self.alloc_fd(FdEntry::PipeWrite(pipe)) {
            Ok(wfd) => Ok((rfd, wfd)),
            Err(e) => {
                self.fds[rfd] = None;
                Err(e)
            }
        }
    }

    /// Open a file in this process's CoW VFS.
    pub fn open_path(&mut self, path: &str, flags: u64) -> Result<usize, i64> {
        let norm = CowVfs::normalize_path(&self.cwd, path).map_err(|e| e.to_errno())?;
        let writable = (flags & 0x3) != 0;
        if (flags & O_CREAT) != 0 && self.vfs.read_file("/", &norm).is_err() {
            self.vfs
                .write_file("/", &norm, &[])
                .map_err(|e| e.to_errno())?;
        } else if (flags & O_TRUNC) != 0 && writable {
            self.vfs
                .write_file("/", &norm, &[])
                .map_err(|e| e.to_errno())?;
        } else {
            // Verify existence
            self.vfs.read_file("/", &norm).map_err(|e| e.to_errno())?;
        }
        self.alloc_fd(FdEntry::File {
            path: norm,
            offset: 0,
            writable,
        })
    }

    /// Read from an open FD into `dst`.
    pub fn read_fd(&mut self, fd: usize, dst: &mut [u8]) -> Result<usize, i64> {
        let entry = self
            .fds
            .get(fd)
            .and_then(|s| s.as_ref())
            .cloned()
            .ok_or(-EBADF)?;
        match entry {
            FdEntry::ConsoleOut | FdEntry::PipeWrite(_) => Err(-EBADF),
            FdEntry::File {
                path,
                offset,
                writable,
            } => {
                let data = self.vfs.read_file("/", &path).map_err(|e| e.to_errno())?;
                if offset >= data.len() {
                    return Ok(0);
                }
                let n = (data.len() - offset).min(dst.len());
                dst[..n].copy_from_slice(&data[offset..offset + n]);
                self.fds[fd] = Some(FdEntry::File {
                    path,
                    offset: offset + n,
                    writable,
                });
                Ok(n)
            }
            FdEntry::PipeRead(pipe) => {
                let mut p = pipe.lock();
                let n = p.data.len().min(dst.len());
                for slot in &mut dst[..n] {
                    *slot = p.data.pop_front().unwrap_or(0);
                }
                Ok(n)
            }
        }
    }

    /// Write `src` to an open FD.
    pub fn write_fd(&mut self, fd: usize, src: &[u8]) -> Result<usize, i64> {
        let entry = self
            .fds
            .get(fd)
            .and_then(|s| s.as_ref())
            .cloned()
            .ok_or(-EBADF)?;
        match entry {
            FdEntry::ConsoleOut => {
                if let Ok(s) = core::str::from_utf8(src) {
                    hal::serial_write_str(s);
                }
                Ok(src.len())
            }
            FdEntry::PipeRead(_) => Err(-EBADF),
            FdEntry::PipeWrite(pipe) => {
                let mut p = pipe.lock();
                if p.writers == 0 {
                    return Err(-EPIPE);
                }
                for &b in src {
                    p.data.push_back(b);
                }
                Ok(src.len())
            }
            FdEntry::File {
                path,
                offset,
                writable,
            } => {
                if !writable {
                    return Err(-EBADF);
                }
                let existing = self
                    .vfs
                    .read_file("/", &path)
                    .unwrap_or_else(|_| Arc::from(&[][..]));
                let mut buf = existing.to_vec();
                let end = offset.saturating_add(src.len());
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[offset..end].copy_from_slice(src);
                self.vfs
                    .write_file("/", &path, &buf)
                    .map_err(|e| e.to_errno())?;
                self.fds[fd] = Some(FdEntry::File {
                    path,
                    offset: end,
                    writable,
                });
                Ok(src.len())
            }
        }
    }

    /// Close an open FD.
    pub fn close_fd(&mut self, fd: usize) -> Result<(), i64> {
        let slot = self.fds.get_mut(fd).ok_or(-EBADF)?;
        let entry = slot.take().ok_or(-EBADF)?;
        if let FdEntry::PipeWrite(pipe) = entry {
            let mut p = pipe.lock();
            p.writers = p.writers.saturating_sub(1);
        }
        Ok(())
    }

    pub fn dispatch(&mut self, args: SyscallArgs) -> SyscallAction {
        let ret = match args.nr {
            SYS_READ => self.sys_read(args.a1, args.a2, args.a3),
            SYS_WRITE => self.sys_write(args.a1, args.a2, args.a3),
            SYS_CLOSE => self
                .close_fd(args.a1 as usize)
                .map(|()| 0)
                .unwrap_or_else(|e| e),
            SYS_LSEEK => self.sys_lseek(args.a1 as usize, args.a2 as i64, args.a3 as u32),
            SYS_GETPID => self.pid,
            SYS_EXIT | SYS_EXIT_GROUP => return SyscallAction::Exit(args.a1 as i32),
            SYS_UNAME => self.sys_uname(args.a1),
            SYS_GETCWD => self.sys_getcwd(args.a1, args.a2 as usize),
            SYS_CHDIR => self.sys_chdir(args.a1),
            SYS_OPENAT => self.sys_openat(args.a1 as i64, args.a2, args.a3),
            SYS_MKDIRAT => self.sys_mkdirat(args.a1 as i64, args.a2),
            SYS_UNLINKAT => self.sys_unlinkat(args.a1 as i64, args.a2),
            SYS_PIPE2 => self.sys_pipe2(args.a1),
            _ => -ENOSYS,
        };
        SyscallAction::Return(ret)
    }

    fn read_user_cstr(ptr: u64) -> Result<String, i64> {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        for i in 0..256u64 {
            uaccess::copy_from_user(ptr + i, &mut byte)?;
            if byte[0] == 0 {
                return String::from_utf8(out).map_err(|_| -EINVAL);
            }
            out.push(byte[0]);
        }
        Err(-EINVAL)
    }

    fn sys_read(&mut self, fd: u64, buf_ptr: u64, count: u64) -> i64 {
        let len = (count as usize).min(4096);
        let mut kbuf = alloc::vec![0u8; len];
        match self.read_fd(fd as usize, &mut kbuf) {
            Ok(n) => {
                if let Err(e) = uaccess::copy_to_user(buf_ptr, &kbuf[..n]) {
                    return e;
                }
                n as i64
            }
            Err(e) => e,
        }
    }

    fn sys_write(&mut self, fd: u64, buf_ptr: u64, count: u64) -> i64 {
        let len = (count as usize).min(4096);
        let mut kbuf = alloc::vec![0u8; len];
        if let Err(e) = uaccess::copy_from_user(buf_ptr, &mut kbuf) {
            return e;
        }
        self.write_fd(fd as usize, &kbuf)
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_lseek(&mut self, fd: usize, offset: i64, whence: u32) -> i64 {
        let entry = match self.fds.get(fd).and_then(|s| s.as_ref()).cloned() {
            Some(e) => e,
            None => return -EBADF,
        };
        if let FdEntry::File {
            path,
            offset: cur,
            writable,
        } = entry
        {
            let file_len = self.vfs.read_file("/", &path).map(|b| b.len()).unwrap_or(0) as i64;
            let next = match whence {
                0 => offset,              // SEEK_SET
                1 => cur as i64 + offset, // SEEK_CUR
                2 => file_len + offset,   // SEEK_END
                _ => return -EINVAL,
            };
            if next < 0 {
                return -EINVAL;
            }
            self.fds[fd] = Some(FdEntry::File {
                path,
                offset: next as usize,
                writable,
            });
            next
        } else {
            -EINVAL
        }
    }

    fn sys_uname(&self, buf_ptr: u64) -> i64 {
        let mut uts = [0u8; 65 * 6];
        let fields: [&[u8]; 5] = [
            b"Linux",
            b"rust-kernel",
            b"6.12.0-rust-kernel",
            b"#1 SMP rust-kernel framekernel",
            b"x86_64",
        ];
        for (i, f) in fields.iter().enumerate() {
            let start = i * 65;
            uts[start..start + f.len()].copy_from_slice(f);
        }
        uaccess::copy_to_user(buf_ptr, &uts)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    fn sys_getcwd(&self, buf_ptr: u64, size: usize) -> i64 {
        let bytes = self.cwd.as_bytes();
        if size < bytes.len() + 1 {
            return -ERANGE;
        }
        let mut out = Vec::with_capacity(bytes.len() + 1);
        out.extend_from_slice(bytes);
        out.push(0);
        uaccess::copy_to_user(buf_ptr, &out)
            .map(|()| buf_ptr as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_chdir(&mut self, path_ptr: u64) -> i64 {
        let raw = match Self::read_user_cstr(path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let norm = match CowVfs::normalize_path(&self.cwd, &raw) {
            Ok(p) => p,
            Err(e) => return e.to_errno(),
        };
        if !self.vfs.is_dir("/", &norm) {
            return -2; // -ENOENT
        }
        self.cwd = norm;
        0
    }

    fn sys_openat(&mut self, dirfd: i64, path_ptr: u64, flags: u64) -> i64 {
        if dirfd != AT_FDCWD {
            return -ENOSYS;
        }
        let raw = match Self::read_user_cstr(path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.open_path(&raw, flags)
            .map(|fd| fd as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_mkdirat(&mut self, dirfd: i64, path_ptr: u64) -> i64 {
        if dirfd != AT_FDCWD {
            return -ENOSYS;
        }
        let raw = match Self::read_user_cstr(path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.vfs
            .mkdir(&self.cwd, &raw)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    fn sys_unlinkat(&mut self, dirfd: i64, path_ptr: u64) -> i64 {
        if dirfd != AT_FDCWD {
            return -ENOSYS;
        }
        let raw = match Self::read_user_cstr(path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.vfs
            .unlink(&self.cwd, &raw)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    fn sys_pipe2(&mut self, fds_ptr: u64) -> i64 {
        if fds_ptr == 0 {
            return -EFAULT;
        }
        let (rfd, wfd) = match self.create_pipe() {
            Ok(pair) => pair,
            Err(e) => return e,
        };
        let mut bytes = [0u8; 8];
        bytes[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
        bytes[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
        if let Err(e) = uaccess::copy_to_user(fds_ptr, &bytes) {
            let _ = self.close_fd(rfd);
            let _ = self.close_fd(wfd);
            return e;
        }
        0
    }
}

static CURRENT_PROC: SpinLock<Option<ProcessContext>> = SpinLock::new(None);

/// Install the active `ProcessContext` before entering Ring 3.
pub fn set_current_process(proc: ProcessContext) {
    *CURRENT_PROC.lock() = Some(proc);
}

/// Take back the active `ProcessContext` after Ring 3 exits.
pub fn take_current_process() -> Option<ProcessContext> {
    CURRENT_PROC.lock().take()
}

/// Global syscall entry point passed to `hal::syscall::enter_user_mode`.
pub fn handle_syscall(args: SyscallArgs) -> SyscallAction {
    let mut guard = CURRENT_PROC.lock();
    match guard.as_mut() {
        Some(proc) => proc.dispatch(args),
        None => SyscallAction::Return(-ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_fd_file_and_pipe_roundtrip() {
        let vfs = CowVfs::new(64 * 1024);
        let mut proc = ProcessContext::new(1, vfs);

        // File create + write + seek + read + close
        let fd = proc.open_path("notes.txt", O_CREAT | 2).unwrap();
        assert_eq!(proc.write_fd(fd, b"hello vfs").unwrap(), 9);
        assert_eq!(proc.sys_lseek(fd, 0, 0), 0);
        let mut buf = [0u8; 16];
        let n = proc.read_fd(fd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello vfs");
        proc.close_fd(fd).unwrap();

        // Pipe write + read + close
        let (rfd, wfd) = proc.create_pipe().unwrap();
        assert_eq!(proc.write_fd(wfd, b"pipe-msg").unwrap(), 8);
        let n2 = proc.read_fd(rfd, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"pipe-msg");
        proc.close_fd(wfd).unwrap();
        proc.close_fd(rfd).unwrap();
    }
}
