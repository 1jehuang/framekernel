use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn main() {
    println!("[std-musl] hello from REAL Rust std + musl libc in Ring 3!");
    let argv0 = std::env::args().next().unwrap_or_default();
    assert_eq!(argv0, "rust-kernel");

    let t0 = Instant::now();
    let mut map = HashMap::new();
    for i in 0..16u64 {
        map.insert(i, i * i);
    }
    assert_eq!(map.get(&15), Some(&225));
    assert!(t0.elapsed().as_nanos() > 0);

    std::fs::write("/workspace/std_test.txt", "rust-std-on-rust-kernel").unwrap();
    let s = std::fs::read_to_string("/workspace/std_test.txt").unwrap();
    assert_eq!(s, "rust-std-on-rust-kernel");

    // Verify metadata + ftruncate (set_len) + rename (renameat2)
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open("/workspace/std_test.txt")
        .unwrap();
    f.set_len(8).unwrap();
    drop(f);
    assert_eq!(std::fs::metadata("/workspace/std_test.txt").unwrap().len(), 8);
    std::fs::rename("/workspace/std_test.txt", "/workspace/std_renamed.txt").unwrap();
    assert_eq!(std::fs::read_to_string("/workspace/std_renamed.txt").unwrap(), "rust-std");
    std::fs::write("/workspace/std_test.txt", "rust-std-on-rust-kernel").unwrap();

    // Verify virtual cgroup v2 cpu.stat
    let cpu_stat = std::fs::read_to_string("/sys/fs/cgroup/cpu.stat").unwrap();
    assert!(cpu_stat.contains("usage_usec "));

    // Verify real getdents64 via std::fs::read_dir
    let names: Vec<String> = std::fs::read_dir("/workspace")
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|n| n == "std_test.txt"));

    // Verify mkdir, unlink, read_link(/proc/self/exe), and nanosleep
    std::fs::create_dir("/workspace/sub").unwrap();
    assert!(std::path::Path::new("/workspace/sub").exists());
    std::fs::remove_file("/workspace/std_renamed.txt").unwrap();
    assert!(!std::path::Path::new("/workspace/std_renamed.txt").exists());
    assert_eq!(
        std::fs::read_link("/proc/self/exe").unwrap().to_str(),
        Some("/workspace/bin/rust-kernel")
    );
    std::thread::sleep(Duration::from_millis(1));
    assert!(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() >= 1);
    std::env::set_current_dir("/workspace/sub").unwrap();
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/workspace/sub"));
    std::env::set_current_dir("/workspace").unwrap();

    // M15a: Live nested Ring 3 parent -> child execve("/workspace/bin/child") + wait4
    let child_path = b"/workspace/bin/child\0";
    let exec_ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") 59usize => exec_ret,
            in("rdi") child_path.as_ptr() as usize,
            in("rsi") 0usize,
            in("rdx") 0usize,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    assert_eq!(exec_ret, 0, "nested execve failed");
    let mut wstatus: i32 = -1;
    let wait_ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") 61usize => wait_ret,
            in("rdi") (-1isize) as usize,
            in("rsi") (&mut wstatus as *mut i32) as usize,
            in("rdx") 0usize,
            in("r10") 0usize,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    assert_eq!(wait_ret, 44, "wait4 did not return child pid 44");
    assert_eq!(wstatus, 0, "child exited non-zero");

    println!("[std-musl] argv + Instant/SystemTime + HashMap + cgroup + fs + nested execve/wait4 passed!");
}
