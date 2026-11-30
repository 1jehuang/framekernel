use std::collections::HashMap;
use std::time::Instant;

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

    println!("[std-musl] argv + Instant + HashMap + cgroup cpu.stat + read_dir passed!");
}
