use std::collections::HashMap;

fn main() {
    println!("[std-musl] hello from REAL Rust std + musl libc in Ring 3!");
    let argv0 = std::env::args().next().unwrap_or_default();
    assert_eq!(argv0, "rust-kernel");

    let mut map = HashMap::new();
    for i in 0..16u64 {
        map.insert(i, i * i);
    }
    assert_eq!(map.get(&15), Some(&225));

    std::fs::write("/workspace/std_test.txt", "rust-std-on-rust-kernel").unwrap();
    let s = std::fs::read_to_string("/workspace/std_test.txt").unwrap();
    assert_eq!(s, "rust-std-on-rust-kernel");
    println!("[std-musl] argv + HashMap(getrandom) + std::fs::write/read_to_string passed!");
}
