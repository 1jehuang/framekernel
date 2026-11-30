fn main() {
    println!("[std-musl] hello from REAL Rust std + musl libc in Ring 3!");
    let mut v = Vec::new();
    for i in 0..16u64 {
        v.push(i * i);
    }
    assert_eq!(v[15], 225);
    std::fs::write("/workspace/std_test.txt", "rust-std-on-rust-kernel").unwrap();
    let s = std::fs::read_to_string("/workspace/std_test.txt").unwrap();
    assert_eq!(s, "rust-std-on-rust-kernel");
    println!("[std-musl] Vec + std::fs::write/read_to_string passed!");
}
