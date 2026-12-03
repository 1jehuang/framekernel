//! mremap(MREMAP_MAYMOVE) acceptance: glibc realloc grows large blocks by
//! moving their pages; contents must survive the move (ld.lld lost its symbol
//! table without this). Prints `realloc=<sum>` and exits nonzero on mismatch.
fn main() {
    let mut big: Vec<u64> = (0..200_000).collect();
    for _ in 0..4 {
        big.reserve(big.capacity() * 2);
    }
    let sum = big.iter().sum::<u64>();
    println!("realloc={sum}");
    std::process::exit(if sum == 19_999_900_000 { 0 } else { 1 });
}
