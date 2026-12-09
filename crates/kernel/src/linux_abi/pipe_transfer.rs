//! Both queues stay locked until the destination owns the removed prefix.
use super::*;

pub(super) fn splice(
    src: &pipe_wake::PipeCell<PipeBuf>,
    dst: &pipe_wake::PipeCell<PipeBuf>,
    len: usize,
) -> i64 {
    if src.key() == dst.key() {
        return -EINVAL;
    }
    if len == 0 {
        return 0;
    }
    // The Arc owners outlive this call. Opposite-direction transfers acquire
    // the same two stable addresses in the same order.
    let (mut source, mut target) = if src.key() < dst.key() {
        let s = src.lock();
        (s, dst.lock())
    } else {
        let d = dst.lock();
        (src.lock(), d)
    };
    if target.readers.strong_count() == 0 {
        return -EPIPE;
    }
    if source.data.is_empty() {
        return if source.writers == 0 { 0 } else { -EAGAIN };
    }
    let n = len
        .min(source.data.len())
        .min(PIPE_CAP.saturating_sub(target.data.len()));
    if n == 0 {
        return -EAGAIN;
    }
    if target.data.try_reserve(n).is_err() {
        return -ENOMEM;
    }
    target.data.extend(source.data.drain(..n));
    crate::stats::add(crate::stats::Ctr::PipeBytes, n as u64);
    n as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opposite_direction_transfers_conserve_bytes() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        let (a, aw) = p.create_pipe().unwrap();
        let (b, bw) = p.create_pipe().unwrap();
        p.write_fd(aw, &[1; 128]).unwrap();
        p.write_fd(bw, &[2; 128]).unwrap();
        let cell = |fd| match p.fd_entry(fd) {
            Some(FdEntry::PipeRead(r)) => Arc::clone(&r.0),
            _ => unreachable!(),
        };
        let (a, b) = (cell(a), cell(b));
        std::thread::scope(|scope| {
            for (s, d) in [(&a, &b), (&b, &a)] {
                scope.spawn(move || {
                    for _ in 0..128 {
                        assert_eq!(splice(s, d, 1), 1);
                    }
                });
            }
        });
        let (a, b) = (a.lock(), b.lock());
        assert_eq!((a.data.len(), b.data.len()), (128, 128));
        for value in [1, 2] {
            assert_eq!(
                a.data
                    .iter()
                    .chain(&b.data)
                    .filter(|&&x| x == value)
                    .count(),
                128
            );
        }
    }
}
