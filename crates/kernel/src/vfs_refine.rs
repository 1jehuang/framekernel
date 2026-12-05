//! Refinement check: `CowVfs` (immutable layers + CoW overlay, snapshot,
//! fork, rollback, whiteouts, rename, unlink, hardlinks) against a simple
//! abstract POSIX filesystem model: a flat map path -> {dir, file(inode)}
//! with inode contents shared by hard links, where a snapshot is a plain copy
//! of the whole map.
//!
//! Every step runs the same operation on both and checks that the outcome
//! (success / errno) and the full observable state agree: which paths exist,
//! their kinds, file bytes, and hard-link identity (`st_ino` equal iff the
//! model has one inode). Randomized long histories with frequent
//! snapshot/rollback/fork so the overlay sits on deep layer chains and
//! whiteouts shadow lower layers. This is a test oracle (bounded, sampled),
//! not a proof: see docs/PROOF-COVERAGE.md.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::vfs::{CowVfs, VfsError, VfsSnapshot};

#[derive(Clone, Debug, PartialEq, Eq)]
enum N {
    Dir,
    File(u64),
}

#[derive(Clone, Debug, Default)]
struct Model {
    nodes: BTreeMap<String, N>,
    data: BTreeMap<u64, Vec<u8>>,
    next: u64,
}

impl Model {
    fn new() -> Self {
        let mut m = Model::default();
        for d in ["/", "/dev", "/proc", "/tmp", "/workspace"] {
            m.nodes.insert(d.into(), N::Dir);
        }
        m
    }
    /// Every proper ancestor must be a directory.
    fn walk(&self, p: &str) -> Result<(), VfsError> {
        for (i, _) in p.match_indices('/').skip(1) {
            match self.nodes.get(&p[..i]) {
                Some(N::Dir) => (),
                None => return Err(VfsError::NotFound),
                Some(_) => return Err(VfsError::NotDir),
            }
        }
        Ok(())
    }
    fn children(&self, p: &str) -> Vec<String> {
        let pre = alloc::format!("{p}/");
        self.nodes
            .keys()
            .filter(|k| k.starts_with(&pre))
            .cloned()
            .collect()
    }
    fn gc(&mut self) {
        let live: Vec<u64> = self
            .nodes
            .values()
            .filter_map(|n| if let N::File(i) = n { Some(*i) } else { None })
            .collect();
        self.data.retain(|i, _| live.contains(i));
    }
    fn write(&mut self, p: &str, b: &[u8]) -> Result<(), VfsError> {
        self.walk(p)?;
        match self.nodes.get(p) {
            Some(N::Dir) => Err(VfsError::IsDir),
            Some(N::File(i)) => {
                self.data.insert(*i, b.to_vec());
                Ok(())
            }
            None => {
                self.next += 1;
                self.nodes.insert(p.into(), N::File(self.next));
                self.data.insert(self.next, b.to_vec());
                Ok(())
            }
        }
    }
    fn mkdir(&mut self, p: &str) -> Result<(), VfsError> {
        self.walk(p)?;
        if self.nodes.contains_key(p) {
            return Err(VfsError::AlreadyExists);
        }
        self.nodes.insert(p.into(), N::Dir);
        Ok(())
    }
    fn unlink(&mut self, p: &str) -> Result<(), VfsError> {
        self.walk(p)?;
        match self.nodes.get(p) {
            None => Err(VfsError::NotFound),
            Some(N::Dir) => Err(VfsError::IsDir),
            Some(N::File(_)) => {
                self.nodes.remove(p);
                self.gc();
                Ok(())
            }
        }
    }
    fn rmdir(&mut self, p: &str) -> Result<(), VfsError> {
        self.walk(p)?;
        match self.nodes.get(p) {
            None => Err(VfsError::NotFound),
            Some(N::File(_)) => Err(VfsError::NotDir),
            Some(N::Dir) if !self.children(p).is_empty() => Err(VfsError::NotEmpty),
            Some(N::Dir) => {
                self.nodes.remove(p);
                Ok(())
            }
        }
    }
    fn link(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        self.walk(old)?;
        let n = self.nodes.get(old).cloned().ok_or(VfsError::NotFound)?;
        // Linux `filename_create` (EEXIST) runs before `vfs_link` (EPERM).
        self.walk(new)?;
        if self.nodes.contains_key(new) {
            return Err(VfsError::AlreadyExists);
        }
        if n == N::Dir {
            return Err(VfsError::NotPermitted);
        }
        self.nodes.insert(new.into(), n);
        Ok(())
    }
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        self.walk(old)?;
        self.walk(new)?;
        let src = self.nodes.get(old).cloned().ok_or(VfsError::NotFound)?;
        if old == new {
            return Ok(());
        }
        let dst = self.nodes.get(new).cloned();
        // Linux `do_renameat2` trap checks precede `vfs_rename`.
        if new.starts_with(&alloc::format!("{old}/")) {
            return Err(VfsError::InvalidPath); // source is an ancestor of target
        }
        if old.starts_with(&alloc::format!("{new}/")) {
            return Err(VfsError::NotEmpty); // target is an ancestor of source
        }
        if let (N::File(a), Some(N::File(b))) = (&src, &dst) {
            if a == b {
                return Ok(()); // two names of one inode
            }
        }
        let is_dir = src == N::Dir;
        match (is_dir, &dst) {
            (true, Some(N::File(_))) => return Err(VfsError::NotDir),
            (false, Some(N::Dir)) => return Err(VfsError::IsDir),
            (_, Some(N::Dir)) if !self.children(new).is_empty() => {
                return Err(VfsError::NotEmpty);
            }
            _ => (),
        }
        let mut moves = if is_dir {
            self.children(old)
        } else {
            Vec::new()
        };
        moves.push(old.into());
        let moved: Vec<(String, N)> = moves
            .into_iter()
            .map(|k| {
                let n = self.nodes.remove(&k).unwrap();
                (alloc::format!("{new}{}", &k[old.len()..]), n)
            })
            .collect();
        self.nodes.remove(new);
        for (k, n) in moved {
            self.nodes.insert(k, n);
        }
        self.gc();
        Ok(())
    }
}

const PATHS: &[&str] = &[
    "/w", "/w/a", "/w/b", "/w/c", "/w/d", "/w/d/a", "/w/d/b", "/w/d/e", "/w/d/e/a", "/w/f",
    "/w/f/a", "/w/a/x",
];

/// Observable state of `v` matches `m` on every path of the universe.
fn check(v: &CowVfs, m: &Model, step: usize) {
    let mut inos: Vec<(u64, u64, &str)> = Vec::new();
    for &p in PATHS {
        let got = v.stat_node("/", p);
        match m.nodes.get(p) {
            None => assert!(got.is_none(), "step {step}: {p} exists in vfs only"),
            Some(N::Dir) => assert!(v.is_dir("/", p), "step {step}: {p} not a dir"),
            Some(N::File(i)) => {
                let d = v
                    .read_file("/", p)
                    .unwrap_or_else(|e| panic!("step {step}: read {p}: {e:?}"));
                assert_eq!(d.to_vec(), m.data[i], "step {step}: {p} bytes");
                let norm = CowVfs::normalize_path("/", p).unwrap();
                inos.push((v.ino(&norm), *i, p));
            }
        }
    }
    for a in &inos {
        for b in &inos {
            assert_eq!(
                a.0 == b.0,
                a.1 == b.1,
                "step {step}: hard-link identity of {} vs {}",
                a.2,
                b.2
            );
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<'a>(&mut self, s: &'a [&'a str]) -> &'a str {
        s[(self.next() % s.len() as u64) as usize]
    }
}

fn run(seed: u64, steps: usize) {
    let mut r = Rng(seed | 1);
    let mut cur = (CowVfs::new(1 << 24), Model::new());
    let mut other: Option<(CowVfs, Model)> = None;
    let mut snaps: Vec<(VfsSnapshot, Model)> = Vec::new();
    for step in 0..steps {
        let (v, m) = &mut cur;
        let a = r.pick(PATHS);
        let b = r.pick(PATHS);
        let k = r.next() % 100;
        let (got, want) = match k {
            0..=24 => {
                let body: Vec<u8> =
                    alloc::vec![(r.next() % 4) as u8; (r.next() % 3) as usize * 2000];
                (v.write_file("/", a, &body), m.write(a, &body))
            }
            25..=39 => (v.mkdir("/", a), m.mkdir(a)),
            40..=49 => (v.unlink("/", a), m.unlink(a)),
            50..=56 => (v.rmdir("/", a), m.rmdir(a)),
            57..=69 => (v.rename("/", a, b, false), m.rename(a, b)),
            70..=79 => (v.link("/", a, b, false), m.link(a, b)),
            80..=87 => {
                snaps.push((v.snapshot(), m.clone()));
                if snaps.len() > 6 {
                    snaps.remove((r.next() % 6) as usize);
                }
                (Ok(()), Ok(()))
            }
            88..=93 if !snaps.is_empty() => {
                let i = (r.next() % snaps.len() as u64) as usize;
                v.rollback(&snaps[i].0);
                *m = snaps[i].1.clone();
                (Ok(()), Ok(()))
            }
            94..=96 => {
                let f = (v.fork(), m.clone());
                other = Some(f);
                (Ok(()), Ok(()))
            }
            _ => {
                if let Some(o) = other.take() {
                    other = Some(core::mem::replace(&mut cur, o));
                }
                (Ok(()), Ok(()))
            }
        };
        let (v, m) = &cur;
        assert_eq!(
            got.map_err(|e| e.to_errno()),
            want.map_err(|e| e.to_errno()),
            "seed {seed} step {step} op {k} a={a} b={b}"
        );
        check(v, m, step);
        if let Some((ov, om)) = &other {
            check(ov, om, step); // forks never see each other's writes
        }
    }
}

#[test]
fn cow_vfs_refines_abstract_posix_model() {
    for seed in 1..=200u64 {
        run(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15), 600);
    }
}

/// Regressions found by the refinement check: creating a file under a
/// missing or non-directory parent succeeded (orphan name reachable via
/// `open(O_CREAT)`), and unlink/rmdir/link reported ENOENT where Linux's
/// path walk gives ENOTDIR.
#[test]
fn create_and_remove_walk_ancestors_like_linux() {
    let mut v = CowVfs::new(1 << 20);
    assert_eq!(
        v.write_file("/", "/tmp/nodir/x", b"a"),
        Err(VfsError::NotFound)
    );
    v.write_file("/", "/tmp/f", b"a").unwrap();
    assert_eq!(v.write_file("/", "/tmp/f/x", b"a"), Err(VfsError::NotDir));
    assert_eq!(v.unlink("/", "/tmp/f/x"), Err(VfsError::NotDir));
    assert_eq!(v.rmdir("/", "/tmp/f/x"), Err(VfsError::NotDir));
    assert_eq!(
        v.link("/", "/tmp/f/x", "/tmp/g", false),
        Err(VfsError::NotDir)
    );
    assert_eq!(
        v.link("/", "/tmp/f", "/tmp/f/y/z", false),
        Err(VfsError::NotDir)
    );
    assert_eq!(v.unlink("/", "/tmp/nodir/x"), Err(VfsError::NotFound));
    assert!(v.stat_node("/", "/tmp/nodir/x").is_none());
}

/// Regressions for the Linux errno order now selected by the Verus-proved
/// `vfs_errno` decisions: `do_renameat2`'s trap check gives ENOTEMPTY when
/// the target is an ancestor of the source (was EISDIR), and `do_linkat`
/// reports EEXIST (`filename_create`) before EPERM for a directory (was
/// EPERM); rename over a whiteout and a directory rename move the subtree.
#[test]
fn rename_and_link_errno_order_like_linux() {
    let mut v = CowVfs::new(1 << 20);
    v.mkdir("/", "/w").unwrap();
    v.write_file("/", "/w/b", b"x").unwrap();
    assert_eq!(v.rename("/", "/w/b", "/w", false), Err(VfsError::NotEmpty));
    v.mkdir("/", "/d").unwrap();
    assert_eq!(
        v.link("/", "/d", "/w/b", false),
        Err(VfsError::AlreadyExists)
    );
    assert_eq!(
        v.link("/", "/d", "/w/c", false),
        Err(VfsError::NotPermitted)
    );
    assert_eq!(
        v.rename("/", "/d", "/d/e", false),
        Err(VfsError::InvalidPath)
    );
    // Rename over a whiteout: `/w/b` deleted in a later overlay than its
    // snapshot, then reused as a rename target.
    let _snap = v.snapshot();
    v.unlink("/", "/w/b").unwrap();
    v.write_file("/", "/d/f", b"y").unwrap();
    v.rename("/", "/d", "/w/b", false).unwrap();
    assert_eq!(v.read_file("/", "/w/b/f").unwrap().to_vec(), b"y");
    assert!(v.stat_node("/", "/d/f").is_none());
    assert!(v.stat_node("/", "/d").is_none());
}
