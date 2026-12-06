//! PE32+ section selection and header decoding.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(verus_keep_ghost)]
verus! {
 pub open spec fn word(b:Seq<u8>,p:int)->int { b[p] as int+256*b[p+1] as int+65536*b[p+2] as int+16777216*b[p+3] as int }
 pub open spec fn half(b:Seq<u8>,p:int)->int { b[p] as int+256*b[p+1] as int }
 pub open spec fn pe(b:Seq<u8>)->int { word(b,60) }
 pub open spec fn table(b:Seq<u8>)->int { pe(b)+24+half(b,pe(b)+20) }
 pub open spec fn valid_header(b:Seq<u8>)->bool {
  let p=pe(b); let o=p+24;
  b.len()>=64 && half(b,0)==0x5a4d && o+112<=b.len() && word(b,p)==0x4550 &&
  half(b,o)==0x20b && half(b,p+20)>=112 && table(b)<=b.len() &&
  (word(b,o+108)<=5 || (half(b,p+20)>=160 && word(b,o+152)+word(b,o+156)<=word(b,o+56)))
 }
 pub open spec fn named(b:Seq<u8>,p:int,n:Seq<u8>)->bool {
  0<n.len()<=8 && (n.len()==8 || b[p+n.len()]==0) && forall|j:int| 0<=j<n.len() ==> n[j]!=0 && b[p+j]==n[j]
 }
 pub open spec fn first(b:Seq<u8>,t:int,i:int,n:Seq<u8>)->bool {
  named(b,t+40*i,n) && forall|j:int| 0<=j<i ==> !(#[trigger] named(b,t+40*j,n))
 }
}
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires p+4<=b.len(), ensures r==word(b@,p as int)))]
fn read_word(b: &[u8], p: usize) -> u32 {
    b[p] as u32 + 256 * b[p + 1] as u32 + 65536 * b[p + 2] as u32 + 16777216 * b[p + 3] as u32
}
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires p+8<=b.len(), ensures r==named(b@,p as int,n@)))]
fn matches(b: &[u8], p: usize, n: &[u8]) -> bool {
    if n.is_empty() || n.len() > 8 || (n.len() < 8 && b[p + n.len()] != 0) {
        return false;
    }
    let mut j = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant j<=n.len()<=8, p+8<=b.len(), forall|k:int| 0<=k<j ==> n@[k]!=0 && b@[p+k]==n@[k], decreases n.len()-j))]
    while j < n.len() {
        if n[j] == 0 || b[p + j] != n[j] {
            return false;
        }
        j += 1;
    }
    true
}
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires p+2<=b.len(), ensures r==half(b@,p as int)))]
fn read_half(b: &[u8], p: usize) -> u16 {
    b[p] as u16 + 256 * b[p + 1] as u16
}

/// Decode table base, section count and SizeOfImage from the declared PE32+ header.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures match r {
    Some((t,c,i)) => valid_header(b@) && t==table(b@) && c==half(b@,pe(b@)+6) && i==word(b@,pe(b@)+80),
    None => !valid_header(b@),
}))]
pub fn metadata(b: &[u8]) -> Option<(usize, u16, u32)> {
    if b.len() < 64 || read_half(b, 0) != 0x5a4d {
        return None;
    }
    let p = read_word(b, 60) as usize;
    if p > b.len() || b.len() - p < 136 || read_word(b, p) != 0x4550 {
        return None;
    }
    let o = p + 24;
    let size = read_half(b, p + 20) as usize;
    if read_half(b, o) != 0x20b || size < 112 || size > b.len() - o {
        return None;
    }
    let image = read_word(b, o + 56);
    if read_word(b, o + 108) > 5
        && (size < 160
            || read_word(b, o + 152) as u64 + read_word(b, o + 156) as u64 > image as u64)
    {
        return None;
    }
    Some((o + size, read_half(b, p + 6), image))
}

/// Reject a truncated table even if its first entry matches.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
 match r {
 Some((a,l)) => t+40*count<=b.len() && a as int+l<=image && exists|i:int| 0<=i<count && #[trigger] first(b@,t as int,i,n@) && a==word(b@,t+40*i+12) && l==word(b@,t+40*i+8),
 None => t+40*count>b.len() || forall|i:int| 0<=i<count && #[trigger] first(b@,t as int,i,n@) ==> word(b@,t+40*i+12)+word(b@,t+40*i+8)>image,
 }
))]
pub fn lookup(b: &[u8], t: usize, count: u16, image: u32, n: &[u8]) -> Option<(u32, u32)> {
    if t > b.len() || (b.len() - t) / 40 < count as usize {
        return None;
    }
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant i<=count,t+40*count<=b.len(),forall|j:int| 0<=j<i ==> !(#[trigger] named(b@,t+40*j,n@)), decreases count-i))]
    while i < count as usize {
        let p = t + 40 * i;
        if matches(b, p, n) {
            #[cfg(verus_keep_ghost)]
            proof! {assert(first(b@,t as int,i as int,n@));}
            let a = read_word(b, p + 12);
            let l = read_word(b, p + 8);
            if a as u64 + l as u64 > image as u64 {
                return None;
            }
            return Some((a, l));
        }
        i += 1;
    }
    None
}
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures match r {Some((s,l)) => s==base as int+a && l==len && s as int+l<=u64::MAX, None => base as int+a+len>u64::MAX,}))]
#[cfg_attr(not(any(test, target_os = "uefi")), allow(dead_code))]
pub fn loaded_span(base: u64, a: u32, len: u32) -> Option<(u64, u64)> {
    let start = base.checked_add(a as u64)?;
    start.checked_add(len as u64)?;
    Some((start, len as u64))
}
