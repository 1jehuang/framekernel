#!/usr/bin/env python3
"""Tenant egress call-site completeness: every tenant send/connect path that
can put a frame on the external NIC consults the Verus-proved egress decision.

The decision is proved in Verus (crates/kernel/verus/tenant_route.rs:
`admit` selects the NIC only for an External route with an exact grant) and
crates/kernel/tests/egress_gate.rs pins `Stack::route` as its only consumer.
This lint closes the call sites around it:

1. Syscall surface: socket(2) creates only AF_INET SOCK_STREAM/SOCK_DGRAM
   (no SOCK_RAW, AF_PACKET, AF_NETLINK, AF_INET6), so DNS is plain UDP and
   there is no raw/packet path. Tenant glue (inet_sys.rs) reaches the stack
   only through the vetted Stack methods below; connect/send are the only
   ones that can originate traffic.
2. TYPED: `Sock.ext` and every socket-set selector (`sref`, `smut`,
   `new_tcp`, `new_udp`, `udp_open`) take an `inet::iface::Iface`, whose
   field is private to `mod iface`. The only external value is minted in
   `iface::route` (sole caller of `admit` and `permits`), so rustc rejects
   any other path onto the NIC set. The lint pins only the type's shape:
   private field, `Iface { ext: true }` exactly once, inside `route`, and
   no `bool` selector. listen still refuses an external socket and bind the
   host address (policy, not reachability).
3. TCP connect touches `e.set` only in the `(true, Some(e))` arm after the
   route decision.
4. send: datagrams route (dst or connected peer) before udp_open/send_slice;
   an external stream re-routes its peer before queueing bytes.
5. Raw NIC types (ExtNic, hal::ena, crate::net frame builder) are not
   reachable from linux_abi except the kernel-boot `attach_external`.

`--selftest` mutates the sources and requires each mutant to be caught.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/kernel/src"

STACK_CALLS = {"connect", "send", "bind", "listen", "accept", "recv", "close", "shutdown",
               "readiness", "poll", "ext_active", "local_addr", "peer_addr", "take_error",
               "set_nodelay"}


def fn_body(src, name):
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\b[^{]*\{", src)
    if not m:
        return ""
    i, d = m.end(), 1
    while d and i < len(src):
        d += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[m.start():i]


def fn_body_block(src, open_brace):
    i, d = open_brace + 1, 1
    while d and i < len(src):
        d += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[open_brace:i]


def strip_tests(t):
    out, i = [], 0
    for m in re.finditer(r"#\[cfg\((test|kani)\)\]\s*mod\s+\w+\s*\{", t):
        if m.start() < i:
            continue
        out.append(t[i:m.start()])
        j, d = m.end(), 1
        while d and j < len(t):
            d += {"{": 1, "}": -1}.get(t[j], 0)
            j += 1
        i = j
    out.append(t[i:])
    return re.sub(r"//[^\n]*", "", "".join(out))


def fns(src):
    """(name, body) for every fn, outermost first."""
    for m in re.finditer(r"\bfn\s+(\w+)\b", src):
        yield m.group(1), fn_body(src[m.start():], m.group(1))


def check(files):
    errs = []
    inet = strip_tests(files.get("inet.rs", ""))
    sysf = strip_tests(files.get("linux_abi/inet_sys.rs", ""))
    # 1. syscall surface.
    so = fn_body(sysf, "sys_socket")
    if not re.search(r"if domain != 2 \{\s*return -97;", so):
        errs.append("sys_socket accepts a non-AF_INET domain")
    km = re.search(r"let kind = match \(ty & 0xf, proto\) \{(.*?)\};", so, re.S)
    arms = [a.strip() for a in km.group(1).split("\n") if a.strip()] if km else []
    if arms != ["(1, 0 | 6) => Kind::Stream,", "(2, 0 | 17) => Kind::Dgram,",
                "(1 | 2, _) => return EPROTONOSUPPORT,", "_ => return -94,"]:
        errs.append("sys_socket accepts a type other than SOCK_STREAM/SOCK_DGRAM (raw?)")
    for m in set(re.findall(r"\bst\.(\w+)\(", sysf)):
        if m not in STACK_CALLS:
            errs.append(f"inet_sys: unvetted Stack entry point st.{m}()")
    # 2. Typed interface selection.
    im = re.search(r"\nmod iface \{", inet)
    ib = fn_body_block(inet, im.end() - 1) if im else ""
    if not re.search(r"pub struct Iface \{\s*ext: bool,\s*\}", ib):
        errs.append("iface: Iface must keep a private ext field inside mod iface")
    if inet.count("Iface { ext: true }") != 1 or "Iface { ext: true }" not in fn_body(ib, "route"):
        errs.append("iface: an external Iface may be minted only in iface::route")
    if "Iface { ext" in inet.replace(ib, ""):
        errs.append("iface: Iface constructed outside mod iface")
    if not re.search(r"(?<!_)admit\(route, granted\)", fn_body(ib, "route")) \
            or "policy.permits(kind, ep)" not in fn_body(ib, "route"):
        errs.append("iface::route: external Iface not gated by admit/permits")
    if not re.search(r"^\s*ext: Iface,", inet, re.M):
        errs.append("Sock.ext is not typed Iface")
    for f, sig in (("sref", "ext: Iface"), ("smut", "ext: Iface"), ("new_tcp", "ext: Iface"),
                   ("new_udp", "ext: Iface"), ("udp_open", "ext: Option<Iface>")):
        b = fn_body(inet, f)
        if sig not in b[: b.find("{")]:
            errs.append(f"{f}: socket-set selector not typed Iface")
    con = fn_body(inet, "connect")
    r = con.find("let (dst, ext) = self.route(s.kind, ep)?;\n        if s.local")
    if r < 0 or inet.count("iface::route(&self.policy, kind, ep, host, bcast)") != 1 \
            or not re.search(r"fn route\(&self, kind: Kind, ep: IpEndpoint\) -> Result<\(IpEndpoint, Iface\), i64> \{[^}]*iface::route\(&self\.policy", inet):
        errs.append("connect: stream not routed through Stack::route -> iface::route")
    lis = fn_body(inet, "listen")
    if not re.search(r"if s\.ext\.is_ext\(\) \{\s*return Err\(EACCES\);", lis):
        errs.append("listen: external socket can become a NIC listener")
    if not re.search(r"self\.ext_addr\(\) == Some\(ip\) \{\s*return Err\(EACCES\);", fn_body(inet, "bind")):
        errs.append("bind: tenant may claim the host address")
    # 3. external set touched only in the routed connect arm.
    t = con.find("(true, Some(e)) => e.set.get_mut::<tcp::Socket>(h).connect(")
    if t < 0 or t < r or inet.count("e.set.get_mut") != 1:
        errs.append("connect: external set touched outside the routed (true, Some(e)) arm")
    # 4. send ordering.
    snd = fn_body(inet, "send")
    rd = snd.find("self.route(s.kind, dst.or(s.peer).ok_or(EDESTADDRREQ)?)?")
    uo = snd.find("self.udp_open(s, Some(ext))?")
    ss = snd.find("u.send_slice(data, dst)")
    if not (0 <= rd < uo < ss):
        errs.append("send: datagram leaves before its route decision")
    rs = re.search(r"if s\.ext\.is_ext\(\) \{\s*if let Some\(peer\) = [^{]*\{\s*self\.route\(Kind::Stream, peer\)\?;", snd)
    tq = snd.find("t.send_slice(data)")
    if not rs or not (0 <= rs.start() < tq):
        errs.append("send: external stream bytes queued without re-routing the peer")
    # 5. raw NIC types out of tenant reach.
    for rel, txt in files.items():
        if not rel.startswith("linux_abi"):
            continue
        body = strip_tests(txt)
        ok = fn_body(body, "attach_external") if rel == "linux_abi/inet_sys.rs" else ""
        rest = body.replace(ok, "") if ok else body
        for pat in ("ExtNic", "hal::ena", "hal::e1000", "crate::net::", "EnaNic", "E1000Nic", "FrameNic"):
            if pat in rest:
                errs.append(f"{rel}: tenant code reaches raw NIC path {pat}")
    return errs


def load():
    return {str(p.relative_to(SRC)): p.read_text() for p in SRC.rglob("*.rs")}


MUTANTS = [
    ("linux_abi/inet_sys.rs", "            _ => return -94, // ESOCKTNOSUPPORT",
     "            (3, _) => Kind::Dgram,\n            _ => return -94, // ESOCKTNOSUPPORT"),
    ("linux_abi/inet_sys.rs", "        if domain != 2 {", "        if domain != 2 && domain != 17 {"),
    ("inet.rs", "        let (dst, ext) = self.route(s.kind, ep)?;\n        if s.local",
     "        let (dst, ext) = (ep, s.ext);\n        if s.local"),
    ("inet.rs", "    pub struct Iface {\n        ext: bool,", "    pub struct Iface {\n        pub ext: bool,"),
    ("inet.rs", "        pub const LOOPBACK: Iface = Iface { ext: false };",
     "        pub const LOOPBACK: Iface = Iface { ext: false };\n        pub const EXTERNAL: Iface = Iface { ext: true };"),
    ("inet.rs", "        let granted = route == Route::External && policy.permits(kind, ep);",
     "        let granted = route == Route::External;"),
    ("inet.rs", "    fn new_udp(&mut self, ext: Iface)", "    fn new_udp(&mut self, ext: bool)"),
    ("inet.rs", "        iface::route(&self.policy, kind, ep, host, bcast)", "        Ok((ep, s_ext()))"),
    ("inet.rs", "    ext: Iface,\n}", "    ext: bool,\n}"),
    ("inet.rs", "        if s.ext.is_ext() {\n            return Err(EACCES);", "        if false {\n            return Err(EACCES);"),
    ("inet.rs", "                if s.ext.is_ext() {\n                    if let Some(peer)", "                if false {\n                    if let Some(peer)"),
    ("inet.rs", "        if !ip.is_unspecified() && self.ext_addr() == Some(ip) {\n            return Err(EACCES);",
     "        if false {\n            return Err(EACCES);"),
    ("linux_abi/inet_sys.rs", "        with_stack(&f.ns, |st| st.connect(&mut s, ep))\n            .map(|()| 0)",
     "        with_stack(&f.ns, |st| st.raw_send(&mut s, ep))\n            .map(|()| 0)"),
    ("linux_abi/inet_sys.rs", "    pub(super) fn sys_socket(", "    fn leak(n: crate::inet::ExtNic) {}\n    pub(super) fn sys_socket("),
]


def main():
    files = load()
    errs = check(files)
    if errs:
        print("verify-egress-sites: FAIL")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    if "--selftest" in sys.argv:
        for i, (rel, old, new) in enumerate(MUTANTS):
            assert files[rel].count(old) == 1, (i, rel, old)
            m = dict(files)
            m[rel] = files[rel].replace(old, new)
            if not check(m):
                print(f"verify-egress-sites: mutant {i} SURVIVED")
                sys.exit(1)
        print(f"verify-egress-sites: {len(MUTANTS)} mutants killed")
    print("verify-egress-sites: ok (every tenant send/connect reaching the NIC passes Stack::route/admit)")


main()
