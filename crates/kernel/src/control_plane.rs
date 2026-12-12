//! Minimal HTTP/1.1 control-plane daemon (`exec-worker` / sandbox RPC) over `smoltcp`
//! (`#![forbid(unsafe_code)]`).
//!
//! Exposes:
//! - `GET /health`   -> kernel health & tenant count
//! - `POST /snapshot` -> O(1) CoW VFS snapshot
//! - `POST /fork`     -> O(1) CoW workspace fork + mandatory CSPRNG re-seed

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

use crate::proc::ProcessTable;
use crate::rng::SandboxRng;
use crate::sched::TenantId;
use crate::smol_net::FrameNic;
use crate::vfs::CowVfs;

fn pid_quota_response() -> String {
    let body = r#"{"error":"pid_quota_limit"}"#;
    format!("HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\n\r\n{}", body.len(), body)
}

/// Handle a single HTTP/1.1 request against the kernel's multi-tenant control plane.
pub fn handle_http_request(
    req: &str,
    procs: &mut ProcessTable,
    vfs: &mut CowVfs,
    rng: &mut SandboxRng,
) -> String {
    // This fixture handles one complete, bodyless message. Never dispatch a
    // prefix from a short TCP read or silently consume a second request.
    let first_line = req.split_once("\r\n").and_then(|(line, headers)| {
        if headers != "\r\n" {
            let field = headers.strip_suffix("\r\n\r\n")?;
            let (name, value) = field.split_once(':')?;
            if !name.eq_ignore_ascii_case("host")
                || value.trim().is_empty()
                || value.bytes().any(|b| b.is_ascii_control())
            {
                return None;
            }
        }
        Some(line)
    });
    let body = if first_line == Some("GET /health HTTP/1.1") {
        format!(
            "{{\"status\":\"ok\",\"kernel\":\"rust-kernel\",\"procs\":{}}}",
            procs.tenant_pid_count(TenantId(1))
        )
    } else if first_line == Some("POST /snapshot HTTP/1.1") {
        let _snap = vfs.snapshot();
        String::from("{\"ok\":true,\"op\":\"snapshot\"}")
    } else if first_line == Some("POST /fork HTTP/1.1") {
        rng.reseed_on_fork();
        let child_pid = match procs.spawn_root(TenantId(1), vfs.fork(), SandboxRng::from_hardware()) {
            Ok(pid) => pid,
            Err(_) => return pid_quota_response(),
        };
        // The tenant-visible id (its own pid space), never the host handle.
        let vpid = procs.vpid(child_pid).unwrap_or(0);
        format!("{{\"ok\":true,\"op\":\"fork\",\"pid\":{}}}", vpid)
    } else if first_line == Some("POST /exec HTTP/1.1") {
        // Enforce per-tenant PID quota before spawning a Ring 3 sandbox.
        let child_pid = match procs.spawn_root(TenantId(1), vfs.fork(), SandboxRng::from_hardware())
        {
            Ok(pid) => pid,
            Err(_) => return pid_quota_response(),
        };
        // Synchronous exec owns this root until the response, including all
        // setup failures. Never return the host process-table handle.
        let vpid = procs.vpid(child_pid).unwrap_or(0);
        let exit_status = if vpid == 0 || hal::percpu::try_begin_session().is_none() {
            -11
        } else {
            exec_hello(vfs, vpid)
        };
        if procs.exit_process(child_pid, exit_status).is_err()
            || procs.wait4(0, child_pid as i64) != Ok((child_pid, exit_status))
        {
            return String::from("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n");
        }
        format!(
            "{{\"ok\":{},\"op\":\"exec\",\"pid\":{},\"exit_status\":{}}}",
            exit_status == 0,
            vpid,
            exit_status
        )
    } else {
        return String::from("HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found");
    };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )
}

fn exec_hello(vfs: &mut CowVfs, vpid: u64) -> i32 {
    // Execute `/bin/hello` from a forked CoW VFS inside a dedicated isolated PML4.
    let child_vfs = vfs.fork();
    if let Ok(elf_bytes) = child_vfs.read_file("/", "/bin/hello") {
        let saved_pml4 = hal::paging::active_pml4();
        if let Some(pml4) = hal::paging::create_user_pml4() {
            hal::paging::switch_pml4(pml4);
            let st = if let Ok(loaded) = crate::elf::load_elf64(&elf_bytes) {
                crate::linux_abi::set_current_process(crate::linux_abi::ProcessContext::new(
                    vpid as i64,
                    child_vfs,
                ));
                let code = hal::syscall::enter_user_mode(
                    loaded.entry_rip,
                    loaded.user_rsp,
                    crate::linux_abi::handle_syscall,
                );
                crate::elf::unload_elf(loaded);
                let _ = crate::linux_abi::take_current_process();
                code
            } else {
                -8
            };
            hal::paging::switch_pml4(saved_pml4);
            if hal::paging::destroy_user_pml4(pml4).is_err() {
                return -5;
            }
            st
        } else {
            -12
        }
    } else {
        -2
    }
}

/// Self-test: run a full RFC TCP 3-way handshake + HTTP/1.1 `GET /health` & `POST /fork`
/// roundtrip over `smoltcp` in-kernel.
pub fn selftest() -> Result<(), &'static str> {
    let mut server_nic = FrameNic::new();
    let mut client_nic = FrameNic::new();

    let mut server_iface = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0x00, 0x00, 0x00, 0x00, 0x10,
        ]))),
        &mut server_nic,
        Instant::from_millis(0),
    );
    server_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24));
    });

    let mut client_iface = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0x00, 0x00, 0x00, 0x00, 0x11,
        ]))),
        &mut client_nic,
        Instant::from_millis(0),
    );
    client_iface.update_ip_addrs(|a| {
        let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24));
    });

    let mut server_sockets = SocketSet::new(vec![]);
    let mut client_sockets = SocketSet::new(vec![]);
    let s_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 1024]),
        tcp::SocketBuffer::new(vec![0; 1024]),
    );
    let c_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 1024]),
        tcp::SocketBuffer::new(vec![0; 1024]),
    );
    let sh = server_sockets.add(s_sock);
    let ch = client_sockets.add(c_sock);

    server_sockets
        .get_mut::<tcp::Socket>(sh)
        .listen(8080)
        .map_err(|_| "listen failed")?;
    client_sockets
        .get_mut::<tcp::Socket>(ch)
        .connect(
            client_iface.context(),
            (Ipv4Address::new(10, 0, 0, 1), 8080),
            40000,
        )
        .map_err(|_| "connect failed")?;

    let mut procs = ProcessTable::new(1);
    let mut vfs = CowVfs::new(64 * 1024);
    let mut rng = SandboxRng::from_hardware();
    let mut sent_req = false;
    let mut resp_buf = [0u8; 512];
    let mut resp_len = 0usize;

    for tick in 0..40i64 {
        let now = Instant::from_millis(tick * 10);
        client_iface.poll(now, &mut client_nic, &mut client_sockets);
        while let Some(f) = client_nic.pop_tx() {
            server_nic.push_rx(f);
        }
        server_iface.poll(now, &mut server_nic, &mut server_sockets);
        while let Some(f) = server_nic.pop_tx() {
            client_nic.push_rx(f);
        }

        let cs = client_sockets.get_mut::<tcp::Socket>(ch);
        if !sent_req && cs.may_send() {
            let _ = cs.send_slice(b"POST /fork HTTP/1.1\r\nHost: localhost\r\n\r\n");
            sent_req = true;
        }
        if cs.can_recv() {
            if let Ok(n) = cs.recv_slice(&mut resp_buf[resp_len..]) {
                resp_len += n;
            }
        }

        let ss = server_sockets.get_mut::<tcp::Socket>(sh);
        if ss.can_recv() {
            let mut req_buf = [0u8; 256];
            if let Ok(n) = ss.recv_slice(&mut req_buf) {
                let req = core::str::from_utf8(&req_buf[..n]).unwrap_or("");
                let resp = handle_http_request(req, &mut procs, &mut vfs, &mut rng);
                let _ = ss.send_slice(resp.as_bytes());
            }
        }
        if resp_len > 0 {
            break;
        }
    }

    let resp_str = core::str::from_utf8(&resp_buf[..resp_len]).unwrap_or("");
    if !resp_str.contains("200 OK") || !resp_str.contains("\"op\":\"fork\"") {
        return Err("control-plane HTTP/1.1 POST /fork failed");
    }
    for invalid in [
        "GET /health-extra HTTP/1.1\r\n\r\n",
        "POST /snapshot-old HTTP/1.1\r\n\r\n",
        "POST /fork HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "POST /fork HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
        "POST /forked HTTP/1.1\r\n\r\n",
        "POST /exec?x HTTP/1.1\r\n\r\n",
        "POST /fork HTTP/1.1\r\n",
        "POST /fork HTTP/1.1\r\nHost: localhost\r\n",
        "POST /fork HTTP/1.1\n\n",
        "POST /fork HTTP/1.1\r\n\r\nGET /health HTTP/1.1\r\n\r\n",
    ] {
        let response = handle_http_request(invalid, &mut procs, &mut vfs, &mut rng);
        if !response.starts_with("HTTP/1.1 404 ") || procs.tenant_pid_count(TenantId(1)) != 1 {
            return Err("control-plane dispatched a malformed request");
        }
    }
    // Verify GET /health, POST /snapshot, and 404 routing in-kernel.
    let health = handle_http_request(
        "GET /health HTTP/1.1\r\n\r\n",
        &mut procs,
        &mut vfs,
        &mut rng,
    );
    if !health.contains("200 OK") || !health.contains("\"status\":\"ok\"") {
        return Err("control-plane GET /health failed");
    }
    let snap = handle_http_request(
        "POST /snapshot HTTP/1.1\r\n\r\n",
        &mut procs,
        &mut vfs,
        &mut rng,
    );
    if !snap.contains("200 OK") || !snap.contains("\"op\":\"snapshot\"") {
        return Err("control-plane POST /snapshot failed");
    }
    // The first fork filled the one-PID quota. Neither refusal may publish a PID.
    for request in ["POST /fork HTTP/1.1\r\n\r\n", "POST /exec HTTP/1.1\r\n\r\n"] {
        let response = handle_http_request(request, &mut procs, &mut vfs, &mut rng);
        if response != "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 27\r\n\r\n{\"error\":\"pid_quota_limit\"}"
            || procs.tenant_pid_count(TenantId(1)) != 1 {
            return Err("control-plane PID quota refusal");
        }
    }
    // A full tenant cannot consume the next PID or exhaust a different tenant's slot.
    let peer = TenantId(2);
    if procs.spawn_root(peer, vfs.fork(), SandboxRng::from_hardware()) != Ok(2)
        || procs.tenant_pid_count(peer) != 1
        || procs.tenant_pid_count(TenantId(1)) != 1
    {
        return Err("control-plane PID quota refusal affected peer admission");
    }
    // This table charges running processes: exit refunds the slot, not wait4.
    let owner = TenantId(1);
    if procs.exit_process(1, 7).is_err()
        || procs.fork_process(1) != Err(-crate::proc::ESRCH)
        || procs.tenant_pid_count(owner) != 0
        || procs.tenant_pid_count(peer) != 1
        || procs.spawn_root(owner, vfs.fork(), SandboxRng::from_hardware()) != Ok(3)
    {
        return Err("control-plane exit did not refund the owner slot");
    }
    // The replacement holds the slot when both the duplicate exit and reap occur.
    if procs.exit_process(1, 42).is_err()
        || procs.wait4(0, 1) != Ok((1, 7))
        || procs.wait4(0, 1).is_ok()
        || procs.tenant_pid_count(owner) != 1
        || procs.tenant_pid_count(peer) != 1
        || procs.spawn_root(owner, vfs.fork(), SandboxRng::from_hardware()).is_ok()
    {
        return Err("control-plane duplicate PID slot refund");
    }
    // Keep the running limit slack: these refusals must come from retained entries.
    let mut bounded = ProcessTable::with_limits(3, 2);
    let root = bounded.spawn_root(owner, vfs.fork(), SandboxRng::from_hardware()).map_err(|_| "root admission")?;
    let child = bounded.fork_process(root).map_err(|_| "child admission")?;
    bounded.exit_process(child, 17).map_err(|_| "child exit")?;
    if bounded.fork_process(root) != Err(-crate::proc::EAGAIN)
        || bounded.spawn_root(owner, vfs.fork(), SandboxRng::from_hardware()) != Err(-crate::proc::EAGAIN)
        || bounded.spawn_root(peer, vfs.fork(), SandboxRng::from_hardware()) != Ok(3)
        // PID 3 is a live peer, not the child's parent. Neither wait selector
        // may consume the exit status or return the owner's retained slot.
        || bounded.wait4(3, child as i64) != Err(-crate::proc::ECHILD)
        || bounded.wait4(3, -1) != Err(-crate::proc::ECHILD)
        || bounded.fork_process(root) != Err(-crate::proc::EAGAIN)
        || bounded.wait4(root, child as i64) != Ok((child, 17))
        || bounded.fork_process(root) != Ok(4)
        || bounded.fork_process(root) != Err(-crate::proc::EAGAIN)
    {
        return Err("control-plane retained-entry budget");
    }
    // Empty fixture: each ENOENT must refund both running and retained
    // slots. The tenant-local ID restarts, while host IDs keep increasing.
    let mut sync = ProcessTable::with_limits(1, 1);
    let mut empty = CowVfs::new(64 * 1024);
    for _ in 0..3 {
        let response = handle_http_request(
            "POST /exec HTTP/1.1\r\n\r\n",
            &mut sync,
            &mut empty,
            &mut rng,
        );
        if !response.ends_with(r#"{"ok":false,"op":"exec","pid":3000,"exit_status":-2}"#)
            || sync.tenant_pid_count(owner) != 0
        {
            return Err("control-plane synchronous exec leak or host PID exposure");
        }
    }
    // ENOEXEC takes the fresh PML4 path. Neither the caller's root nor the
    // physical frame balance may change when the loader rejects this file.
    empty.mkdir("/", "/bin").map_err(|_| "exec test mkdir")?;
    empty
        .write_file("/", "/bin/hello", b"not ELF")
        .map_err(|_| "exec test file")?;
    let saved = hal::paging::active_pml4();
    let frames = hal::mm::frame_stats().0;
    for _ in 0..3 {
        let response = handle_http_request(
            "POST /exec HTTP/1.1\r\n\r\n",
            &mut sync,
            &mut empty,
            &mut rng,
        );
        if !response.ends_with(r#"{"ok":false,"op":"exec","pid":3000,"exit_status":-8}"#)
            || sync.tenant_pid_count(owner) != 0
            || hal::paging::active_pml4() != saved
            || hal::mm::frame_stats().0 != frames
        {
            return Err("control-plane failed ELF leaked process or address space");
        }
    }
    crate::proc::check_exit_workspace_ownership()
}
