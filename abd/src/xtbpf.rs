// Copyright (C) 2026 My-Responsitories
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! `xt_bpf` socket-filter programs backed by private BPF maps.
//!
//! A short-lived child process forked before the async runtime starts
//! transitions to Android's `bpfloader` SELinux domain, creates the UID
//! hash map and config array map, pins the five immutable `SOCKET_FILTER`
//! programs into `/sys/fs/bpf/netd_shared/`, and passes the two map
//! descriptors back over an anonymous `SOCK_CLOEXEC` socket pair.
//!
//! Because the pinned programs carry the `bpfloader` security context and
//! `fs_bpf_netd_shared` file label, Android's `netd` can re-validate
//! `mangle` and `filter` tables during `IPT_SO_SET_REPLACE` under SELinux
//! Enforcing without injecting any SELinux policy rules. The maps remain
//! unpinned and private to this process.

#![allow(
    unsafe_code,
    reason = "BPF syscalls, SELinux context transition, and SCM_RIGHTS fd passing"
)]

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

const BPF_DIR: &str = "/sys/fs/bpf/netd_shared";
pub const PIN_UID: &str = "/sys/fs/bpf/netd_shared/adblocker_uid";
pub const PIN_DOT_V4: &str = "/sys/fs/bpf/netd_shared/adblocker_dot_v4";
pub const PIN_DOT_V6: &str = "/sys/fs/bpf/netd_shared/adblocker_dot_v6";
pub const PIN_DNS_V4: &str = "/sys/fs/bpf/netd_shared/adblocker_dns_v4";
pub const PIN_DNS_V6: &str = "/sys/fs/bpf/netd_shared/adblocker_dns_v6";

pub const ALL_PINS: [&str; 5] = [PIN_UID, PIN_DOT_V4, PIN_DOT_V6, PIN_DNS_V4, PIN_DNS_V6];

pub const CFG_DOT_V4: u32 = 0;
pub const CFG_DOT_V6: u32 = 1;
pub const CFG_DNS_V4: u32 = 2;
pub const CFG_DNS_V6: u32 = 3;
const CFG_ENTRIES: u32 = 4;
const MAX_UIDS: u32 = 4096;
const LOADER_TIMEOUT: Duration = Duration::from_secs(2);
/// Sentinel UID used only during startup write-probing of `uid_map`.
const PROBE_UID: u32 = u32::MAX - 1;

/// Android's `AID_NET_ADMIN` group, matching netd's own pinned `xt_bpf` files.
const AID_NET_ADMIN: u32 = 3005;
const BPFLOADER_CONTEXT: &[u8] = b"u:r:bpfloader:s0\0";
const LICENSE_GPL: &[u8] = b"GPL\0";

// Linux BPF UAPI constants.
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_OBJ_PIN: libc::c_long = 6;
const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
const BPF_ANY: u64 = 0;

const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_GET_SOCKET_UID: i32 = 47;

const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;
const BPF_W: u8 = 0x00;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;
const BPF_JEQ: u8 = 0x10;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_PSEUDO_MAP_FD: u8 = 1;

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R6: u8 = 6;
const R10: u8 = 10;

/// Live BPF map interface shared by TCP and DNS rule controllers.
pub trait Selector: Send + Sync {
    fn sync_uids(&self, uids: &BTreeSet<u32>) -> Result<()>;
    fn set_config(&self, slot: u32, enabled: bool) -> Result<()>;
}

/// Handle to the live `xt_bpf` maps owned by the daemon.
#[derive(Clone)]
pub struct XtBpf {
    inner: Arc<dyn Selector>,
}

impl XtBpf {
    /// Creates a handle backed by a custom selector (for unit tests).
    #[cfg(test)]
    pub fn from_selector(selector: Arc<dyn Selector>) -> Self {
        Self { inner: selector }
    }

    pub fn sync_uids(&self, uids: &BTreeSet<u32>) -> Result<()> {
        self.inner.sync_uids(uids)
    }

    pub fn set_config(&self, slot: u32, enabled: bool) -> Result<()> {
        self.inner.set_config(slot, enabled)
    }
}

struct KernelSelector {
    uid_map: OwnedFd,
    cfg_map: OwnedFd,
    active_uids: Mutex<BTreeSet<u32>>,
}

/// Permanent kernel rejection while updating or deleting a live BPF map entry.
/// Only BPF map operations emit this error so non-BPF `io::Error` failures
/// (such as netlink or quota gate writes) never trigger a BPF fallback.
#[derive(Debug)]
pub struct BpfMapRejected(io::Error);

impl std::fmt::Display for BpfMapRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for BpfMapRejected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Classifies a BPF map syscall error, wrapping permanent access/compatibility
/// failures in [`BpfMapRejected`] while leaving capacity/transient errors
/// (such as `E2BIG`) retryable.
pub(crate) fn map_error(err: io::Error) -> anyhow::Error {
    if matches!(
        err.raw_os_error(),
        Some(
            libc::EPERM
                | libc::EACCES
                | libc::EBADF
                | libc::EROFS
                | libc::EOPNOTSUPP
                | libc::EINVAL
        )
    ) {
        BpfMapRejected(err).into()
    } else {
        err.into()
    }
}

fn sync_uid_set(
    current: &mut BTreeSet<u32>,
    wanted: &BTreeSet<u32>,
    mut delete: impl FnMut(u32) -> io::Result<()>,
    mut insert: impl FnMut(u32) -> io::Result<()>,
) -> Result<()> {
    // Delete obsolete entries first so a full map can accept replacement UIDs,
    // and update `current` after each syscall so it stays in sync on partial errors.
    let to_remove: Vec<u32> = current.difference(wanted).copied().collect();
    for uid in to_remove {
        delete(uid)
            .map_err(map_error)
            .with_context(|| format!("removing UID {uid} from xt_bpf map"))?;
        current.remove(&uid);
    }
    let to_add: Vec<u32> = wanted.difference(current).copied().collect();
    for uid in to_add {
        insert(uid)
            .map_err(map_error)
            .with_context(|| format!("adding UID {uid} to xt_bpf map"))?;
        current.insert(uid);
    }
    Ok(())
}

impl Selector for KernelSelector {
    fn sync_uids(&self, wanted: &BTreeSet<u32>) -> Result<()> {
        let mut current = self.active_uids.lock().unwrap();
        let uid_fd = self.uid_map.as_raw_fd();
        sync_uid_set(
            &mut current,
            wanted,
            |uid| map_delete_u32(uid_fd, uid),
            |uid| map_update_u8(uid_fd, uid, 1),
        )
    }

    fn set_config(&self, slot: u32, enabled: bool) -> Result<()> {
        let value = u32::from(enabled);
        map_update_u32(self.cfg_map.as_raw_fd(), slot, value)
            .map_err(map_error)
            .with_context(|| format!("updating xt_bpf config slot {slot}"))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    const fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: ((src & 0x0f) << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }
}

#[repr(C)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
}

#[repr(C)]
struct MapElemAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
}

#[repr(C)]
struct ObjPinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

/// Returns whether any pinned `xt_bpf` program file exists on bpffs.
pub fn has_pins() -> bool {
    ALL_PINS.iter().any(|path| Path::new(path).exists())
}

/// Removes all pinned `xt_bpf` program files. Call only after every
/// `iptables` chain referencing them has been deleted.
pub fn remove_pins() {
    for path in ALL_PINS {
        let _ = std::fs::remove_file(path);
    }
}

/// Returns whether `err` represents a permanent BPF map access failure
/// ([`BpfMapRejected`]), excluding non-BPF `io::Error`s and `E2BIG`.
pub fn is_permanent_error(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<BpfMapRejected>().is_some())
}

/// Initializes the `xt_bpf` maps and pins the socket-filter programs using
/// a short-lived `bpfloader` child process. Must be called while the
/// process is single-threaded (before starting the async runtime).
pub fn open() -> Result<XtBpf> {
    if !Path::new(BPF_DIR).is_dir() {
        bail!("{BPF_DIR} is absent");
    }
    let (uid_map, cfg_map) = spawn_loader()?;
    if let Err(error) =
        probe_maps(uid_map.as_raw_fd(), cfg_map.as_raw_fd()).and_then(|()| set_pin_permissions())
    {
        remove_pins();
        return Err(error);
    }
    Ok(XtBpf {
        inner: Arc::new(KernelSelector {
            uid_map,
            cfg_map,
            active_uids: Mutex::new(BTreeSet::new()),
        }),
    })
}

fn probe_maps(uid_map: RawFd, cfg_map: RawFd) -> Result<()> {
    map_update_u32(cfg_map, CFG_DOT_V4, 0).context("probing xt_bpf config map write")?;
    map_update_u8(uid_map, PROBE_UID, 1).context("probing xt_bpf UID map write")?;
    map_delete_u32(uid_map, PROBE_UID).context("probing xt_bpf UID map delete")?;
    Ok(())
}

fn spawn_loader() -> Result<(OwnedFd, OwnedFd)> {
    run_loader_with(LOADER_TIMEOUT, run_loader_child)
}

fn run_loader_with(
    timeout: Duration,
    child: impl FnOnce(RawFd) -> i32,
) -> Result<(OwnedFd, OwnedFd)> {
    let mut sv = [-1i32; 2];
    // SAFETY: `sv` is a valid 2-element array for `socketpair`.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error()).context("socketpair");
    }
    // SAFETY: both descriptors were returned by `socketpair`.
    let (parent_sock, child_sock) =
        unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

    // SAFETY: called during single-threaded startup before tokio starts;
    // the child runs only raw syscalls and exits via `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error()).context("fork bpfloader helper");
    }
    if pid == 0 {
        drop(parent_sock);
        let code = child(child_sock.as_raw_fd());
        // SAFETY: immediate child termination without running parent destructors.
        unsafe { libc::_exit(code) };
    }
    drop(child_sock);

    let deadline = Instant::now() + timeout;
    let received = recv_two_fds(parent_sock.as_raw_fd(), deadline);
    drop(parent_sock);
    let waited = wait_child_bounded(pid, deadline);
    let status = match (received, waited) {
        (Err(recv_err), _) => {
            remove_pins();
            return Err(recv_err);
        }
        (Ok(_), Err(wait_err)) => {
            remove_pins();
            return Err(wait_err);
        }
        (Ok(fds), Ok(status)) => (fds, status),
    };
    if !libc::WIFEXITED(status.1) || libc::WEXITSTATUS(status.1) != 0 {
        remove_pins();
        bail!("bpfloader helper exited with status {}", status.1);
    }
    Ok(status.0)
}

fn wait_readable(fd: RawFd, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid 1-element `pollfd` array.
        let n = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
        if n > 0 {
            return Ok(());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

fn wait_child_bounded(pid: libc::pid_t, deadline: Instant) -> Result<libc::c_int> {
    // SAFETY: `pid` is the live or un-reaped child we forked; `pidfd_open` is
    // available on GKI 5.10+ (and already required by `lifecycle.rs`).
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0 as libc::c_uint) };
    if raw < 0 {
        let err = io::Error::last_os_error();
        // SAFETY: terminating the helper child before returning the error.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let _ = reap_child(pid);
        return Err(err).context("pidfd_open bpfloader helper");
    }
    // SAFETY: `raw` is a valid descriptor returned by `pidfd_open`.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    if let Err(err) = wait_readable(pidfd.as_raw_fd(), deadline) {
        // SAFETY: terminating the timed-out helper child we forked.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let _ = reap_child(pid);
        return Err(err).context("bpfloader helper timed out before exiting");
    }
    reap_child(pid)
}

fn reap_child(pid: libc::pid_t) -> Result<libc::c_int> {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: reaping the child PID we forked.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        if waited == pid {
            return Ok(status);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err).context("waitpid bpfloader helper");
        }
    }
}

fn run_loader_child(sock: RawFd) -> i32 {
    if setcon(BPFLOADER_CONTEXT).is_err() {
        return 10;
    }
    let Ok(uid_fd) = create_map(BPF_MAP_TYPE_HASH, 4, 1, MAX_UIDS) else {
        return 11;
    };
    let Ok(cfg_fd) = create_map(BPF_MAP_TYPE_ARRAY, 4, 4, CFG_ENTRIES) else {
        return 12;
    };
    let uid_insns = uid_program(uid_fd);
    let dot_v4 = gated_uid_program(cfg_fd, CFG_DOT_V4, uid_fd);
    let dot_v6 = gated_uid_program(cfg_fd, CFG_DOT_V6, uid_fd);
    let dns_v4 = gated_uid_program(cfg_fd, CFG_DNS_V4, uid_fd);
    let dns_v6 = gated_uid_program(cfg_fd, CFG_DNS_V6, uid_fd);
    let specs: [(&[u8], &[BpfInsn]); 5] = [
        (b"/sys/fs/bpf/netd_shared/adblocker_uid\0", &uid_insns),
        (b"/sys/fs/bpf/netd_shared/adblocker_dot_v4\0", &dot_v4),
        (b"/sys/fs/bpf/netd_shared/adblocker_dot_v6\0", &dot_v6),
        (b"/sys/fs/bpf/netd_shared/adblocker_dns_v4\0", &dns_v4),
        (b"/sys/fs/bpf/netd_shared/adblocker_dns_v6\0", &dns_v6),
    ];
    for (idx, &(path, insns)) in specs.iter().enumerate() {
        let Ok(prog_fd) = load_socket_filter(insns) else {
            return 20 + idx as i32;
        };
        let pinned = pin_object(path, prog_fd);
        // SAFETY: `prog_fd` is owned by this child and no longer needed once pinned.
        unsafe { libc::close(prog_fd) };
        if pinned.is_err() {
            return 30 + idx as i32;
        }
    }
    let sent = send_two_fds(sock, [uid_fd, cfg_fd]);
    // SAFETY: closing the map fds after sending them over the socket.
    unsafe {
        libc::close(uid_fd);
        libc::close(cfg_fd);
    }
    if sent.is_err() { 40 } else { 0 }
}

fn set_pin_permissions() -> Result<()> {
    for path in ALL_PINS {
        let cpath = CString::new(path).context("pin path")?;
        // SAFETY: `cpath` is NUL-terminated; setting owner root:net_admin and mode 0440.
        let chowned = unsafe { libc::chown(cpath.as_ptr(), 0, AID_NET_ADMIN) };
        if chowned != 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("chown {path}"));
        }
        // SAFETY: `cpath` is NUL-terminated; 0440 matches netd's own pinned xtbpf files.
        let chmodded = unsafe { libc::chmod(cpath.as_ptr(), 0o440) };
        if chmodded != 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("chmod {path}"));
        }
    }
    Ok(())
}

/// Builds a `SOCKET_FILTER` that returns 1 iff `sk->sk_uid` is present in `uid_map`.
fn uid_program(uid_map_fd: RawFd) -> [BpfInsn; 10] {
    [
        BpfInsn::raw(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_GET_SOCKET_UID),
        BpfInsn::raw(BPF_STX | BPF_W | BPF_MEM, R10, R0, -4, 0),
        BpfInsn::raw(
            BPF_LD | BPF_DW | BPF_IMM,
            R1,
            BPF_PSEUDO_MAP_FD,
            0,
            uid_map_fd,
        ),
        BpfInsn::raw(0, 0, 0, 0, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_X, R2, R10, 0, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_ADD | BPF_K, R2, 0, 0, -4),
        BpfInsn::raw(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::raw(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, 1, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_K, R0, 0, 0, 1),
        BpfInsn::raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ]
}

/// Builds a `SOCKET_FILTER` that returns 1 iff `cfg_map[slot] != 0` and
/// `sk->sk_uid` is present in `uid_map`.
fn gated_uid_program(cfg_map_fd: RawFd, slot: u32, uid_map_fd: RawFd) -> [BpfInsn; 21] {
    [
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_X, R6, R1, 0, 0),
        BpfInsn::raw(BPF_ST | BPF_W | BPF_MEM, R10, 0, -8, slot as i32),
        BpfInsn::raw(
            BPF_LD | BPF_DW | BPF_IMM,
            R1,
            BPF_PSEUDO_MAP_FD,
            0,
            cfg_map_fd,
        ),
        BpfInsn::raw(0, 0, 0, 0, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_X, R2, R10, 0, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_ADD | BPF_K, R2, 0, 0, -8),
        BpfInsn::raw(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::raw(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, 12, 0),
        BpfInsn::raw(BPF_LDX | BPF_W | BPF_MEM, R0, R0, 0, 0),
        BpfInsn::raw(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, 10, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_X, R1, R6, 0, 0),
        BpfInsn::raw(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_GET_SOCKET_UID),
        BpfInsn::raw(BPF_STX | BPF_W | BPF_MEM, R10, R0, -4, 0),
        BpfInsn::raw(
            BPF_LD | BPF_DW | BPF_IMM,
            R1,
            BPF_PSEUDO_MAP_FD,
            0,
            uid_map_fd,
        ),
        BpfInsn::raw(0, 0, 0, 0, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_X, R2, R10, 0, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_ADD | BPF_K, R2, 0, 0, -4),
        BpfInsn::raw(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::raw(BPF_JMP | BPF_JEQ | BPF_K, R0, 0, 1, 0),
        BpfInsn::raw(BPF_ALU64 | BPF_MOV | BPF_K, R0, 0, 0, 1),
        BpfInsn::raw(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ]
}

fn setcon(ctx: &[u8]) -> io::Result<()> {
    let path = b"/proc/self/attr/current\0";
    // SAFETY: `path` is NUL-terminated; opening our own SELinux attr file.
    let fd = unsafe { libc::open(path.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `ctx` is valid for its full length including trailing NUL.
    let written = unsafe { libc::write(fd, ctx.as_ptr().cast(), ctx.len()) };
    let err = io::Error::last_os_error();
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    if written < 0 { Err(err) } else { Ok(()) }
}

fn bpf_syscall<T>(cmd: libc::c_long, attr: &T) -> io::Result<i32> {
    // SAFETY: `attr` is a `#[repr(C)]` BPF attribute struct whose size is passed accurately.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_ref(attr),
            size_of::<T>() as u32,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as i32)
    }
}

fn create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> io::Result<RawFd> {
    let attr = MapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
    };
    bpf_syscall(BPF_MAP_CREATE, &attr)
}

fn load_socket_filter(insns: &[BpfInsn]) -> io::Result<RawFd> {
    let attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: LICENSE_GPL.as_ptr() as u64,
    };
    bpf_syscall(BPF_PROG_LOAD, &attr)
}

fn pin_object(path_nul: &[u8], fd: RawFd) -> io::Result<()> {
    let attr = ObjPinAttr {
        pathname: path_nul.as_ptr() as u64,
        bpf_fd: fd as u32,
        file_flags: 0,
    };
    bpf_syscall(BPF_OBJ_PIN, &attr).map(drop)
}

fn map_update_u8(map_fd: RawFd, key: u32, val: u8) -> io::Result<()> {
    let attr = MapElemAttr {
        map_fd: map_fd as u32,
        pad: 0,
        key: std::ptr::from_ref(&key) as u64,
        value: std::ptr::from_ref(&val) as u64,
        flags: BPF_ANY,
    };
    bpf_syscall(BPF_MAP_UPDATE_ELEM, &attr).map(drop)
}

fn map_update_u32(map_fd: RawFd, key: u32, val: u32) -> io::Result<()> {
    let attr = MapElemAttr {
        map_fd: map_fd as u32,
        pad: 0,
        key: std::ptr::from_ref(&key) as u64,
        value: std::ptr::from_ref(&val) as u64,
        flags: BPF_ANY,
    };
    bpf_syscall(BPF_MAP_UPDATE_ELEM, &attr).map(drop)
}

fn map_delete_u32(map_fd: RawFd, key: u32) -> io::Result<()> {
    let attr = MapElemAttr {
        map_fd: map_fd as u32,
        pad: 0,
        key: std::ptr::from_ref(&key) as u64,
        value: 0,
        flags: 0,
    };
    match bpf_syscall(BPF_MAP_DELETE_ELEM, &attr) {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

fn send_two_fds(sock: RawFd, fds: [RawFd; 2]) -> io::Result<()> {
    let mut byte = [b'B'; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: computing CMSG buffer size for two `RawFd` values.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<[RawFd; 2]>() as u32) } as usize;
    let mut cbuf = [0u64; 8];
    if cmsg_space > size_of_val(&cbuf) {
        return Err(io::Error::from_raw_os_error(libc::ENOMEM));
    }
    // SAFETY: zero-initializing `msghdr` is valid for all target platforms.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;
    // SAFETY: `msg` has a properly sized `msg_control` buffer for one `SCM_RIGHTS` cmsg.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<[RawFd; 2]>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            size_of::<[RawFd; 2]>(),
        );
    }
    // SAFETY: `msg` and its pointed buffers stay alive across `sendmsg`.
    let sent = unsafe { libc::sendmsg(sock, &raw const msg, 0) };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn recv_two_fds(sock: RawFd, deadline: Instant) -> Result<(OwnedFd, OwnedFd)> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: computing CMSG buffer size for two `RawFd` values.
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<[RawFd; 2]>() as u32) } as usize;
    let mut cbuf = [0u64; 8];
    if cmsg_space > size_of_val(&cbuf) {
        bail!("control buffer too small");
    }
    // SAFETY: zero-initializing `msghdr` is valid for all target platforms.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    let n = loop {
        wait_readable(sock, deadline).context("waiting for bpfloader map descriptors")?;
        msg.msg_controllen = cmsg_space as _;
        // SAFETY: `msg` and its buffers are valid; `MSG_CMSG_CLOEXEC` marks received fds
        // close-on-exec and `MSG_DONTWAIT` guards against spurious `poll` wakeups.
        let n = unsafe {
            libc::recvmsg(
                sock,
                &raw mut msg,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                continue;
            }
            return Err(err).context("recvmsg map descriptors");
        }
        break n;
    };
    if n == 0 {
        bail!("bpfloader helper closed socket without sending map descriptors");
    }
    let mut fds = [-1i32; 2];
    // SAFETY: reading `SCM_RIGHTS` payload validated against `cmsg_len`.
    let ok = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        let expected = libc::CMSG_LEN(size_of::<[RawFd; 2]>() as u32) as usize;
        if !cmsg.is_null()
            && (*cmsg).cmsg_level == libc::SOL_SOCKET
            && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            && (*cmsg).cmsg_len as usize == expected
        {
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(cmsg),
                fds.as_mut_ptr().cast::<u8>(),
                size_of::<[RawFd; 2]>(),
            );
            true
        } else {
            false
        }
    };
    if !ok || fds[0] < 0 || fds[1] < 0 {
        bail!("bpfloader helper returned invalid map descriptors");
    }
    // SAFETY: both descriptors were freshly received via `SCM_RIGHTS` with `MSG_CMSG_CLOEXEC`.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_jumps_land_on_exit(insns: &[BpfInsn]) {
        let exit_idx = insns.len() - 1;
        assert_eq!(insns[exit_idx].code, BPF_JMP | BPF_EXIT);
        for (idx, insn) in insns.iter().enumerate() {
            if insn.code == (BPF_JMP | BPF_JEQ | BPF_K) {
                let target = (idx as isize + 1 + insn.off as isize) as usize;
                assert_eq!(target, exit_idx, "jump at {idx} missed exit");
            }
        }
    }

    #[test]
    fn uid_program_jumps_land_on_exit() {
        let insns = uid_program(3);
        assert_eq!(insns.len(), 10);
        verify_jumps_land_on_exit(&insns);
    }

    #[test]
    fn gated_uid_program_jumps_land_on_exit() {
        for slot in [CFG_DOT_V4, CFG_DOT_V6, CFG_DNS_V4, CFG_DNS_V6] {
            let insns = gated_uid_program(4, slot, 3);
            assert_eq!(insns.len(), 21);
            verify_jumps_land_on_exit(&insns);
        }
    }

    #[test]
    fn sync_uids_removes_obsolete_entries_before_inserting_into_a_full_map() {
        let mut active = BTreeSet::from([10001, 10002]);
        let kernel = std::cell::RefCell::new(active.clone());
        let capacity = 2usize;
        let wanted = BTreeSet::from([10002, 10003]);
        sync_uid_set(
            &mut active,
            &wanted,
            |uid| {
                kernel.borrow_mut().remove(&uid);
                Ok(())
            },
            |uid| {
                let mut map = kernel.borrow_mut();
                if !map.contains(&uid) && map.len() >= capacity {
                    return Err(io::Error::from_raw_os_error(libc::E2BIG));
                }
                map.insert(uid);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(active, wanted);
        assert_eq!(*kernel.borrow(), wanted);
    }

    #[test]
    fn sync_uids_keeps_active_uids_in_sync_after_partial_failure() {
        // Partial insert failure after deletion: active_uids matches kernel.
        let mut active = BTreeSet::from([10001]);
        let kernel = std::cell::RefCell::new(active.clone());
        let capacity = 2usize;
        let err = sync_uid_set(
            &mut active,
            &BTreeSet::from([10002, 10003, 10004]),
            |uid| {
                kernel.borrow_mut().remove(&uid);
                Ok(())
            },
            |uid| {
                let mut map = kernel.borrow_mut();
                if !map.contains(&uid) && map.len() >= capacity {
                    return Err(io::Error::from_raw_os_error(libc::E2BIG));
                }
                map.insert(uid);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert_eq!(active, BTreeSet::from([10002, 10003]));
        assert_eq!(active, *kernel.borrow());

        // Partial delete failure: only successfully removed entries leave active_uids.
        let mut active = BTreeSet::from([10001, 10002, 10003]);
        let kernel = std::cell::RefCell::new(active.clone());
        let err = sync_uid_set(
            &mut active,
            &BTreeSet::new(),
            |uid| {
                if uid == 10002 {
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                kernel.borrow_mut().remove(&uid);
                Ok(())
            },
            |_| Ok(()),
        );
        assert!(err.is_err());
        assert_eq!(active, BTreeSet::from([10002, 10003]));
        assert_eq!(active, *kernel.borrow());
    }

    #[test]
    fn permanent_error_matches_only_bpf_map_errors_and_excludes_e2big() {
        for errno in [
            libc::EPERM,
            libc::EACCES,
            libc::EBADF,
            libc::EROFS,
            libc::EOPNOTSUPP,
            libc::EINVAL,
        ] {
            let err = map_error(io::Error::from_raw_os_error(errno)).context("updating xt_bpf map");
            assert!(
                is_permanent_error(&err),
                "BPF map errno {errno} should be permanent"
            );
            // Unwrapped non-BPF io::Error (e.g. netlink or quota gate) must not match.
            let non_bpf: anyhow::Error = Err::<(), _>(io::Error::from_raw_os_error(errno))
                .context("adding DNS fwmark rule")
                .unwrap_err();
            assert!(
                !is_permanent_error(&non_bpf),
                "non-BPF errno {errno} must not be classified as BPF rejection"
            );
        }
        for errno in [libc::E2BIG, libc::EIO, libc::EAGAIN] {
            let err = map_error(io::Error::from_raw_os_error(errno)).context("updating xt_bpf map");
            assert!(
                !is_permanent_error(&err),
                "errno {errno} should not be permanent"
            );
        }
    }

    fn sleep_raw_secs(secs: libc::time_t) {
        let req = libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        };
        // SAFETY: async-signal-safe raw sleep inside forked test child.
        unsafe { libc::nanosleep(&raw const req, std::ptr::null_mut()) };
    }

    #[test]
    fn loader_bounds_wait_before_sending_descriptors() {
        let _guard = crate::test_forks::forking();
        let start = Instant::now();
        let err = run_loader_with(Duration::from_millis(100), |_sock| {
            sleep_raw_secs(10);
            0
        })
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(format!("{err:#}").contains("timed out"));
    }

    #[test]
    fn loader_bounds_wait_after_sending_descriptors() {
        let _guard = crate::test_forks::forking();
        let start = Instant::now();
        let err = run_loader_with(Duration::from_millis(100), |sock| {
            let mut pipe_fds = [-1i32; 2];
            // SAFETY: raw syscall inside forked test child.
            if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
                return 1;
            }
            let _ = send_two_fds(sock, pipe_fds);
            // SAFETY: closing child's copies after sending.
            unsafe {
                libc::close(pipe_fds[0]);
                libc::close(pipe_fds[1]);
            }
            sleep_raw_secs(10);
            0
        })
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(format!("{err:#}").contains("timed out"));
    }
}
