//! Minimal eBPF support for application-based split tunneling.
//!
//! Two modes share this fixed marking program, distinguished only by the
//! mark constant patched into the bytecode (never by user input):
//! - `connect --apps` (application mode): sockets of the *selected*
//!   applications are marked [`APP_FW_MARK`] and a `fwmark` policy rule
//!   diverts only them into the tunnel table;
//! - `connect --split` (inverse split mode): sockets of the *excluded*
//!   applications are marked [`SPLIT_FW_MARK`] and two higher-priority
//!   policy rules keep them on the main table (direct connection), with a
//!   fail-closed `unreachable` rule when no direct route exists.
//!
//! Security model:
//! - The program is a **fixed, hand-assembled** bytecode built here; no
//!   user-supplied instruction ever reaches the kernel verifier. The mark
//!   is one of two constants defined in this module.
//! - The only user input is the list of process names (comm) populating a
//!   hash map. Names are validated, truncated to the kernel comm limit and
//!   capped ([`MAX_APPS`]).
//! - The program runs at socket creation (cgroup sock create hook) in the
//!   process context, looks up the current comm in the map and, on match,
//!   sets the socket mark. Policy routing (`ip rule fwmark`) then routes
//!   marked traffic according to the active mode.
//! - Loading/attaching requires privileges the unprivileged client does not
//!   have (verified on SELinux-enforcing Fedora: bpf() is refused for user
//!   domains and allowed for the helper's service domain), so only the root
//!   helper can arm application marking.
//! - **Mark separation**: [`SPLIT_FW_MARK`] is distinct from the WireGuard
//!   interface mark (`0xca6c`) and from [`APP_FW_MARK`]. A marking program
//!   left behind by a crashed helper is therefore inert in every later
//!   mode: in full-tunnel mode the diversion rule `not fwmark 0xca6c`
//!   still sends `0xca6e`-marked traffic into the tunnel (no leak out of
//!   the VPN), and the next app-mode or split-mode attach replaces the
//!   stale program (`BPF_F_ALLOW_OVERRIDE`).
//!
//! Lifecycle: attach uses the legacy `BPF_PROG_ATTACH` cgroup attachment
//! with `BPF_F_ALLOW_OVERRIDE`. The helper keeps the program and map file
//! descriptors open for the whole session and detaches with
//! `BPF_PROG_DETACH` on disconnect. Enumeration-based cleanup is deliberately
//! NOT used: `BPF_PROG_GET_NEXT_ID`/`BPF_PROG_GET_FD_BY_ID` require
//! CAP_SYS_ADMIN, which the helper's least-privilege capability set does not
//! include. Crash recovery relies on the override semantics instead: a
//! program left attached by a crashed helper is *replaced* by the next
//! successful attach (same attach flags), and while no tunnel is up no
//! `fwmark` rule references [`APP_FW_MARK`], so a stale program is inert.

use std::os::unix::io::RawFd;

use crate::error::{Error, Result};
use crate::profile::COMM_LEN;
use crate::trf;

/// Mark set on sockets of selected applications (`connect --apps`).
/// Distinct from the WireGuard interface mark (0xca6c) so endpoint traffic
/// is never caught, and from [`SPLIT_FW_MARK`] so a stale program of either
/// mode stays inert in the other mode.
pub const APP_FW_MARK: u32 = 0xca6d;
/// Mark set on sockets of excluded applications (`connect --split`, inverse
/// split tunnel). Distinct from the WireGuard interface mark (0xca6c): the
/// full-tunnel diversion rule `not fwmark 0xca6c` still matches this mark,
/// so a program left behind by a crashed helper can never divert traffic
/// out of a later full-tunnel session. Distinct from [`APP_FW_MARK`] so the
/// two modes never confuse each other's rules.
pub const SPLIT_FW_MARK: u32 = 0xca6e;
/// Maximum number of selected applications.
pub const MAX_APPS: usize = 64;
/// Program name used to identify our attachments in kernel listings.
///
/// The kernel's `bpf_obj_name_cpy` only accepts alphanumeric characters,
/// '_' and '.' (a '-' is rejected with EINVAL before the verifier runs),
/// so this name must not contain dashes.
pub const PROG_NAME: &str = "eddie_rs_app";
/// Root of the cgroup v2 hierarchy; attaching here covers every process.
const CGROUP_PATH: &str = "/sys/fs/cgroup";
/// NUL-terminated form of [`CGROUP_PATH`] for the open(2) syscall: a Rust
/// `&str` is not NUL-terminated and must never be passed to libc directly.
const CGROUP_PATH_C: &[u8] = b"/sys/fs/cgroup\0";

// bpf(2) commands (enum bpf_cmd, verified against the UAPI header).
const BPF_MAP_CREATE: u64 = 0;
const BPF_MAP_UPDATE_ELEM: u64 = 2;
const BPF_PROG_LOAD: u64 = 5;
const BPF_PROG_ATTACH: u64 = 8;
const BPF_PROG_DETACH: u64 = 9;

// Program and attach types (verified against the UAPI header).
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
const BPF_MAP_TYPE_HASH: u32 = 1;

// Attach flags (verified against the UAPI header). BPF_F_ALLOW_OVERRIDE lets
// a later attach with the same flags replace this one: this is what makes a
// program left behind by a crashed helper get replaced on the next connect.
const BPF_F_ALLOW_OVERRIDE: u32 = 1 << 0;

// Helper ids.
const BPF_FUNC_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_FUNC_GET_CURRENT_COMM: u32 = 16;

// Instruction opcodes.
const BPF_MOV64_REG: u8 = 0xBF;
const BPF_MOV64_IMM: u8 = 0xB7;
const BPF_ADD64_IMM: u8 = 0x07;
const BPF_LD_DW_IMM: u8 = 0x18;
const BPF_JMP_CALL: u8 = 0x85;
const BPF_JMP_JEQ_K: u8 = 0x15;
const BPF_STX_MEM_W: u8 = 0x63;
const BPF_STX_MEM_DW: u8 = 0x7B;
const BPF_JMP_EXIT: u8 = 0x95;
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// Offset of `mark` in `struct bpf_sock` (UAPI header, verified).
const BPF_SOCK_MARK_OFFSET: i16 = 16;

#[cfg(target_arch = "x86_64")]
const SYS_BPF: libc::c_long = 321;
#[cfg(target_arch = "aarch64")]
const SYS_BPF: libc::c_long = 280;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("unsupported architecture for the bpf syscall number");

/// One eBPF instruction (struct bpf_insn, 8 bytes, little endian).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Insn {
    pub code: u8,
    /// Low nibble: destination register, high nibble: source register.
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: dst | (src << 4),
            off,
            imm,
        }
    }

    fn to_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.code;
        out[1] = self.regs;
        out[2..4].copy_from_slice(&self.off.to_le_bytes());
        out[4..8].copy_from_slice(&self.imm.to_le_bytes());
        out
    }
}

/// Builds the fixed marking program. `map_fd` is patched into the
/// pseudo-map-fd load instruction and `mark` into the mark store; both are
/// constants chosen by the helper ([`APP_FW_MARK`] or [`SPLIT_FW_MARK`],
/// never user input).
///
/// The 16-byte comm buffer is zeroed before the `bpf_get_current_comm`
/// call: on older kernels (verified on 6.1) the helper uses `strscpy`,
/// which stops at the NUL and leaves the rest of the buffer untouched, so
/// the map key would contain stack garbage and never match the NUL-padded
/// keys built by [`comm_key`](crate::profile::comm_key). Pre-zeroing makes
/// the key deterministic on every kernel; on newer kernels that fully
/// initialize the buffer the stores are simply overwritten.
pub fn build_program(map_fd: RawFd, mark: u32) -> Vec<Insn> {
    vec![
        Insn::new(BPF_MOV64_REG, 6, 1, 0, 0),  // r6 = r1 (save ctx)
        Insn::new(BPF_MOV64_REG, 1, 10, 0, 0), // r1 = r10 (frame pointer)
        Insn::new(BPF_ADD64_IMM, 1, 0, 0, -(COMM_LEN as i32)), // r1 -= 16 (buf)
        Insn::new(BPF_MOV64_IMM, 2, 0, 0, 0),  // r2 = 0
        Insn::new(BPF_STX_MEM_DW, 10, 2, -(COMM_LEN as i16), 0), // *(u64*)(r10-16) = 0
        Insn::new(BPF_STX_MEM_DW, 10, 2, -8, 0), // *(u64*)(r10-8) = 0
        Insn::new(BPF_MOV64_IMM, 2, 0, 0, COMM_LEN as i32), // r2 = 16
        Insn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_GET_CURRENT_COMM as i32), // call get_current_comm
        Insn::new(BPF_LD_DW_IMM, 1, BPF_PSEUDO_MAP_FD, 0, map_fd), // r1 = map fd
        Insn::new(0, 0, 0, 0, 0),              // second slot of the 64-bit load
        Insn::new(BPF_MOV64_REG, 2, 10, 0, 0), // r2 = r10
        Insn::new(BPF_ADD64_IMM, 2, 0, 0, -(COMM_LEN as i32)), // r2 -= 16 (key)
        Insn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM as i32), // call map_lookup_elem
        Insn::new(BPF_JMP_JEQ_K, 0, 0, 3, 0),  // if r0 == 0 goto end (+3)
        Insn::new(BPF_MOV64_REG, 1, 6, 0, 0),  // r1 = r6 (ctx)
        Insn::new(BPF_MOV64_IMM, 2, 0, 0, mark as i32), // r2 = mark
        Insn::new(BPF_STX_MEM_W, 1, 2, BPF_SOCK_MARK_OFFSET, 0), // *(u32*)(r1+16) = r2
        Insn::new(BPF_MOV64_IMM, 0, 0, 0, 1),  // r0 = 1 (allow socket creation)
        Insn::new(BPF_JMP_EXIT, 0, 0, 0, 0),   // exit
    ]
}

/// Raw bpf(2) syscall. `attr` is a byte buffer laid out exactly like the
/// corresponding `union bpf_attr` member (little endian, UAPI layouts
/// verified against the kernel header).
fn bpf(cmd: u64, attr: &mut [u8]) -> std::io::Result<RawFd> {
    // SAFETY: `attr` is a valid, writable buffer of `attr.len()` bytes; the
    // kernel copies at most that many bytes from it. The syscall number and
    // command are constants; no pointer inside the buffer is dereferenced by
    // us after the call.
    let ret =
        unsafe { libc::syscall(SYS_BPF, cmd as libc::c_ulong, attr.as_mut_ptr(), attr.len()) };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(ret as RawFd)
    }
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn put_ptr(buf: &mut [u8], offset: usize, ptr: *const u8) {
    put_u64(buf, offset, ptr as u64);
}

fn close_fd(fd: RawFd) {
    if fd >= 0 {
        // SAFETY: close on a raw fd we own; failures are ignored (best effort).
        unsafe { libc::close(fd) };
    }
}

/// A live application-marking attachment: the program and map file
/// descriptors the helper must keep open for the session. The cgroup
/// attachment itself persists independently of the descriptors, so dropping
/// this struct without detaching first leaves the program attached (inert
/// while no fwmark rule gives the mark a routing effect, and replaced on the
/// next attach thanks to `BPF_F_ALLOW_OVERRIDE`).
pub struct BpfAttachment {
    prog_fd: RawFd,
    map_fd: RawFd,
}

impl BpfAttachment {
    fn new(prog_fd: RawFd, map_fd: RawFd) -> Self {
        Self { prog_fd, map_fd }
    }

    /// Test-only attachment with invalid descriptors (closing them is a
    /// no-op), for unit tests that substitute a fake bpf backend.
    #[cfg(test)]
    pub(crate) fn fake() -> Self {
        Self {
            prog_fd: -1,
            map_fd: -1,
        }
    }
}

impl Drop for BpfAttachment {
    fn drop(&mut self) {
        close_fd(self.prog_fd);
        close_fd(self.map_fd);
    }
}

/// Operations the helper needs from the bpf subsystem. Abstracted so unit
/// tests can substitute a fake that performs no syscall.
pub trait BpfOps: Send + Sync {
    /// Creates the comm map, loads the marking program (with the given mark
    /// constant) and attaches it to the root cgroup with
    /// `BPF_F_ALLOW_OVERRIDE` (replacing any stale program from a crashed
    /// helper). Returns the attachment whose descriptors must stay open
    /// until [`BpfOps::detach_marking`].
    fn attach_marking(&self, comms: &[[u8; COMM_LEN]], mark: u32) -> Result<BpfAttachment>;
    /// Detaches the marking program from the root cgroup and releases the
    /// attachment descriptors.
    fn detach_marking(&self, attachment: &BpfAttachment) -> Result<()>;
}

/// Real implementation performing the bpf(2) syscalls.
pub struct SysBpf;

impl SysBpf {
    fn map_create(&self) -> Result<RawFd> {
        // struct bpf_attr map_create: map_type@0, key_size@4, value_size@8,
        // max_entries@12, map_flags@16.
        let mut attr = [0u8; 32];
        put_u32(&mut attr, 0, BPF_MAP_TYPE_HASH);
        put_u32(&mut attr, 4, COMM_LEN as u32);
        put_u32(&mut attr, 8, 1);
        put_u32(&mut attr, 12, MAX_APPS as u32);
        bpf(BPF_MAP_CREATE, &mut attr)
            .map_err(|e| Error::Helper(trf!("cannot create the application map (bpf): {0}", e)))
    }

    fn map_update(&self, map_fd: RawFd, comm: &[u8; COMM_LEN]) -> Result<()> {
        // struct bpf_attr map_update_elem: map_fd@0 (u64), key@8 (u64 ptr),
        // value@16 (u64 ptr), flags@24 (u64).
        let value: u8 = 1;
        let mut attr = [0u8; 32];
        put_u64(&mut attr, 0, map_fd as u64);
        put_ptr(&mut attr, 8, comm.as_ptr());
        put_ptr(&mut attr, 16, &value as *const u8);
        put_u64(&mut attr, 24, 0); // BPF_ANY
        bpf(BPF_MAP_UPDATE_ELEM, &mut attr)
            .map(|_| ())
            .map_err(|e| Error::Helper(trf!("cannot populate the application map: {0}", e)))
    }

    fn prog_load(&self, map_fd: RawFd, mark: u32) -> Result<RawFd> {
        let insns = build_program(map_fd, mark);
        let mut insn_bytes = Vec::with_capacity(insns.len() * 8);
        for insn in &insns {
            insn_bytes.extend_from_slice(&insn.to_bytes());
        }
        let license = b"GPL\0";
        let mut log_buf = vec![0u8; 64 * 1024];
        // struct bpf_attr prog_load (offsets verified against the UAPI header):
        // prog_type@0, insn_cnt@4, insns@8, license@16, log_level@24,
        // log_size@28, log_buf@32, kern_version@40, prog_flags@44,
        // prog_name@48 (16 bytes), prog_ifindex@64, expected_attach_type@68.
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, BPF_PROG_TYPE_CGROUP_SOCK);
        put_u32(&mut attr, 4, insns.len() as u32);
        put_ptr(&mut attr, 8, insn_bytes.as_ptr());
        put_ptr(&mut attr, 16, license.as_ptr());
        put_u32(&mut attr, 24, 1); // log_level: keep the verifier log on failure
        put_u32(&mut attr, 28, log_buf.len() as u32);
        put_ptr(&mut attr, 32, log_buf.as_mut_ptr());
        put_u32(&mut attr, 40, 0); // kern_version (unused for this type)
        put_u32(&mut attr, 44, 0); // prog_flags
        attr[48..48 + PROG_NAME.len()].copy_from_slice(PROG_NAME.as_bytes());
        put_u32(&mut attr, 64, 0); // prog_ifindex
        put_u32(&mut attr, 68, BPF_CGROUP_INET_SOCK_CREATE);
        match bpf(BPF_PROG_LOAD, &mut attr) {
            Ok(fd) => Ok(fd),
            Err(e) => {
                let log = String::from_utf8_lossy(&log_buf);
                let log = log.trim_end_matches('\0').trim();
                Err(Error::Helper(if log.is_empty() {
                    trf!("cannot load the application marking program (bpf): {0}", e)
                } else {
                    trf!(
                        "cannot load the application marking program (bpf): {0}; verifier: {1}",
                        e,
                        log
                    )
                }))
            }
        }
    }

    fn open_root_cgroup(&self) -> Result<RawFd> {
        // SAFETY: CGROUP_PATH_C is a static NUL-terminated byte string; the
        // returned fd is owned by us.
        let fd = unsafe {
            libc::open(
                CGROUP_PATH_C.as_ptr() as *const libc::c_char,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(Error::Helper(trf!(
                "cannot open {0} (cgroup v2 is required for application split tunneling): {1}",
                CGROUP_PATH,
                std::io::Error::last_os_error()
            )));
        }
        Ok(fd)
    }

    fn prog_attach(&self, prog_fd: RawFd, cgroup_fd: RawFd) -> Result<()> {
        // struct bpf_attr prog_attach (u32 fields, verified against the UAPI
        // header): target_fd@0, attach_bpf_fd@4, attach_type@8,
        // attach_flags@12, replace_bpf_fd@16. BPF_F_ALLOW_OVERRIDE lets the
        // next attach with the same flags replace this one (crash recovery).
        let mut attr = [0u8; 20];
        put_u32(&mut attr, 0, cgroup_fd as u32);
        put_u32(&mut attr, 4, prog_fd as u32);
        put_u32(&mut attr, 8, BPF_CGROUP_INET_SOCK_CREATE);
        put_u32(&mut attr, 12, BPF_F_ALLOW_OVERRIDE);
        put_u32(&mut attr, 16, 0);
        bpf(BPF_PROG_ATTACH, &mut attr).map(|_| ()).map_err(|e| {
            Error::Helper(trf!(
                "cannot attach the application marking program (bpf): {0}",
                e
            ))
        })
    }

    fn prog_detach(&self, prog_fd: RawFd, cgroup_fd: RawFd) -> Result<()> {
        let mut attr = [0u8; 20];
        put_u32(&mut attr, 0, cgroup_fd as u32);
        put_u32(&mut attr, 4, prog_fd as u32);
        put_u32(&mut attr, 8, BPF_CGROUP_INET_SOCK_CREATE);
        put_u32(&mut attr, 12, 0);
        put_u32(&mut attr, 16, 0);
        bpf(BPF_PROG_DETACH, &mut attr).map(|_| ()).map_err(|e| {
            Error::Helper(trf!(
                "cannot detach the application marking program (bpf): {0}",
                e
            ))
        })
    }
}

impl BpfOps for SysBpf {
    fn attach_marking(&self, comms: &[[u8; COMM_LEN]], mark: u32) -> Result<BpfAttachment> {
        if comms.is_empty() || comms.len() > MAX_APPS {
            return Err(Error::Helper(trf!(
                "invalid application list size ({0}); expected 1..{1}",
                comms.len(),
                MAX_APPS
            )));
        }
        let map_fd = self.map_create()?;
        match self.attach_loaded_map(map_fd, comms, mark) {
            Ok(prog_fd) => Ok(BpfAttachment::new(prog_fd, map_fd)),
            Err(e) => {
                close_fd(map_fd);
                Err(e)
            }
        }
    }

    fn detach_marking(&self, attachment: &BpfAttachment) -> Result<()> {
        let cgroup_fd = self.open_root_cgroup()?;
        let result = self.prog_detach(attachment.prog_fd, cgroup_fd);
        close_fd(cgroup_fd);
        result
    }
}

impl SysBpf {
    /// Populates the map, loads the program and attaches it. On success the
    /// caller owns both `map_fd` and the returned program fd; on failure
    /// every descriptor opened here is closed before returning.
    fn attach_loaded_map(
        &self,
        map_fd: RawFd,
        comms: &[[u8; COMM_LEN]],
        mark: u32,
    ) -> Result<RawFd> {
        for comm in comms {
            self.map_update(map_fd, comm)?;
        }
        let prog_fd = self.prog_load(map_fd, mark)?;
        let result = (|| {
            let cgroup_fd = self.open_root_cgroup()?;
            let attach_result = self.prog_attach(prog_fd, cgroup_fd);
            close_fd(cgroup_fd);
            attach_result
        })();
        match result {
            Ok(()) => Ok(prog_fd),
            Err(e) => {
                close_fd(prog_fd);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insn_encoding_matches_bpf_insn_layout() {
        let insn = Insn::new(0xBF, 6, 1, 0, 0);
        assert_eq!(insn.to_bytes(), [0xBF, 0x16, 0, 0, 0, 0, 0, 0]);
        let insn = Insn::new(0x07, 1, 0, 0, -16);
        assert_eq!(insn.to_bytes(), [0x07, 0x01, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF]);
        let insn = Insn::new(0x63, 1, 2, 16, 0);
        assert_eq!(insn.to_bytes(), [0x63, 0x21, 16, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn program_is_fixed_and_patches_only_the_map_fd_and_mark() {
        let a = build_program(100, APP_FW_MARK);
        let b = build_program(200, APP_FW_MARK);
        assert_eq!(a.len(), 19);
        assert_eq!(a.len(), b.len());
        let diffs: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
        // Only the pseudo map fd load instruction differs.
        assert_eq!(diffs, vec![8]);
        assert_eq!(a[8].imm, 100);
        assert_eq!(b[8].imm, 200);
        // The mark is the only other patched constant: two programs built
        // with the same map fd but different marks differ only at the mark
        // store.
        let c = build_program(100, SPLIT_FW_MARK);
        let mark_diffs: Vec<usize> = (0..a.len()).filter(|&i| a[i] != c[i]).collect();
        assert_eq!(mark_diffs, vec![15]);
        assert_eq!(a[15].imm, APP_FW_MARK as i32);
        assert_eq!(c[15].imm, SPLIT_FW_MARK as i32);
        // The comm buffer is zeroed before the helper call so the map key
        // is deterministic even on kernels whose get_current_comm does not
        // pad the buffer (strscpy semantics, verified on 6.1).
        assert_eq!(a[3].code, BPF_MOV64_IMM);
        assert_eq!(a[3].imm, 0);
        assert_eq!(a[4].code, BPF_STX_MEM_DW);
        assert_eq!(a[4].off, -(COMM_LEN as i16));
        assert_eq!(a[5].code, BPF_STX_MEM_DW);
        assert_eq!(a[5].off, -8);
        // The mark store targets bpf_sock.mark at offset 16.
        assert_eq!(a[16].code, BPF_STX_MEM_W);
        assert_eq!(a[16].off, BPF_SOCK_MARK_OFFSET);
        // The program always allows socket creation and exits cleanly.
        assert_eq!(a[17].imm, 1);
        assert_eq!(a[18].code, BPF_JMP_EXIT);
    }

    #[test]
    fn marks_are_pairwise_distinct() {
        // Security invariant: the split mark must stay distinct from the
        // WireGuard interface mark (0xca6c) and from the application mark,
        // so a stale marking program is inert in every other mode.
        assert_ne!(SPLIT_FW_MARK, APP_FW_MARK);
        assert_ne!(SPLIT_FW_MARK, crate::profile::WG_FW_MARK);
        assert_ne!(APP_FW_MARK, crate::profile::WG_FW_MARK);
    }

    #[test]
    fn prog_name_fits_the_kernel_limit() {
        assert!(PROG_NAME.len() < 16);
        assert!(PROG_NAME.is_ascii());
        // bpf_obj_name_cpy only accepts alnum, '_' and '.'; anything else
        // (notably '-') is refused with EINVAL before the verifier runs.
        assert!(PROG_NAME
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.'));
    }

    #[test]
    fn cgroup_path_c_is_nul_terminated_and_matches() {
        // A Rust &str is not NUL-terminated: passing it to open(2) makes the
        // kernel read adjacent memory until a random zero byte. The syscall
        // must use the explicitly terminated form.
        assert_eq!(CGROUP_PATH_C.last(), Some(&0));
        assert_eq!(
            &CGROUP_PATH_C[..CGROUP_PATH_C.len() - 1],
            CGROUP_PATH.as_bytes()
        );
    }
}
