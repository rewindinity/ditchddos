use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::AtomicU64;

const BPF_MAP_LOOKUP_ELEM: libc::c_int = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
const BPF_MAP_GET_NEXT_KEY: libc::c_int = 4;
const BPF_OBJ_GET: libc::c_int = 7;
const BPF_PROG_TEST_RUN: libc::c_int = 10;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;
const BPF_MAP_LOOKUP_BATCH: libc::c_int = 24;

pub(super) const BPF_MAP_TYPE_HASH: u32 = 1;
pub(super) const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub(super) const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub(super) const BPF_MAP_TYPE_LRU_PERCPU_HASH: u32 = 10;
pub(super) const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub(super) const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub(super) const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;
pub(super) const BPF_MAP_TYPE_RINGBUF: u32 = 27;
const RINGBUF_BUSY: u32 = 1 << 31;
const RINGBUF_DISCARD: u32 = 1 << 30;
const RINGBUF_HEADER: usize = 8;

const BATCH_ENTRIES: usize = 4096;

#[repr(C)]
struct ObjGetAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

#[repr(C)]
struct ElemAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

#[repr(C)]
struct BatchAttr {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

/// The leading fields of `struct bpf_map_info`. The kernel fills only what the length allows.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

/// # Safety
/// `T` must be the `bpf_attr` member for `command`, and each pointer in it must stay valid for the
/// sizes that command reads or writes.
unsafe fn bpf<T>(command: libc::c_int, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: the caller upholds the contract above, and the kernel reads at most `size_of::<T>()`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_mut(attr),
            size_of::<T>() as libc::c_uint,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn pointer<T>(value: *const T) -> u64 {
    value as usize as u64
}

pub(super) fn open_pinned(path: &Path) -> io::Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut attr = ObjGetAttr {
        pathname: pointer(path.as_ptr()),
        bpf_fd: 0,
        file_flags: 0,
    };
    // SAFETY: `path` outlives the call and is NUL-terminated.
    let fd = unsafe { bpf(BPF_OBJ_GET, &mut attr)? };
    let fd = i32::try_from(fd).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[repr(C)]
struct TestRunAttr {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    pad: u32,
}

/// Runs `frame` through the program `repeat` times on this CPU and returns the last verdict.
pub(super) fn test_run(program: &OwnedFd, frame: &[u8], repeat: u32) -> io::Result<u32> {
    let mut attr = TestRunAttr {
        prog_fd: program.as_raw_fd().cast_unsigned(),
        retval: 0,
        data_size_in: u32::try_from(frame.len())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
        data_size_out: 0,
        data_in: pointer(frame.as_ptr()),
        data_out: 0,
        repeat,
        duration: 0,
        ctx_size_in: 0,
        ctx_size_out: 0,
        ctx_in: 0,
        ctx_out: 0,
        flags: 0,
        cpu: 0,
        batch_size: 0,
        pad: 0,
    };
    // SAFETY: `frame` outlives the call and no output buffer is given.
    unsafe { bpf(BPF_PROG_TEST_RUN, &mut attr)? };
    Ok(attr.retval)
}

/// The CPU this thread runs on, and a guard that keeps it there until dropped.
pub(super) struct CpuPin {
    previous: libc::cpu_set_t,
    pub(super) cpu: usize,
}

impl CpuPin {
    pub(super) fn here() -> io::Result<Self> {
        // SAFETY: plain libc calls on this thread with buffers of the right size.
        unsafe {
            let mut previous: libc::cpu_set_t = zeroed();
            if libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut previous) != 0 {
                return Err(io::Error::last_os_error());
            }
            let cpu =
                usize::try_from(libc::sched_getcpu()).map_err(|_| io::Error::last_os_error())?;
            let mut only: libc::cpu_set_t = zeroed();
            libc::CPU_SET(cpu, &mut only);
            if libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const only) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { previous, cpu })
        }
    }
}

impl Drop for CpuPin {
    fn drop(&mut self) {
        // SAFETY: restores the mask read in `here` for this same thread.
        unsafe {
            libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const self.previous);
        }
    }
}

fn object_info<T>(fd: &OwnedFd, info: &mut T) -> io::Result<()> {
    let mut attr = InfoAttr {
        bpf_fd: fd.as_raw_fd().cast_unsigned(),
        info_len: size_of::<T>() as u32,
        info: pointer(std::ptr::from_mut(info)),
    };
    // SAFETY: `info` is a live buffer of exactly `info_len` bytes.
    unsafe { bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)? };
    Ok(())
}

#[derive(Debug)]
pub(super) struct Map {
    fd: OwnedFd,
    info: MapInfo,
}

impl Map {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let fd = open_pinned(path)?;
        // SAFETY: every field is a plain integer, for which zero is valid.
        let mut info: MapInfo = unsafe { zeroed() };
        object_info(&fd, &mut info)?;
        Ok(Self { fd, info })
    }

    pub(super) fn info(&self) -> MapInfo {
        self.info
    }

    fn check(&self, key: &[u8], value: Option<&[u8]>) {
        assert_eq!(key.len(), self.info.key_size as usize, "map key size");
        if let Some(value) = value {
            assert_eq!(value.len(), self.info.value_size as usize, "map value size");
        }
    }

    fn elem_attr(&self, key: &[u8], value: u64) -> ElemAttr {
        ElemAttr {
            map_fd: self.fd.as_raw_fd().cast_unsigned(),
            pad: 0,
            key: pointer(key.as_ptr()),
            value,
            flags: 0,
        }
    }

    /// A per-CPU map fills one rounded value per possible CPU, which the caller sizes.
    pub(super) fn lookup(&self, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
        if self.info.map_type == BPF_MAP_TYPE_PERCPU_ARRAY {
            self.check(key, None);
            let cpus = possible_cpus()?;
            let cell = (self.info.value_size as usize).next_multiple_of(8);
            assert_eq!(value.len(), cpus * cell, "per-CPU value size");
        } else {
            self.check(key, Some(value));
        }
        let mut attr = self.elem_attr(key, pointer(value.as_mut_ptr()));
        // SAFETY: `check` proved both buffers match the sizes the kernel uses for this map.
        match unsafe { bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) } {
            Ok(_) => Ok(true),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(err) => Err(err),
        }
    }

    pub(super) fn update(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        self.check(key, Some(value));
        let mut attr = self.elem_attr(key, pointer(value.as_ptr()));
        // SAFETY: `check` proved both buffers match the sizes the kernel uses for this map.
        unsafe { bpf(BPF_MAP_UPDATE_ELEM, &mut attr)? };
        Ok(())
    }

    /// Cell 0 of an array map that holds one config struct.
    pub(super) fn read_slot<const N: usize>(&self) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        self.lookup(&0u32.to_ne_bytes(), &mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn write_slot(&self, bytes: &[u8]) -> io::Result<()> {
        self.update(&0u32.to_ne_bytes(), bytes)
    }

    /// Writes cell 0 back only when `edit` changed it, and says whether it did.
    pub(super) fn edit_slot<const N: usize>(
        &self,
        edit: impl FnOnce(&mut [u8; N]),
    ) -> io::Result<bool> {
        let current = self.read_slot::<N>()?;
        let mut wanted = current;
        edit(&mut wanted);
        if wanted == current {
            return Ok(false);
        }
        self.write_slot(&wanted)?;
        Ok(true)
    }

    /// Makes cell 0 of a map-in-map point at `inner`, which the kernel takes as a descriptor.
    pub(super) fn point_at(&self, inner: &Self) -> io::Result<()> {
        self.update(
            &0u32.to_ne_bytes(),
            &inner.fd.as_raw_fd().cast_unsigned().to_ne_bytes(),
        )
    }

    pub(super) fn delete(&self, key: &[u8]) -> io::Result<bool> {
        self.check(key, None);
        let mut attr = self.elem_attr(key, 0);
        // SAFETY: `check` proved the key matches the size the kernel uses for this map.
        match unsafe { bpf(BPF_MAP_DELETE_ELEM, &mut attr) } {
            Ok(_) => Ok(true),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// `false` past the last key. Keeps its place only while `key` stays in the map.
    pub(super) fn next_key(&self, key: Option<&[u8]>, next: &mut [u8]) -> io::Result<bool> {
        assert_eq!(next.len(), self.info.key_size as usize, "map key size");
        if let Some(key) = key {
            self.check(key, None);
        }
        let mut attr = ElemAttr {
            map_fd: self.fd.as_raw_fd().cast_unsigned(),
            pad: 0,
            key: key.map_or(0, |key| pointer(key.as_ptr())),
            value: pointer(next.as_mut_ptr()),
            flags: 0,
        };
        // SAFETY: both buffers match the map's key size, and a null key asks for the first one.
        match unsafe { bpf(BPF_MAP_GET_NEXT_KEY, &mut attr) } {
            Ok(_) => Ok(true),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// A batched walk, because `GET_NEXT_KEY` costs a syscall per key and silently restarts from
    /// the first key if an LRU eviction removes the one it was given.
    pub(super) fn for_each(&self, mut visit: impl FnMut(&[u8], &[u8])) -> io::Result<()> {
        let key_size = self.info.key_size as usize;
        let value_size = if self.info.map_type == BPF_MAP_TYPE_LRU_PERCPU_HASH {
            (self.info.value_size as usize).next_multiple_of(8) * possible_cpus()?
        } else {
            self.info.value_size as usize
        };
        let mut keys = vec![0u8; BATCH_ENTRIES * key_size];
        let mut values = vec![0u8; BATCH_ENTRIES * value_size];
        // Hash maps keep a 4-byte bucket here, but arrays and LPM tries keep the last key, which
        // is 20 bytes in an IPv6 trie: a cursor any shorter overflows, and a cut key sends the walk
        // back to the first entry for ever.
        let cursor = key_size.max(size_of::<u64>());
        let (mut position, mut next_position) = (vec![0u8; cursor], vec![0u8; cursor]);
        let mut started = false;
        let most = (self.info.max_entries as usize).saturating_add(BATCH_ENTRIES);
        let mut seen = 0usize;

        loop {
            let mut attr = BatchAttr {
                in_batch: if started {
                    pointer(position.as_ptr())
                } else {
                    0
                },
                out_batch: pointer(next_position.as_mut_ptr()),
                keys: pointer(keys.as_mut_ptr()),
                values: pointer(values.as_mut_ptr()),
                count: BATCH_ENTRIES as u32,
                map_fd: self.fd.as_raw_fd().cast_unsigned(),
                elem_flags: 0,
                flags: 0,
            };
            // SAFETY: `keys` and `values` hold `count` entries of the map's sizes, a value for each
            // possible CPU in a per-CPU map, and both cursor buffers hold a whole key as well as a
            // bucket number.
            let finished = match unsafe { bpf(BPF_MAP_LOOKUP_BATCH, &mut attr) } {
                Ok(_) => false,
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => true,
                Err(err) => return Err(err),
            };

            let filled = (attr.count as usize).min(BATCH_ENTRIES);
            seen = seen.saturating_add(filled);
            if seen > most {
                return Err(io::Error::other(
                    "a batched map walk returned more entries than the map holds",
                ));
            }
            for (key, value) in keys
                .chunks_exact(key_size)
                .zip(values.chunks_exact(value_size))
                .take(filled)
            {
                visit(key, value);
            }

            if finished {
                return Ok(());
            }
            position.copy_from_slice(&next_position);
            started = true;
        }
    }
}

/// The values of a `BPF_F_MMAPABLE` array of 64-bit words: memory shared with the kernel and with
/// every other process that maps it, so each word is only ever touched atomically.
#[derive(Debug)]
pub(super) struct MappedWords {
    start: std::ptr::NonNull<AtomicU64>,
    len: usize,
}

// SAFETY: the mapping is plain shared memory that is only reached through atomics.
unsafe impl Send for MappedWords {}
// SAFETY: as above.
unsafe impl Sync for MappedWords {}

impl MappedWords {
    pub(super) fn words(&self) -> &[AtomicU64] {
        // SAFETY: the mapping holds `len` page-aligned words and lives as long as `self`.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), self.len) }
    }
}

impl Drop for MappedWords {
    fn drop(&mut self) {
        // SAFETY: this is the mapping `Map::map_words` made, unmapped once.
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.len * size_of::<u64>()) };
    }
}

impl Map {
    pub(super) fn map_words(&self) -> io::Result<MappedWords> {
        if self.info.value_size as usize != size_of::<u64>() {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let len = self.info.max_entries as usize;
        // SAFETY: a new shared mapping of the map's own value area, which the kernel sizes as
        // `max_entries` words, placed wherever the kernel chooses.
        let start = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len * size_of::<u64>(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.fd.as_raw_fd(),
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        std::ptr::NonNull::new(start.cast())
            .map(|start| MappedWords { start, len })
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    }
}

/// The consumer side of a `BPF_MAP_TYPE_RINGBUF`: its position page, writable, and the producer
/// page with the data mapped twice in a row, so that a record across the end reads in one piece.
#[derive(Debug)]
pub(super) struct RingReader {
    consumer: std::ptr::NonNull<u8>,
    producer: std::ptr::NonNull<u8>,
    page: usize,
    size: usize,
}

// SAFETY: the mappings are shared memory reached through atomics and reads of committed records.
unsafe impl Send for RingReader {}

impl RingReader {
    fn position(&self, base: std::ptr::NonNull<u8>) -> &AtomicU64 {
        // SAFETY: both pages start with the kernel's 64-bit, page-aligned position word.
        unsafe { &*base.as_ptr().cast::<AtomicU64>() }
    }

    /// Hands every committed record to `visit` and releases it. Stops at one still being written.
    pub(super) fn drain(&self, mut visit: impl FnMut(&[u8])) -> usize {
        use std::sync::atomic::{AtomicU32, Ordering};
        let consumer = self.position(self.consumer);
        let producer = self.position(self.producer);
        let mut position = consumer.load(Ordering::Acquire);
        let end = producer.load(Ordering::Acquire);
        let mask = (self.size - 1) as u64;
        let mut seen = 0;
        while position < end {
            let offset = (position & mask) as usize;
            // SAFETY: the data area is mapped twice from `page`, so `offset` plus a record of at
            // most `size` bytes stays inside the mapping.
            let header = unsafe { self.producer.as_ptr().add(self.page + offset) };
            // SAFETY: a record header is a 32-bit length the kernel writes atomically.
            let length = unsafe { &*header.cast::<AtomicU32>() }.load(Ordering::Acquire);
            if length & RINGBUF_BUSY != 0 {
                break;
            }
            let len = (length & !(RINGBUF_BUSY | RINGBUF_DISCARD)) as usize;
            if len > self.size {
                break;
            }
            if length & RINGBUF_DISCARD == 0 {
                // SAFETY: committed, so these `len` bytes after the header are final.
                visit(unsafe { std::slice::from_raw_parts(header.add(RINGBUF_HEADER), len) });
                seen += 1;
            }
            position += (len + RINGBUF_HEADER).next_multiple_of(8) as u64;
            consumer.store(position, Ordering::Release);
        }
        seen
    }
}

impl Drop for RingReader {
    fn drop(&mut self) {
        // SAFETY: the two mappings `Map::ring_reader` made, each unmapped once.
        unsafe {
            libc::munmap(self.consumer.as_ptr().cast(), self.page);
            libc::munmap(self.producer.as_ptr().cast(), self.page + 2 * self.size);
        }
    }
}

impl Map {
    pub(super) fn ring_reader(&self) -> io::Result<RingReader> {
        if self.info.map_type != BPF_MAP_TYPE_RINGBUF {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let size = self.info.max_entries as usize;
        let map = |length: usize, protection: libc::c_int, offset: usize| {
            // SAFETY: a new shared mapping of the ring buffer's own pages, as the kernel lays
            // them out: the consumer page at 0, the producer page and data from `page`.
            let start = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    length,
                    protection,
                    libc::MAP_SHARED,
                    self.fd.as_raw_fd(),
                    libc::off_t::try_from(offset).unwrap_or(0),
                )
            };
            if start == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            std::ptr::NonNull::new(start.cast::<u8>())
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
        };
        let consumer = map(page, libc::PROT_READ | libc::PROT_WRITE, 0)?;
        let producer = match map(page + 2 * size, libc::PROT_READ, page) {
            Ok(producer) => producer,
            Err(err) => {
                // SAFETY: the consumer mapping made just above.
                unsafe { libc::munmap(consumer.as_ptr().cast(), page) };
                return Err(err);
            }
        };
        Ok(RingReader {
            consumer,
            producer,
            page,
            size,
        })
    }
}

/// Per-CPU map values are sized by this and not by the online count, which can be lower.
/// Fixed at boot (`nr_cpu_ids`), so one read serves the whole process.
pub(super) fn possible_cpus() -> io::Result<usize> {
    static CPUS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    if let Some(&cpus) = CPUS.get() {
        return Ok(cpus);
    }
    let cpus = parse_possible_cpus(&std::fs::read_to_string(
        "/sys/devices/system/cpu/possible",
    )?)?;
    Ok(*CPUS.get_or_init(|| cpus))
}

fn parse_possible_cpus(ranges: &str) -> io::Result<usize> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);

    let mut cpus = 0;
    for range in ranges.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let first: usize = first.parse().map_err(|_| invalid())?;
        let last: usize = last.parse().map_err(|_| invalid())?;
        cpus = cpus
            .max(last.checked_add(1).ok_or_else(invalid)?)
            .max(first + 1);
    }
    Ok(cpus)
}

/// The clock behind `bpf_ktime_get_ns()`.
pub(super) fn monotonic_ns() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a live timespec and CLOCK_MONOTONIC always exists on Linux.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    (now.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(now.tv_nsec as u64)
}

/// Up, non-loopback interfaces holding an IP address: where traffic for this host's listeners
/// arrives. A bridge member or container veth holds none, and its traffic reaches the host through
/// an interface that does.
pub(super) fn addressed_interfaces() -> Vec<String> {
    let mut names = Vec::new();
    // SAFETY: `getifaddrs` hands back a list that stays valid until `freeifaddrs`; every pointer
    // is checked for null, and `ifa_name` is a NUL-terminated string.
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&raw mut list) != 0 {
            return names;
        }
        let mut cursor = list;
        while !cursor.is_null() {
            let entry = &*cursor;
            let flags = entry.ifa_flags;
            let addressed = !entry.ifa_addr.is_null()
                && matches!(
                    i32::from((*entry.ifa_addr).sa_family),
                    libc::AF_INET | libc::AF_INET6
                );
            if addressed
                && flags & libc::IFF_UP as u32 != 0
                && flags & libc::IFF_LOOPBACK as u32 == 0
                && !entry.ifa_name.is_null()
                && let Ok(name) = std::ffi::CStr::from_ptr(entry.ifa_name).to_str()
                && !names.iter().any(|known| known == name)
            {
                names.push(name.to_owned());
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    names
}

/// Every address of this host's interfaces, loopback included.
pub(super) fn interface_addresses() -> Vec<std::net::IpAddr> {
    let mut addresses = Vec::new();
    // SAFETY: as in `addressed_interfaces`; an address of a family is read as that family's
    // `sockaddr`, which is what the kernel stored.
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&raw mut list) != 0 {
            return addresses;
        }
        let mut cursor = list;
        while !cursor.is_null() {
            let entry = &*cursor;
            if !entry.ifa_addr.is_null() {
                match i32::from((*entry.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let address: libc::sockaddr_in =
                            std::ptr::read_unaligned(entry.ifa_addr.cast());
                        addresses.push(std::net::IpAddr::from(
                            address.sin_addr.s_addr.to_ne_bytes(),
                        ));
                    }
                    libc::AF_INET6 => {
                        let address: libc::sockaddr_in6 =
                            std::ptr::read_unaligned(entry.ifa_addr.cast());
                        addresses.push(std::net::IpAddr::from(address.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            cursor = entry.ifa_next;
        }
        libc::freeifaddrs(list);
    }
    addresses
}

/// The index stands in for an interface that went away since it was attached.
pub(super) fn interface_index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: the name is NUL-terminated and lives through the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

pub(super) fn interface_name(index: u32) -> String {
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: the buffer holds IF_NAMESIZE bytes, which is what the call writes at most.
    let found = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    if found.is_null() {
        return format!("#{index}");
    }
    // SAFETY: on success the buffer holds a NUL-terminated name.
    unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// An exclusive `flock` on a directory, released when dropped. Blocks until it is granted.
#[derive(Debug)]
pub(super) struct DirLock(#[allow(dead_code)] std::fs::File);

impl DirLock {
    pub(super) fn acquire(dir: &Path) -> io::Result<Self> {
        let file = std::fs::File::open(dir)?;
        // SAFETY: the descriptor is open for as long as `file` lives.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
}

const IFLA_XDP: u16 = 43;
const IFLA_XDP_ATTACHED: u16 = 2;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NETLINK_REPLY_BYTES: usize = 1 << 16;

#[repr(C)]
struct LinkRequest {
    header: libc::nlmsghdr,
    link: libc::ifinfomsg,
}

fn align4(length: usize) -> usize {
    (length + 3) & !3
}

/// The payload of the first attribute of type `wanted` in a run of netlink attributes.
fn attribute(mut attributes: &[u8], wanted: u16) -> Option<&[u8]> {
    while attributes.len() >= 4 {
        let length = usize::from(u16::from_ne_bytes([attributes[0], attributes[1]]));
        let kind = u16::from_ne_bytes([attributes[2], attributes[3]]) & NLA_TYPE_MASK;
        if length < 4 || length > attributes.len() {
            return None;
        }
        if kind == wanted {
            return Some(&attributes[4..length]);
        }
        attributes = attributes.get(align4(length)..)?;
    }
    None
}

/// `IFLA_XDP_ATTACHED` out of an `RTM_NEWLINK` reply: 1 is the driver, 2 generic, 3 the NIC.
fn xdp_attached(reply: &[u8]) -> Option<u8> {
    let header = size_of::<libc::nlmsghdr>();
    let length = u32::from_ne_bytes(reply.get(..4)?.try_into().ok()?) as usize;
    let kind = u16::from_ne_bytes(reply.get(4..6)?.try_into().ok()?);
    if kind != libc::RTM_NEWLINK {
        return None;
    }
    let attributes = reply
        .get(..length)?
        .get(header + align4(size_of::<libc::ifinfomsg>())..)?;
    attribute(attribute(attributes, IFLA_XDP)?, IFLA_XDP_ATTACHED)?
        .first()
        .copied()
}

/// How the kernel runs the XDP program on an interface, asked over rtnetlink, which needs no
/// privilege. `None` when the kernel does not say.
pub(super) fn xdp_attach_mode(ifindex: u32) -> Option<u8> {
    // SAFETY: a new netlink socket, owned by the `OwnedFd` right below.
    let socket = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if socket < 0 {
        return None;
    }
    // SAFETY: the kernel just returned this descriptor and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    // SAFETY: every field is a plain integer, for which zero is valid.
    let mut request: LinkRequest = unsafe { zeroed() };
    request.header.nlmsg_len = size_of::<LinkRequest>() as u32;
    request.header.nlmsg_type = libc::RTM_GETLINK;
    request.header.nlmsg_flags = libc::NLM_F_REQUEST as u16;
    request.link.ifi_index = i32::try_from(ifindex).ok()?;
    let mut reply = vec![0u8; NETLINK_REPLY_BYTES];
    // SAFETY: each buffer is live and passed with its own length, and a netlink send without an
    // address goes to the kernel.
    let received = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        if libc::send(
            socket.as_raw_fd(),
            (&raw const request).cast(),
            size_of::<LinkRequest>(),
            0,
        ) < 0
        {
            return None;
        }
        libc::recv(
            socket.as_raw_fd(),
            reply.as_mut_ptr().cast(),
            reply.len(),
            0,
        )
    };
    xdp_attached(reply.get(..usize::try_from(received).ok()?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute_bytes(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = ((payload.len() + 4) as u16).to_ne_bytes().to_vec();
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(payload);
        bytes.resize(align4(bytes.len()), 0);
        bytes
    }

    fn link_reply(attributes: &[u8]) -> Vec<u8> {
        let fixed = size_of::<libc::nlmsghdr>() + size_of::<libc::ifinfomsg>();
        let mut reply = vec![0u8; fixed];
        reply[..4].copy_from_slice(&((fixed + attributes.len()) as u32).to_ne_bytes());
        reply[4..6].copy_from_slice(&libc::RTM_NEWLINK.to_ne_bytes());
        reply.extend(attributes);
        reply
    }

    #[test]
    fn the_attach_mode_is_read_from_the_nested_xdp_attribute() {
        let nested = [
            attribute_bytes(3, &7u32.to_ne_bytes()),
            attribute_bytes(IFLA_XDP_ATTACHED, &[2]),
        ]
        .concat();
        let attributes = [
            attribute_bytes(3, b"eth0\0"),
            // The kernel sets the nested flag on some versions.
            attribute_bytes(IFLA_XDP | 0x8000, &nested),
        ]
        .concat();
        assert_eq!(xdp_attached(&link_reply(&attributes)), Some(2));
    }

    #[test]
    fn a_reply_without_the_attribute_or_cut_short_says_nothing() {
        assert_eq!(
            xdp_attached(&link_reply(&attribute_bytes(3, b"eth0\0"))),
            None
        );
        let mut cut = link_reply(&attribute_bytes(IFLA_XDP, &attribute_bytes(2, &[1])));
        cut.truncate(cut.len() - 6);
        assert_eq!(xdp_attached(&cut), None);
        assert_eq!(xdp_attached(&[]), None);
    }

    #[test]
    fn the_possible_cpu_count_is_one_past_the_highest_listed_cpu() {
        assert_eq!(parse_possible_cpus("0\n").unwrap(), 1);
        assert_eq!(parse_possible_cpus("0-7\n").unwrap(), 8);
        assert_eq!(parse_possible_cpus("0-3,8-11").unwrap(), 12);
        assert_eq!(parse_possible_cpus("5,0-1").unwrap(), 6);
        for bad in ["", "x", "0-", "-3", "0-18446744073709551615"] {
            assert!(parse_possible_cpus(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_possible_cpu_count_is_read_from_sysfs() {
        let cpus = possible_cpus().unwrap();
        assert!(cpus >= 1);
        assert_eq!(possible_cpus().unwrap(), cpus);
    }

    #[test]
    fn loopback_answers_without_a_program() {
        let lo = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
        assert_eq!(xdp_attach_mode(lo), Some(0));
    }
}
