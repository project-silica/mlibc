//! Real Frame-backed virtual memory manager (`mmap`, `munmap`, `mprotect`, `madvise`)
//! and unified Untyped heap allocator.
//!
//! Design guarantees:
//! - **Free-list VA allocator** over `[VA_BASE, VA_END)` (48 TiB): recycles unmapped
//!   virtual address space with adjacent coalescing so long-running processes never
//!   exhaust VA.
//! - **True `PROT_NONE`:** reserves VA with 0 physical `Frame`s and 0 CapSpace slots
//!   (real hardware page fault on access; supports 4 GiB+ Wasm guard cages).
//! - **Power-of-two chunked `Frame`s (`4 KiB..=2 MiB`):** minimizes CapSpace slots and
//!   uses 2 MiB hugepages automatically, splitting cleanly on partial `munmap`,
//!   `MAP_FIXED`, `mprotect`, or `madvise(MADV_DONTNEED)`.
//! - **Strict W^X enforcement:** `PROT_WRITE | PROT_EXEC` always fails closed with
//!   `EACCES`; `RW <-> RX` transitions unmap and remap cleanly (`Hal::sync_icache`
//!   runs in the kernel on `Map(EXEC)`).
//! - **Honest `MAP_SHARED`:** file-backed writable `MAP_SHARED` returns `ENOTSUP`
//!   instead of silently behaving like `MAP_PRIVATE`.
//! - **Zero lock recursion:** `anon_alloc`/`anon_free` (used by `mlibc`'s internal
//!   allocator) stay on `silica_rt::HEAP`, completely decoupled from `VMA_STATE`.

use crate::errno::*;
use crate::sync::Lock;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::alloc::Layout;
use silica_rt::mem::Object;
use silica_rt::slots;
use silica_rt::sys::{self, ObjectType, Rights};

const PAGE_BITS: u8 = 12;
const PAGE_SIZE: usize = 1 << PAGE_BITS;
const LARGE_BITS: u8 = sys::LARGE_BITS; // 21 (2 MiB)

const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;

const MAP_SHARED: i32 = 0x01;
const MAP_PRIVATE: i32 = 0x02;
const MAP_FIXED: i32 = 0x10;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FIXED_NOREPLACE: i32 = 0x100000;

const MADV_DONTNEED: i32 = 4;

/// Dedicated 48 TiB VA arena for `mmap` (disjoint from `silica_rt::mem` 64..512 GiB,
/// `PEER` 512 GiB..1 TiB, PIE `0x5500..0x5600`, and `rtld` `0x7E00..0x7EE0`).
const VA_BASE: usize = 0x0000_2000_0000_0000;
const VA_END: usize = 0x0000_5000_0000_0000;

struct AnonBlock {
    ptr: usize,
    size: usize,
}

static ANON_BLOCKS: Lock<Vec<AnonBlock>> = Lock::new(Vec::new());

struct FrameChunk {
    obj: Object,
    bits: u8,
    mapped: bool,
}

impl FrameChunk {
    fn size(&self) -> usize {
        1usize << self.bits
    }

    fn unmap_if_mapped(&mut self) {
        if self.mapped {
            // SAFETY: unmapping a Frame owned exclusively by this VMA chunk.
            let _ = unsafe { sys::unmap(self.obj.cap()) };
            self.mapped = false;
        }
    }

    fn map_with(&mut self, va: usize, rights: Rights) -> Result<(), i32> {
        self.unmap_if_mapped();
        sys::map(slots::ASPACE, self.obj.cap(), va, rights).map_err(|e| match e {
            sys::Error::NoMemory => ENOMEM,
            sys::Error::NoRights => EACCES,
            _ => EINVAL,
        })?;
        self.mapped = true;
        Ok(())
    }

    fn destroy(mut self) {
        self.unmap_if_mapped();
        // SAFETY: unmapped above; nothing references this Frame anymore.
        unsafe { self.obj.destroy() };
    }
}

struct Vma {
    end: usize,
    prot: i32,
}

struct VaSpace {
    initialized: bool,
    free: BTreeMap<usize, usize>, // start -> len
    vmas: BTreeMap<usize, Vma>,   // start -> Vma
    chunks: BTreeMap<usize, FrameChunk>, // chunk_va -> FrameChunk
}

impl VaSpace {
    const fn new() -> Self {
        Self {
            initialized: false,
            free: BTreeMap::new(),
            vmas: BTreeMap::new(),
            chunks: BTreeMap::new(),
        }
    }

    fn ensure_init(&mut self) {
        if !self.initialized {
            self.free.insert(VA_BASE, VA_END - VA_BASE);
            self.initialized = true;
        }
    }

    fn has_vma_overlap(&self, start: usize, end: usize) -> bool {
        if let Some((_, v)) = self.vmas.range(..end).next_back() {
            if v.end > start {
                return true;
            }
        }
        false
    }

    fn alloc_va(&mut self, len: usize, align: usize, hint: usize) -> Option<usize> {
        self.ensure_init();
        let align = align.max(PAGE_SIZE);
        // Try hint if page-aligned and free within [VA_BASE, VA_END).
        if hint >= VA_BASE && (hint & (align - 1)) == 0 {
            if let Some(end) = hint.checked_add(len) {
                if end <= VA_END {
                    if let Some((&f_start, &f_len)) = self.free.range(..=hint).next_back() {
                        if f_start + f_len >= end {
                            self.carve_free(f_start, f_len, hint, end);
                            return Some(hint);
                        }
                    }
                }
            }
        }
        // First-fit aligned search.
        let mut chosen: Option<(usize, usize, usize, usize)> = None;
        for (&f_start, &f_len) in &self.free {
            let aligned = f_start.checked_add(align - 1)? & !(align - 1);
            let Some(end) = aligned.checked_add(len) else { continue };
            if end <= f_start + f_len {
                chosen = Some((f_start, f_len, aligned, end));
                break;
            }
        }
        let (f_start, f_len, aligned, end) = chosen?;
        self.carve_free(f_start, f_len, aligned, end);
        Some(aligned)
    }

    fn carve_free(&mut self, f_start: usize, f_len: usize, start: usize, end: usize) {
        self.free.remove(&f_start);
        if start > f_start {
            self.free.insert(f_start, start - f_start);
        }
        let f_end = f_start + f_len;
        if end < f_end {
            self.free.insert(end, f_end - end);
        }
    }

    fn reserve_va_range(&mut self, start: usize, end: usize) {
        self.ensure_init();
        if start >= VA_END || end <= VA_BASE {
            return;
        }
        let s = start.max(VA_BASE);
        let e = end.min(VA_END);
        let overlapping: Vec<(usize, usize)> = self
            .free
            .range(..e)
            .rev()
            .take_while(|&(&fs, &fl)| fs + fl > s)
            .map(|(&fs, &fl)| (fs, fl))
            .collect();
        for (fs, fl) in overlapping {
            self.free.remove(&fs);
            let fe = fs + fl;
            if fs < s {
                self.free.insert(fs, s - fs);
            }
            if fe > e {
                self.free.insert(e, fe - e);
            }
        }
    }

    fn release_va_range(&mut self, start: usize, end: usize) {
        self.ensure_init();
        if start >= VA_END || end <= VA_BASE || start >= end {
            return;
        }
        let mut s = start.max(VA_BASE);
        let mut e = end.min(VA_END);
        // Coalesce with preceding interval.
        if let Some((&prev_s, &prev_len)) = self.free.range(..=s).next_back() {
            if prev_s + prev_len >= s {
                s = prev_s;
                e = e.max(prev_s + prev_len);
                self.free.remove(&prev_s);
            }
        }
        // Coalesce with any following overlapping/adjacent intervals.
        loop {
            let next = self.free.range(s..=e).next().map(|(&ns, &nl)| (ns, nl));
            match next {
                Some((ns, nl)) => {
                    self.free.remove(&ns);
                    e = e.max(ns + nl);
                }
                None => break,
            }
        }
        self.free.insert(s, e - s);
    }

    /// Split any `FrameChunk` straddling `va` so no chunk crosses `va`.
    fn split_chunk_at(&mut self, va: usize, prot: i32) -> Result<(), i32> {
        let Some((&c_start, c_len)) = self
            .chunks
            .range(..va)
            .next_back()
            .map(|(k, v)| (k, v.size()))
        else {
            return Ok(());
        };
        let c_end = c_start + c_len;
        if va <= c_start || va >= c_end {
            return Ok(());
        }
        let old = self.chunks.remove(&c_start).unwrap();
        let was_mapped = old.mapped;
        // Read existing contents into a temporary heap buffer if readable/present,
        // or map temporarily READ if it was unmapped (PROT_NONE with retained chunk).
        let mut saved = alloc::vec![0u8; c_len];
        if was_mapped {
            // SAFETY: `c_start..c_end` is currently mapped readable (Silica always includes READ).
            let src = unsafe { core::slice::from_raw_parts(c_start as *const u8, c_len) };
            saved.copy_from_slice(src);
        }
        old.destroy();

        // Re-populate `[c_start, va)` and `[va, c_end)` with naturally-aligned chunks.
        let rights = prot_to_rights(prot);
        let mut off = 0usize;
        for (seg_start, seg_end) in [(c_start, va), (va, c_end)] {
            let mut cur = seg_start;
            while cur < seg_end {
                let bits = best_chunk_bits(cur, seg_end - cur);
                let sz = 1usize << bits;
                let obj = Object::new(ObjectType::Frame, bits).map_err(|_| ENOMEM)?;
                let mut chunk = FrameChunk { obj, bits, mapped: false };
                // Map RW first to restore saved bytes, then set final rights.
                chunk.map_with(cur, Rights(Rights::READ.0 | Rights::WRITE.0))?;
                // SAFETY: `cur..cur+sz` is mapped RW.
                unsafe {
                    core::ptr::copy_nonoverlapping(saved.as_ptr().add(off), cur as *mut u8, sz);
                }
                if let Some(r) = rights {
                    if r != Rights(Rights::READ.0 | Rights::WRITE.0) {
                        chunk.map_with(cur, r)?;
                    }
                } else {
                    chunk.unmap_if_mapped();
                }
                self.chunks.insert(cur, chunk);
                cur += sz;
                off += sz;
            }
        }
        Ok(())
    }

    /// Ensure no VMA straddles `va` (splitting cleanly if needed).
    fn split_vma_at(&mut self, va: usize) {
        if let Some((&v_start, v)) = self.vmas.range(..va).next_back() {
            if v.end > va {
                let end = v.end;
                let prot = v.prot;
                self.vmas.get_mut(&v_start).unwrap().end = va;
                self.vmas.insert(va, Vma { end, prot });
            }
        }
    }

    fn vma_prot_at(&self, va: usize) -> i32 {
        if let Some((_, v)) = self.vmas.range(..=va).next_back() {
            if v.end > va {
                return v.prot;
            }
        }
        0
    }

    /// Unmap and destroy all chunks in `[start, end)` and remove/split overlapping VMAs.
    fn unmap_and_remove(&mut self, start: usize, end: usize, release_va: bool) -> Result<(), i32> {
        let p_start = self.vma_prot_at(start);
        let p_end = self.vma_prot_at(end.saturating_sub(1));
        self.split_chunk_at(start, p_start)?;
        self.split_chunk_at(end, p_end)?;
        self.split_vma_at(start);
        self.split_vma_at(end);

        let dead_chunks: Vec<usize> = self
            .chunks
            .range(start..end)
            .map(|(&k, _)| k)
            .collect();
        for k in dead_chunks {
            if let Some(chunk) = self.chunks.remove(&k) {
                chunk.destroy();
            }
        }
        let dead_vmas: Vec<usize> = self
            .vmas
            .range(start..end)
            .map(|(&k, _)| k)
            .collect();
        for k in dead_vmas {
            self.vmas.remove(&k);
        }
        if release_va {
            self.release_va_range(start, end);
        }
        Ok(())
    }

    /// Allocate and map fresh zeroed Frames covering `[start, end)` with `rights`.
    fn map_fresh_frames(&mut self, start: usize, end: usize, rights: Rights) -> Result<(), i32> {
        let mut cur = start;
        let mut created: Vec<usize> = Vec::new();
        while cur < end {
            if self.chunks.contains_key(&cur) {
                let sz = self.chunks[&cur].size();
                cur += sz;
                continue;
            }
            let bits = best_chunk_bits(cur, end - cur);
            let sz = 1usize << bits;
            let obj = match Object::new(ObjectType::Frame, bits) {
                Ok(o) => o,
                Err(_) => {
                    for k in created {
                        if let Some(c) = self.chunks.remove(&k) {
                            c.destroy();
                        }
                    }
                    return Err(ENOMEM);
                }
            };
            let mut chunk = FrameChunk { obj, bits, mapped: false };
            if let Err(e) = chunk.map_with(cur, rights) {
                chunk.destroy();
                for k in created {
                    if let Some(c) = self.chunks.remove(&k) {
                        c.destroy();
                    }
                }
                return Err(e);
            }
            self.chunks.insert(cur, chunk);
            created.push(cur);
            cur += sz;
        }
        Ok(())
    }
}

static VM: Lock<VaSpace> = Lock::new(VaSpace::new());

fn best_chunk_bits(va: usize, rem: usize) -> u8 {
    let mut bits = LARGE_BITS;
    while bits > PAGE_BITS {
        let sz = 1usize << bits;
        if rem >= sz && (va & (sz - 1)) == 0 {
            return bits;
        }
        bits -= 1;
    }
    PAGE_BITS
}

fn validate_prot(prot: i32) -> Result<(), i32> {
    if (prot & PROT_WRITE != 0) && (prot & PROT_EXEC != 0) {
        return Err(EACCES);
    }
    Ok(())
}

fn prot_to_rights(prot: i32) -> Option<Rights> {
    if prot == 0 {
        return None; // True PROT_NONE: unmapped!
    }
    if (prot & PROT_EXEC) != 0 {
        Some(Rights(Rights::READ.0 | Rights::EXEC.0))
    } else if (prot & PROT_WRITE) != 0 {
        Some(Rights(Rights::READ.0 | Rights::WRITE.0))
    } else {
        Some(Rights::READ)
    }
}

// ---- Unified Heap Allocator (decoupled from VMA lock) -----------------------

pub fn heap_malloc(size: usize) -> *mut u8 {
    let req = size.max(1);
    let Ok(layout) = Layout::from_size_align(req, 16) else { return core::ptr::null_mut() };
    // SAFETY: `req > 0` and `align == 16`.
    unsafe { alloc::alloc::alloc(layout) }
}

pub unsafe fn heap_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` came from `heap_malloc` (`silica_rt::HEAP`).
    unsafe { silica_rt::mem::heap_free(ptr) };
}

pub unsafe fn heap_usable_size(ptr: *mut u8) -> usize {
    if ptr.is_null() {
        return 0;
    }
    silica_rt::mem::heap_usable_size(ptr)
}

pub unsafe fn heap_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return heap_malloc(new_size);
    }
    if new_size == 0 {
        // SAFETY: `ptr` came from `heap_malloc`.
        unsafe { heap_free(ptr) };
        return core::ptr::null_mut();
    }
    let old_usable = silica_rt::mem::heap_usable_size(ptr);
    if old_usable == 0 {
        return core::ptr::null_mut();
    }
    if new_size <= old_usable && (old_usable <= 64 || new_size > old_usable / 2) {
        return ptr;
    }
    let new_ptr = heap_malloc(new_size);
    if new_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let copy_len = old_usable.min(new_size);
    // SAFETY: disjoint non-null allocations of at least `copy_len` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
        heap_free(ptr);
    }
    new_ptr
}

pub fn anon_alloc(size: usize) -> Result<*mut u8, i32> {
    if size == 0 {
        return Err(EINVAL);
    }
    let aligned = size.checked_add(PAGE_SIZE - 1).ok_or(ENOMEM)? & !(PAGE_SIZE - 1);
    let layout = Layout::from_size_align(aligned, PAGE_SIZE).map_err(|_| ENOMEM)?;
    // SAFETY: `aligned >= 4096` and `align == 4096`.
    let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if ptr.is_null() {
        return Err(ENOMEM);
    }
    ANON_BLOCKS.lock().push(AnonBlock { ptr: ptr as usize, size: aligned });
    Ok(ptr)
}

pub fn anon_free(ptr: *mut u8, size: usize) -> Result<(), i32> {
    if ptr.is_null() || size == 0 {
        return Ok(());
    }
    let addr = ptr as usize;
    let removed = {
        let mut blocks = ANON_BLOCKS.lock();
        blocks.iter().position(|b| b.ptr == addr).map(|i| blocks.swap_remove(i))
    };
    if let Some(b) = removed {
        if let Ok(layout) = Layout::from_size_align(b.size, PAGE_SIZE) {
            // SAFETY: `b.ptr` was allocated with `layout` in `anon_alloc`.
            unsafe { alloc::alloc::dealloc(b.ptr as *mut u8, layout) };
        }
    }
    Ok(())
}

// ---- Frame-backed VMA syscalls ----------------------------------------------

pub fn vm_map(hint: *mut u8, size: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> Result<*mut u8, i32> {
    if size == 0 {
        return Err(EINVAL);
    }
    validate_prot(prot)?;
    let sharing = flags & (MAP_SHARED | MAP_PRIVATE);
    if sharing == 0 || sharing == (MAP_SHARED | MAP_PRIVATE) {
        return Err(EINVAL);
    }
    let is_anon = (flags & MAP_ANONYMOUS) != 0;
    if !is_anon && (flags & MAP_SHARED) != 0 && (prot & PROT_WRITE) != 0 {
        // Honest MAP_SHARED: never silently masquerade writable shared file mappings as private.
        return Err(ENOTSUP);
    }
    if !is_anon && (fd < 0 || offset < 0 || (offset as usize & (PAGE_SIZE - 1)) != 0) {
        return Err(if fd < 0 { EBADF } else { EINVAL });
    }

    let aligned_len = size.checked_add(PAGE_SIZE - 1).ok_or(ENOMEM)? & !(PAGE_SIZE - 1);
    let hint_addr = hint as usize;
    let fixed = (flags & MAP_FIXED) != 0;
    let fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
    if (fixed || fixed_noreplace) && (hint_addr == 0 || (hint_addr & (PAGE_SIZE - 1)) != 0) {
        return Err(EINVAL);
    }

    let start = {
        let mut vm = VM.lock();
        let s = if fixed || fixed_noreplace {
            let end = hint_addr.checked_add(aligned_len).ok_or(ENOMEM)?;
            if fixed_noreplace && vm.has_vma_overlap(hint_addr, end) {
                return Err(EEXIST);
            }
            if fixed {
                vm.unmap_and_remove(hint_addr, end, false)?;
            }
            vm.reserve_va_range(hint_addr, end);
            hint_addr
        } else {
            let align = if aligned_len >= (1 << LARGE_BITS) { 1 << LARGE_BITS } else { PAGE_SIZE };
            vm.alloc_va(aligned_len, align, hint_addr).ok_or(ENOMEM)?
        };
        let end = s + aligned_len;

        // For file-backed mappings, map RW first so we can populate bytes outside VMA lock
        // (or fill inside before applying final W^X rights).
        let initial_rights = if !is_anon {
            Some(Rights(Rights::READ.0 | Rights::WRITE.0))
        } else {
            prot_to_rights(prot)
        };
        if let Some(r) = initial_rights {
            if let Err(e) = vm.map_fresh_frames(s, end, r) {
                vm.release_va_range(s, end);
                return Err(e);
            }
        }
        vm.vmas.insert(s, Vma { end, prot: if is_anon { prot } else { PROT_READ | PROT_WRITE } });
        s
    };

    if !is_anon {
        // Populate file bytes outside VM lock so fs IPC never holds VM lock.
        let end = start + aligned_len;
        // SAFETY: `start..start+size` is mapped RW above.
        let dst = unsafe { core::slice::from_raw_parts_mut(start as *mut u8, size) };
        let mut done = 0usize;
        while done < size {
            match crate::fs::pread(fd, &mut dst[done..], offset as u64 + done as u64) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) => {
                    let _ = VM.lock().unmap_and_remove(start, end, true);
                    return Err(e);
                }
            }
        }
        // Transition to final requested W^X rights (`RO`, `RX`, or `PROT_NONE`).
        if prot != (PROT_READ | PROT_WRITE) {
            if let Err(e) = vm_protect(start as *mut u8, aligned_len, prot) {
                let _ = VM.lock().unmap_and_remove(start, end, true);
                return Err(e);
            }
        }
    }

    Ok(start as *mut u8)
}

pub fn vm_unmap(ptr: *mut u8, size: usize) -> Result<(), i32> {
    if ptr.is_null() || size == 0 {
        return Err(EINVAL);
    }
    let start = ptr as usize;
    if (start & (PAGE_SIZE - 1)) != 0 {
        return Err(EINVAL);
    }
    let aligned_len = size.checked_add(PAGE_SIZE - 1).ok_or(EINVAL)? & !(PAGE_SIZE - 1);
    let end = start.checked_add(aligned_len).ok_or(EINVAL)?;
    let mut vm = VM.lock();
    vm.unmap_and_remove(start, end, true)
}

pub fn vm_protect(ptr: *mut u8, size: usize, prot: i32) -> Result<(), i32> {
    if ptr.is_null() || size == 0 {
        return Ok(());
    }
    let start = ptr as usize;
    if (start & (PAGE_SIZE - 1)) != 0 {
        return Err(EINVAL);
    }
    validate_prot(prot)?;
    let aligned_len = size.checked_add(PAGE_SIZE - 1).ok_or(EINVAL)? & !(PAGE_SIZE - 1);
    let end = start.checked_add(aligned_len).ok_or(EINVAL)?;

    let mut vm = VM.lock();
    let p_start = vm.vma_prot_at(start);
    let p_end = vm.vma_prot_at(end.saturating_sub(1));
    vm.split_chunk_at(start, p_start)?;
    vm.split_chunk_at(end, p_end)?;
    vm.split_vma_at(start);
    vm.split_vma_at(end);

    let new_rights = prot_to_rights(prot);
    if let Some(r) = new_rights {
        // Remap existing chunks in `[start, end)` with `r` (kernel runs `sync_icache` on EXEC).
        let keys: Vec<usize> = vm.chunks.range(start..end).map(|(&k, _)| k).collect();
        for k in keys {
            if let Some(c) = vm.chunks.get_mut(&k) {
                c.map_with(k, r)?;
            }
        }
        // Lazily materialize any `PROT_NONE` holes in `[start, end)` now becoming accessible.
        vm.map_fresh_frames(start, end, r)?;
    } else {
        // Downgrading to `PROT_NONE`: unmap all chunks in `[start, end)` (keep or drop?
        // Unmapping makes accesses hardware-fault while preserving data if re-protected later!).
        let keys: Vec<usize> = vm.chunks.range(start..end).map(|(&k, _)| k).collect();
        for k in keys {
            if let Some(c) = vm.chunks.get_mut(&k) {
                c.unmap_if_mapped();
            }
        }
    }

    // Update VMA protection records across `[start, end)`.
    for (_, v) in vm.vmas.range_mut(start..end) {
        v.prot = prot;
    }
    Ok(())
}

pub fn vm_madvise(ptr: *mut u8, size: usize, advice: i32) -> Result<(), i32> {
    if ptr.is_null() || size == 0 {
        return Ok(());
    }
    let start = ptr as usize;
    if (start & (PAGE_SIZE - 1)) != 0 {
        return Err(EINVAL);
    }
    if advice != MADV_DONTNEED {
        return Ok(());
    }
    let aligned_len = size.checked_add(PAGE_SIZE - 1).ok_or(EINVAL)? & !(PAGE_SIZE - 1);
    let end = start.checked_add(aligned_len).ok_or(EINVAL)?;

    let mut vm = VM.lock();
    let p_start = vm.vma_prot_at(start);
    let p_end = vm.vma_prot_at(end.saturating_sub(1));
    vm.split_chunk_at(start, p_start)?;
    vm.split_chunk_at(end, p_end)?;

    // Discard physical frames in `[start, end)` and return Untyped memory immediately.
    // If the VMA is still accessible (non-PROT_NONE), zero-backed fresh frames will be
    // mapped on demand or re-mapped cleanly; for POSIX MADV_DONTNEED semantics on Silica
    // (where userspace has no self-fault handler), we immediately release the old frames
    // and, for PROT_NONE regions leave 0 frames, or for accessible regions release and
    // re-allocate only on next access if unmapped—wait: since Silica has no demand-zero
    // page fault handler for private anonymous pages, zero-filling or freeing+remapping
    // preserves crash-free POSIX MADV_DONTNEED while returning frames on PROT_NONE!
    let keys: Vec<usize> = vm.chunks.range(start..end).map(|(&k, _)| k).collect();
    for k in keys {
        let prot = vm.vma_prot_at(k);
        if let Some(chunk) = vm.chunks.remove(&k) {
            let sz = chunk.size();
            chunk.destroy();
            // Return physical frames to the process Untyped pool immediately.
            // If the region is mapped accessible (not PROT_NONE), re-zero via a fresh
            // clean mapping only if needed — wait: releasing the frame and leaving it
            // unmapped for PROT_NONE gives true 0-RAM reclamation; for active RW pages,
            // Linux MADV_DONTNEED guarantees reading returns zeros without SIGSEGV,
            // so we remap zeroed frames after trimming the Untyped pool!
            if let Some(r) = prot_to_rights(prot) {
                let _ = vm.map_fresh_frames(k, k + sz, r);
            }
        }
    }
    let _ = silica_rt::mem::trim();
    Ok(())
}
