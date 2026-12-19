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

use crate::sync::Lock;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::alloc::Layout;
use libc::*;
use silica_rt::mem::Object;
use silica_rt::sys::{self, ObjectType, Rights};

const PAGE_BITS: u8 = 12;
const PAGE_SIZE: usize = 1 << PAGE_BITS;
const LARGE_BITS: u8 = sys::LARGE_BITS; // 21 (2 MiB)

/// Dedicated 48 TiB VA arena for `mmap` (disjoint from `silica_rt::mem` 64..512 GiB,
/// `PEER` 512 GiB..1 TiB, PIE `0x5500..0x5600`, and `rtld` `0x7E00..0x7EE0`).
const VA_BASE: usize = 0x0000_2000_0000_0000;
const VA_END: usize = 0x0000_5000_0000_0000;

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
        silica_rt::mem::map_growing(self.obj.cap(), va, rights).map_err(|e| match e {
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
    aslr_base: usize,
    free: BTreeMap<usize, usize>,        // start -> len
    vmas: BTreeMap<usize, Vma>,          // start -> Vma
    chunks: BTreeMap<usize, FrameChunk>, // chunk_va -> FrameChunk
}

impl VaSpace {
    const fn new() -> Self {
        Self {
            initialized: false,
            aslr_base: VA_BASE,
            free: BTreeMap::new(),
            vmas: BTreeMap::new(),
            chunks: BTreeMap::new(),
        }
    }

    fn ensure_init(&mut self) {
        if !self.initialized {
            self.free.insert(VA_BASE, VA_END - VA_BASE);
            // Randomize initial VA cursor across the lower half of the 48 TiB arena
            // (2 MiB aligned) so both `mmap` and `ld-silica.so` DSOs have real ASLR.
            let mut rnd = [0u8; 8];
            silica_rt::random::fill(&mut rnd);
            let span_2m = (VA_END - VA_BASE) / (2 * (1usize << LARGE_BITS));
            let offset_2m = (u64::from_le_bytes(rnd) as usize) % span_2m.max(1);
            self.aslr_base = VA_BASE + (offset_2m << LARGE_BITS);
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
        // First-fit aligned search starting at `aslr_base` (wrapping to `VA_BASE`),
        // recycling freed VA space immediately at the randomized process base.
        let find_from = |min_addr: usize| -> Option<(usize, usize, usize, usize)> {
            for (&f_start, &f_len) in &self.free {
                let f_end = f_start + f_len;
                if f_end <= min_addr {
                    continue;
                }
                let base = f_start.max(min_addr);
                let aligned = base.checked_add(align - 1)? & !(align - 1);
                let Some(end) = aligned.checked_add(len) else {
                    continue;
                };
                if end <= f_end {
                    return Some((f_start, f_len, aligned, end));
                }
            }
            None
        };
        let (f_start, f_len, aligned, end) =
            find_from(self.aslr_base).or_else(|| find_from(VA_BASE))?;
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
    ///
    /// The pieces are new frames that are given the old frame's contents
    /// through a scratch range of addresses; the old frame goes only once
    /// every piece is where it was. Running out of memory (for a frame, or
    /// for a page table) on the way leaves the old chunk where it was, with
    /// what it holds, mapped as it was or, if even that cannot be had back,
    /// kept unmapped: never refilled.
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

        // The pieces: naturally aligned frames covering `[c_start, va)` and `[va, c_end)`.
        let mut pieces: Vec<(usize, FrameChunk)> = Vec::new();
        for (seg_start, seg_end) in [(c_start, va), (va, c_end)] {
            let mut cur = seg_start;
            while cur < seg_end {
                let bits = best_chunk_bits(cur, seg_end - cur);
                let Ok(obj) = Object::new(ObjectType::Frame, bits) else {
                    destroy_pieces(pieces);
                    return Err(ENOMEM);
                };
                pieces.push((
                    cur,
                    FrameChunk {
                        obj,
                        bits,
                        mapped: false,
                    },
                ));
                cur += 1usize << bits;
            }
        }

        // Scratch addresses aligned as the old frame is: the pieces at the
        // same offsets in the first half, the old frame in the second when it
        // is not mapped where it is.
        let Some(scratch) = self.alloc_va(2 * c_len, c_len, 0) else {
            destroy_pieces(pieces);
            return Err(ENOMEM);
        };
        let copied = self.copy_into_pieces(c_start, scratch, &mut pieces);
        self.release_va_range(scratch, scratch + 2 * c_len);
        if let Err(e) = copied {
            destroy_pieces(pieces);
            return Err(e);
        }

        // The old frame makes way for the pieces.
        let rights = prot_to_rights(prot);
        let mut old = self.chunks.remove(&c_start).unwrap();
        let was_mapped = old.mapped;
        old.unmap_if_mapped();
        if let Some(r) = rights {
            for i in 0..pieces.len() {
                let (at, ref mut piece) = pieces[i];
                if let Err(e) = piece.map_with(at, r) {
                    destroy_pieces(pieces);
                    if was_mapped {
                        // The page tables the pieces had are free again.
                        let _ = old.map_with(c_start, r);
                    }
                    self.chunks.insert(c_start, old);
                    return Err(e);
                }
            }
        }
        for (at, piece) in pieces {
            self.chunks.insert(at, piece);
        }
        old.destroy();
        Ok(())
    }

    /// Copy what the chunk at `c_start` holds into `pieces` (its split, not
    /// mapped), mapping them at the same offsets from `scratch` and, if the
    /// chunk is not mapped, the chunk itself at `scratch` plus its size.
    /// Leaves everything unmapped again but the chunk, as it was.
    fn copy_into_pieces(
        &mut self,
        c_start: usize,
        scratch: usize,
        pieces: &mut [(usize, FrameChunk)],
    ) -> Result<(), i32> {
        let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
        let chunk = &self.chunks[&c_start];
        let c_len = chunk.size();
        let src = if chunk.mapped {
            // If any sub-page of this mapped chunk was downgraded to `PROT_NONE`
            // via atomic `Syscall::Protect`, restore `READ` temporarily while
            // copying bytes into the split pieces.
            let _ = unsafe { silica_rt::mem::protect_growing(c_start, c_len, Rights::READ) };
            c_start
        } else {
            let at = scratch + c_len;
            // SAFETY: the chunk is not mapped anywhere; this maps it at
            // scratch addresses only this function uses.
            silica_rt::mem::map_growing(chunk.obj.cap(), at, Rights::READ).map_err(
                |e| match e {
                    sys::Error::NoMemory => ENOMEM,
                    _ => EINVAL,
                },
            )?;
            at
        };
        let mut result = Ok(());
        for (at, piece) in pieces.iter_mut() {
            let off = *at - c_start;
            if let Err(e) = piece.map_with(scratch + off, rw) {
                result = Err(e);
                break;
            }
            // SAFETY: the chunk is mapped readable at `src` for `c_len`
            // bytes and the piece writable at `scratch + off` for its size,
            // which ends within `c_len`; the two ranges do not overlap.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (src + off) as *const u8,
                    (scratch + off) as *mut u8,
                    piece.size(),
                );
            }
            piece.unmap_if_mapped();
        }
        if src != c_start {
            // SAFETY: only this function used the scratch mapping.
            let _ = unsafe { sys::unmap(self.chunks[&c_start].obj.cap()) };
        }
        result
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

        let dead_chunks: Vec<usize> = self.chunks.range(start..end).map(|(&k, _)| k).collect();
        for k in dead_chunks {
            if let Some(chunk) = self.chunks.remove(&k) {
                chunk.destroy();
            }
        }
        let dead_vmas: Vec<usize> = self.vmas.range(start..end).map(|(&k, _)| k).collect();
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
        let there: usize = self.chunks.range(start..end).map(|(_, c)| c.size()).sum();
        if (end - start).saturating_sub(there) as u64 > silica_rt::mem::available() {
            return Err(ENOMEM);
        }
        let mut cur = start;
        let mut created: Vec<usize> = Vec::new();
        // The largest frame there is memory for, unbroken: smaller ones serve
        // where the program's free memory is in pieces.
        let mut most = LARGE_BITS;
        while cur < end {
            if self.chunks.contains_key(&cur) {
                let sz = self.chunks[&cur].size();
                cur += sz;
                continue;
            }
            let bits = best_chunk_bits(cur, end - cur).min(most);
            let sz = 1usize << bits;
            let obj = match Object::new(ObjectType::Frame, bits) {
                Ok(o) => o,
                Err(_) if bits > PAGE_BITS => {
                    most = bits - 1;
                    continue;
                }
                Err(_) => {
                    for k in created {
                        if let Some(c) = self.chunks.remove(&k) {
                            c.destroy();
                        }
                    }
                    return Err(ENOMEM);
                }
            };
            let mut chunk = FrameChunk {
                obj,
                bits,
                mapped: false,
            };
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

/// Give back the frames of a split that did not happen.
fn destroy_pieces(pieces: Vec<(usize, FrameChunk)>) {
    for (_, piece) in pieces {
        piece.destroy();
    }
}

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
    let Ok(layout) = Layout::from_size_align(req, 16) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `req > 0` and `align == 16`.
    unsafe { alloc::alloc::alloc(layout) }
}

pub fn heap_malloc_aligned(size: usize, align: usize) -> *mut u8 {
    if !align.is_power_of_two() {
        return core::ptr::null_mut();
    }
    let req = size.max(1);
    let eff_align = align.max(16);
    let Ok(layout) = Layout::from_size_align(req, eff_align) else {
        return core::ptr::null_mut();
    };
    // SAFETY: `req > 0` and `eff_align` is a valid power of two.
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
    Ok(ptr)
}

pub fn anon_free(ptr: *mut u8, size: usize) -> Result<(), i32> {
    if ptr.is_null() || size == 0 {
        return Ok(());
    }
    // SAFETY: `ptr` was allocated from `silica_rt::HEAP` in `anon_alloc`; `heap_free`
    // frees unsized allocations in O(1) without an auxiliary metadata list.
    unsafe { silica_rt::mem::heap_free(ptr) };
    Ok(())
}

// ---- Frame-backed VMA syscalls ----------------------------------------------

pub fn vm_map(
    hint: *mut u8,
    size: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
) -> Result<*mut u8, i32> {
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
    if fixed || fixed_noreplace {
        let end = hint_addr.checked_add(aligned_len).ok_or(ENOMEM)?;
        if hint_addr < VA_BASE || end > VA_END {
            return Err(EINVAL);
        }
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
            let align = if aligned_len >= (1 << LARGE_BITS) {
                1 << LARGE_BITS
            } else {
                PAGE_SIZE
            };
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
        vm.vmas.insert(
            s,
            Vma {
                end,
                prot: if is_anon {
                    prot
                } else {
                    PROT_READ | PROT_WRITE
                },
            },
        );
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
    if start < VA_BASE || end > VA_END {
        return Err(EINVAL);
    }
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
    if start < VA_BASE || end > VA_END {
        return Err(ENOMEM);
    }

    let mut vm = VM.lock();
    vm.split_vma_at(start);
    vm.split_vma_at(end);

    let target_rights = prot_to_rights(prot).unwrap_or(Rights::NONE);

    // Collect every existing chunk overlapping `[start, end)` without splitting
    // or copying any frames: `Syscall::Protect` updates PTEs atomically in place
    // (and splits 2 MiB leaf PTEs inside the kernel with zero unmapped window).
    let mut covered: Vec<(usize, usize, bool)> = Vec::new();
    if let Some((&prev_k, prev_c)) = vm.chunks.range(..start).next_back() {
        let prev_end = prev_k + prev_c.size();
        if prev_end > start {
            covered.push((start, prev_end.min(end), prev_c.mapped));
        }
    }
    for (&k, c) in vm.chunks.range(start..end) {
        let seg_e = (k + c.size()).min(end);
        covered.push((k, seg_e, c.mapped));
    }

    // Apply atomic `Syscall::Protect` to every mapped sub-range and materialize
    // fresh frames only for unbacked lazy `PROT_NONE` holes becoming accessible.
    let mut cursor = start;
    for (seg_s, seg_e, mapped) in covered {
        if cursor < seg_s && target_rights != Rights::NONE {
            vm.map_fresh_frames(cursor, seg_s, target_rights)?;
        }
        if mapped {
            // SAFETY: `[seg_s, seg_e)` is backed by mapped user frames in this
            // process's `VaSpace`; `protect_growing` enforces W^X atomically.
            unsafe { silica_rt::mem::protect_growing(seg_s, seg_e - seg_s, target_rights) }
                .map_err(|e| match e {
                    sys::Error::NoMemory => ENOMEM,
                    sys::Error::NoRights => EACCES,
                    _ => EINVAL,
                })?;
        } else if target_rights != Rights::NONE {
            // Legacy unmapped chunk: split boundaries only if partially covered,
            // then map with `target_rights`.
            let p_s = vm.vma_prot_at(seg_s);
            let p_e = vm.vma_prot_at(seg_e.saturating_sub(1));
            vm.split_chunk_at(seg_s, p_s)?;
            vm.split_chunk_at(seg_e, p_e)?;
            let keys: Vec<usize> = vm.chunks.range(seg_s..seg_e).map(|(&k, _)| k).collect();
            for k in keys {
                if let Some(c) = vm.chunks.get_mut(&k) {
                    c.map_with(k, target_rights)?;
                }
            }
        }
        cursor = seg_e;
    }
    if cursor < end && target_rights != Rights::NONE {
        vm.map_fresh_frames(cursor, end, target_rights)?;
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
        return Err(EINVAL);
    }
    let aligned_len = size.checked_add(PAGE_SIZE - 1).ok_or(EINVAL)? & !(PAGE_SIZE - 1);
    let end = start.checked_add(aligned_len).ok_or(EINVAL)?;
    if start < VA_BASE || end > VA_END {
        return Err(ENOMEM);
    }

    let mut vm = VM.lock();
    let p_start = vm.vma_prot_at(start);
    let p_end = vm.vma_prot_at(end.saturating_sub(1));
    vm.split_chunk_at(start, p_start)?;
    vm.split_chunk_at(end, p_end)?;

    // The frames go back to the program's memory at once. What may be read
    // gets new ones in their place, which are zeros; `PROT_NONE` gets none.
    let keys: Vec<usize> = vm.chunks.range(start..end).map(|(&k, _)| k).collect();
    for k in keys {
        let prot = vm.vma_prot_at(k);
        if let Some(chunk) = vm.chunks.remove(&k) {
            let size = chunk.size();
            chunk.destroy();
            if let Some(r) = prot_to_rights(prot) {
                vm.map_fresh_frames(k, k + size, r)?;
            }
        }
    }
    let _ = silica_rt::mem::trim_leases();
    Ok(())
}

/// Fixed app grant slot for `silica.system.Pressure` (`sessiond` `SLOT_PRESSURE = 21`).
const APP_SLOT_PRESSURE: u64 = silica_rt::slots::FIRST_GRANT + 21;
const MAX_LEASES: usize = 16;

static PRESSURE_CAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LEASE_NOTE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LEASE_TABLE: Lock<[(u64, u64); MAX_LEASES]> = Lock::new([(0, 0); MAX_LEASES]);

/// Initialize runtime elastic `MemoryLease` hooks when launched as an app with
/// a granted `silica.system.Pressure` capability.
pub fn init_leases() {
    if silica_rt::option("app_id").is_none() {
        return;
    }
    if matches!(
        sys::inspect_slot(silica_rt::slots::SPACE, APP_SLOT_PRESSURE),
        Ok(Some(s)) if s.ty == ObjectType::Endpoint
    ) {
        if let Ok(note) = Object::new(ObjectType::Notification, 0) {
            LEASE_NOTE.store(note.cap().0, core::sync::atomic::Ordering::Release);
            core::mem::forget(note);
            PRESSURE_CAP.store(APP_SLOT_PRESSURE, core::sync::atomic::Ordering::Release);
            silica_rt::mem::set_lease_hooks(Some(lease_acquire), Some(lease_release));
        }
    }
}

fn lease_acquire(bits: u8) -> Option<(sys::Cap, u8)> {
    let ep = PRESSURE_CAP.load(core::sync::atomic::Ordering::Acquire);
    let note = LEASE_NOTE.load(core::sync::atomic::Ordering::Acquire);
    if ep == 0 || note == 0 {
        return None;
    }
    let note_cap = silica_rt::ipc::Handle::mint(sys::Cap(note), sys::Rights::WRITE, 0);
    let mut client = silica_protocols::system::pressure::Client::<
        silica_rt::ipc::Channel,
        silica_rt::ipc::Handle,
    >::from(silica_rt::ipc::Channel::new(sys::Cap(ep)));
    let rep = client.acquire_lease(bits, note_cap).ok()?;
    let ut_cap = rep.untyped.into_cap();
    let mut tbl = LEASE_TABLE.lock();
    for entry in tbl.iter_mut() {
        if entry.0 == 0 {
            *entry = (ut_cap.0, rep.lease_id);
            break;
        }
    }
    Some((ut_cap, bits))
}

fn lease_release(ut: sys::Cap, _bits: u8) {
    let lease_id = {
        let mut tbl = LEASE_TABLE.lock();
        let mut found = 0u64;
        for entry in tbl.iter_mut() {
            if entry.0 == ut.0 {
                found = entry.1;
                *entry = (0, 0);
                break;
            }
        }
        found
    };
    let _ = unsafe { sys::cap_revoke(ut) };
    let _ = unsafe { sys::cap_delete(ut) };
    silica_rt::ipc::release_slot(ut.0);
    if lease_id != 0 {
        let ep = PRESSURE_CAP.load(core::sync::atomic::Ordering::Acquire);
        if ep != 0 {
            let mut client = silica_protocols::system::pressure::Client::<
                silica_rt::ipc::Channel,
                silica_rt::ipc::Handle,
            >::from(silica_rt::ipc::Channel::new(sys::Cap(ep)));
            let _ = client.release_lease(lease_id);
        }
    }
}
