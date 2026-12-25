use crate::fs::Mapped;
use crate::sync::Lock;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::alloc::Layout;
use libc::*;
use silica_rt::ipc::Handle;
use silica_rt::mem::{Object, heap};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, Rights};

const PAGE_BITS: u8 = 12;
const PAGE_SIZE: usize = 1 << PAGE_BITS;
const LARGE_BITS: u8 = sys::LARGE_BITS;

const VA_BASE: usize = 0x0000_2000_0000_0000;
const VA_END: usize = 0x0000_5000_0000_0000;

const WINDOWS_FROM: usize = 256 << 10;

enum Backing {
    Own(Object),
    Window(Window),
}

struct Window {
    frame: Handle,
    file: Arc<Mapped>,
    offset: u64,
    then_own: bool,
    shared: bool,
}

struct FrameChunk {
    backing: Backing,
    bits: u8,
    mapped: bool,
}

impl FrameChunk {
    fn own(obj: Object, bits: u8) -> FrameChunk {
        FrameChunk {
            backing: Backing::Own(obj),
            bits,
            mapped: false,
        }
    }

    fn cap(&self) -> Cap {
        match &self.backing {
            Backing::Own(obj) => obj.cap(),
            Backing::Window(window) => window.frame.cap(),
        }
    }

    fn is_window(&self) -> bool {
        matches!(self.backing, Backing::Window(..))
    }

    fn size(&self) -> usize {
        1usize << self.bits
    }

    fn unmap_if_mapped(&mut self) {
        if self.mapped {
            let _ = unsafe { sys::unmap(self.cap()) };
            self.mapped = false;
        }
    }

    fn map_with(&mut self, va: usize, rights: Rights) -> Result<(), i32> {
        self.unmap_if_mapped();
        silica_rt::mem::map_growing(self.cap(), va, rights).map_err(|e| match e {
            sys::Error::NoMemory => ENOMEM,
            sys::Error::NoRights => EACCES,
            _ => EINVAL,
        })?;
        self.mapped = true;
        Ok(())
    }

    fn destroy(mut self) {
        match self.backing {
            Backing::Own(_) => self.unmap_if_mapped(),
            Backing::Window(..) => return,
        }
        let Backing::Own(obj) = self.backing else {
            return;
        };
        unsafe { obj.destroy() };
    }
}

struct Vma {
    end: usize,
    prot: i32,
    only_reads: bool,
}

struct VaSpace {
    initialized: bool,
    aslr_base: usize,
    free: BTreeMap<usize, usize>,
    vmas: BTreeMap<usize, Vma>,
    chunks: BTreeMap<usize, FrameChunk>,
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
        if let Some((&prev_s, &prev_len)) = self.free.range(..=s).next_back() {
            if prev_s + prev_len >= s {
                s = prev_s;
                e = e.max(prev_s + prev_len);
                self.free.remove(&prev_s);
            }
        }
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

    fn split_chunk_at(&mut self, va: usize, prot: i32) -> Result<(), i32> {
        if let Some((&at, c)) = self.chunks.range(..va).next_back()
            && c.is_window()
            && at + c.size() > va
        {
            self.own_window(at)?;
        }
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

        let mut pieces: Vec<(usize, FrameChunk)> = Vec::new();
        for (seg_start, seg_end) in [(c_start, va), (va, c_end)] {
            let mut cur = seg_start;
            while cur < seg_end {
                let bits = best_chunk_bits(cur, seg_end - cur);
                let Ok(obj) = Object::frame(bits) else {
                    destroy_pieces(pieces);
                    return Err(ENOMEM);
                };
                pieces.push((cur, FrameChunk::own(obj, bits)));
                cur += 1usize << bits;
            }
        }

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
            let _ = unsafe { silica_rt::mem::protect_growing(c_start, c_len, Rights::READ) };
            c_start
        } else {
            let at = scratch + c_len;
            silica_rt::mem::map_growing(chunk.cap(), at, Rights::READ).map_err(|e| match e {
                sys::Error::NoMemory => ENOMEM,
                _ => EINVAL,
            })?;
            at
        };
        let mut result = Ok(());
        for (at, piece) in pieces.iter_mut() {
            let off = *at - c_start;
            if let Err(e) = piece.map_with(scratch + off, rw) {
                result = Err(e);
                break;
            }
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
            let _ = unsafe { sys::unmap(self.chunks[&c_start].cap()) };
        }
        result
    }

    fn own_window(&mut self, at: usize) -> Result<(), i32> {
        let Some(FrameChunk {
            backing: Backing::Window(Window { file, offset, .. }),
            bits,
            ..
        }) = self.chunks.get(&at)
        else {
            return Ok(());
        };
        let (file, offset, end) = (file.clone(), *offset, at + (1 << bits));
        let mut pieces: Vec<(usize, FrameChunk)> = Vec::new();
        let (mut cur, mut most) = (at, LARGE_BITS);
        while cur < end {
            let bits = best_chunk_bits(cur, end - cur).min(most);
            let piece = match Object::frame(bits) {
                Ok(obj) => FrameChunk::own(obj, bits),
                Err(_) if bits > PAGE_BITS => {
                    most = bits - 1;
                    continue;
                }
                Err(_) => {
                    destroy_pieces(pieces);
                    return Err(ENOMEM);
                }
            };
            let filled = file.fill(piece.cap(), offset + (cur - at) as u64, 1 << bits);
            pieces.push((cur, piece));
            if let Err(e) = filled {
                destroy_pieces(pieces);
                return Err(e);
            }
            cur += 1 << bits;
        }
        if let Some(FrameChunk {
            backing: Backing::Window(window),
            ..
        }) = self.chunks.get_mut(&at)
        {
            window.frame = Handle::mint(Cap(0), Rights::NONE, 0);
        }
        for i in 0..pieces.len() {
            let (at, ref mut piece) = pieces[i];
            if let Err(e) = piece.map_with(at, Rights::READ) {
                destroy_pieces(pieces);
                return Err(e);
            }
        }
        self.chunks.remove(&at);
        self.chunks.extend(pieces);
        self.close_again(at, end)
    }

    fn close_again(&mut self, at: usize, end: usize) -> Result<(), i32> {
        let closed: Vec<(usize, usize)> = self
            .vmas
            .range(..end)
            .rev()
            .take_while(|(_, v)| v.end > at)
            .filter(|(_, v)| v.prot == PROT_NONE)
            .map(|(&start, v)| (start.max(at), v.end.min(end)))
            .collect();
        for (start, end) in closed {
            unsafe { silica_rt::mem::protect_growing(start, end - start, Rights::NONE) }
                .map_err(|_| ENOMEM)?;
        }
        Ok(())
    }

    fn window_again(&mut self, at: usize) -> Result<(), i32> {
        let Some(FrameChunk {
            backing: Backing::Window(window),
            bits,
            ..
        }) = self.chunks.get_mut(&at)
        else {
            return Err(EINVAL);
        };
        if let Some((frame, size)) = window.file.window(window.offset, at, 1 << *bits)? {
            if size != *bits {
                return Err(EINVAL);
            }
            window.frame = frame;
            window.then_own = !window.shared;
            let end = at + (1 << size);
            return self.close_again(at, end);
        }
        Ok(())
    }

    fn windows(&self, start: usize, end: usize) -> Vec<usize> {
        let first = self
            .chunks
            .range(..start)
            .next_back()
            .filter(|(at, c)| *at + c.size() > start);
        first
            .into_iter()
            .chain(self.chunks.range(start..end))
            .filter(|(_, c)| c.is_window())
            .map(|(&at, _)| at)
            .collect()
    }

    fn window_gone(&self, at: usize) -> bool {
        !matches!(
            sys::inspect_slot(slots::SPACE, self.chunks[&at].cap().0),
            Ok(Some(_))
        )
    }

    fn window_at(&self, at: usize) -> Option<usize> {
        let (&start, c) = self.chunks.range(..=at).next_back()?;
        (c.is_window() && start + c.size() > at && self.vma_prot_at(at) & PROT_READ != 0)
            .then_some(start)
    }

    fn split_vma_at(&mut self, va: usize) {
        if let Some((&v_start, v)) = self.vmas.range(..va).next_back() {
            if v.end > va {
                let end = v.end;
                let (prot, only_reads) = (v.prot, v.only_reads);
                self.vmas.get_mut(&v_start).unwrap().end = va;
                let rest = Vma {
                    end,
                    prot,
                    only_reads,
                };
                self.vmas.insert(va, rest);
            }
        }
    }

    fn only_reads(&self, start: usize, end: usize) -> bool {
        let before = self.vmas.range(..start).next_back();
        before.is_some_and(|(_, v)| v.end > start && v.only_reads)
            || self.vmas.range(start..end).any(|(_, v)| v.only_reads)
    }

    fn vma_prot_at(&self, va: usize) -> i32 {
        if let Some((_, v)) = self.vmas.range(..=va).next_back() {
            if v.end > va {
                return v.prot;
            }
        }
        0
    }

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

    fn map_fresh_frames(&mut self, start: usize, end: usize, rights: Rights) -> Result<(), i32> {
        let there: usize = self.chunks.range(start..end).map(|(_, c)| c.size()).sum();
        if (end - start).saturating_sub(there) as u64 > silica_rt::mem::obtainable() {
            return Err(ENOMEM);
        }
        let mut cur = start;
        let mut created: Vec<usize> = Vec::new();
        let mut most = LARGE_BITS;
        while cur < end {
            if self.chunks.contains_key(&cur) {
                let sz = self.chunks[&cur].size();
                cur += sz;
                continue;
            }
            let bits = best_chunk_bits(cur, end - cur).min(most);
            let sz = 1usize << bits;
            let obj = match Object::frame(bits) {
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
            let mut chunk = FrameChunk::own(obj, bits);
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

pub fn is_window(address: usize) -> bool {
    VM.lock().window_at(address).is_some()
}

pub fn bring_in(address: usize, access: u64) -> bool {
    if access & (sys::FAULT_PRESENT | sys::FAULT_WRITE | sys::FAULT_FETCH) != 0 {
        return false;
    }
    let mut vm = VM.lock();
    let Some(at) = vm.window_at(address) else {
        let there = vm.chunks.range(..=address).next_back();
        return there.is_some_and(|(start, c)| {
            start + c.size() > address && c.mapped && vm.vma_prot_at(address) & PROT_READ != 0
        });
    };
    if !vm.window_gone(at) {
        return true;
    }
    let own = matches!(&vm.chunks[&at].backing, Backing::Window(w) if w.then_own);
    if own && vm.own_window(at).is_ok() {
        return true;
    }
    vm.window_again(at).is_ok() || (!own && vm.own_window(at).is_ok())
}

fn map_windows(file: &Arc<Mapped>, shared: bool, offset: u64, start: usize, end: usize) -> usize {
    let mut at = start;
    while at < end {
        let from = offset + (at - start) as u64;
        let (frame, bits) = match file.window(from, at, end - at) {
            Ok(Some(window)) => window,
            Ok(None) => continue,
            Err(_) => break,
        };
        let window = Window {
            frame,
            file: file.clone(),
            offset: from,
            then_own: false,
            shared,
        };
        VM.lock().chunks.insert(
            at,
            FrameChunk {
                backing: Backing::Window(window),
                bits,
                mapped: true,
            },
        );
        at += 1 << bits;
    }
    at
}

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
        return None;
    }
    if (prot & PROT_EXEC) != 0 {
        Some(Rights(Rights::READ.0 | Rights::EXEC.0))
    } else if (prot & PROT_WRITE) != 0 {
        Some(Rights(Rights::READ.0 | Rights::WRITE.0))
    } else {
        Some(Rights::READ)
    }
}

fn c_layout(size: usize) -> Option<Layout> {
    Layout::from_size_align(size.max(1), 16).ok()
}

pub fn heap_malloc(size: usize) -> *mut u8 {
    c_layout(size).map_or(core::ptr::null_mut(), |layout| {
        crate::threads::with_cache(|cache| heap::alloc(cache, layout))
    })
}

pub fn heap_malloc_zeroed(size: usize) -> *mut u8 {
    c_layout(size).map_or(core::ptr::null_mut(), |layout| {
        crate::threads::with_cache(|cache| heap::alloc_zeroed(cache, layout))
    })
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
    crate::threads::with_cache(|cache| heap::alloc(cache, layout))
}

pub unsafe fn heap_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    crate::threads::with_cache(|cache| unsafe { heap::free(cache, ptr) });
}

pub unsafe fn heap_usable_size(ptr: *mut u8) -> usize {
    if ptr.is_null() {
        return 0;
    }
    heap::usable_size(ptr)
}

pub unsafe fn heap_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return heap_malloc(new_size);
    }
    if new_size == 0 {
        unsafe { heap_free(ptr) };
        return core::ptr::null_mut();
    }
    c_layout(new_size).map_or(core::ptr::null_mut(), |layout| {
        crate::threads::with_cache(|cache| unsafe { heap::realloc(cache, ptr, layout) })
    })
}

pub fn anon_alloc(size: usize) -> Result<*mut u8, i32> {
    if size == 0 {
        return Err(EINVAL);
    }
    let aligned = size.checked_add(PAGE_SIZE - 1).ok_or(ENOMEM)? & !(PAGE_SIZE - 1);
    let layout = Layout::from_size_align(aligned, PAGE_SIZE).map_err(|_| ENOMEM)?;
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
    unsafe { heap_free(ptr) };
    Ok(())
}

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

    let file = (!is_anon && prot == PROT_READ && aligned_len >= WINDOWS_FROM)
        .then(|| crate::fs::mapped(fd))
        .flatten()
        .filter(|_| crate::faults::page().is_ok())
        .map(Arc::new);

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
            } else if file.is_some() {
                1 << aligned_len.ilog2()
            } else {
                PAGE_SIZE
            };
            vm.alloc_va(aligned_len, align, hint_addr).ok_or(ENOMEM)?
        };
        let end = s + aligned_len;

        let initial_rights = if !is_anon {
            Some(Rights(Rights::READ.0 | Rights::WRITE.0))
        } else {
            prot_to_rights(prot)
        };
        if let Some(r) = initial_rights.filter(|_| file.is_none()) {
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
                only_reads: false,
            },
        );
        s
    };

    if !is_anon {
        let end = start + aligned_len;
        let mut done = 0usize;
        if let Some(file) = &file {
            let rest = map_windows(file, flags & MAP_SHARED != 0, offset as u64, start, end);
            done = (rest - start).min(size);
            let rw = Rights(Rights::READ.0 | Rights::WRITE.0);
            let mut vm = VM.lock();
            if let Err(e) = vm.map_fresh_frames(rest, end, rw) {
                let _ = vm.unmap_and_remove(start, end, true);
                return Err(e);
            }
        }
        let dst = unsafe { core::slice::from_raw_parts_mut(start as *mut u8, size) };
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
        if prot != (PROT_READ | PROT_WRITE) {
            if let Err(e) = vm_protect(start as *mut u8, aligned_len, prot) {
                let _ = VM.lock().unmap_and_remove(start, end, true);
                return Err(e);
            }
        }
    }

    if !is_anon && flags & MAP_SHARED != 0 {
        if let Some(v) = VM.lock().vmas.get_mut(&start) {
            v.only_reads = true;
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
    if prot & PROT_WRITE != 0 && vm.only_reads(start, end) {
        return Err(EACCES);
    }
    vm.split_vma_at(start);
    vm.split_vma_at(end);

    let target_rights = prot_to_rights(prot).unwrap_or(Rights::NONE);

    let windows: Vec<usize> = vm.windows(start, end);
    if target_rights.0 & !Rights::READ.0 != 0 {
        for &at in &windows {
            vm.own_window(at)?;
        }
    }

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

    let mut cursor = start;
    for (seg_s, seg_e, mapped) in covered {
        if cursor < seg_s && target_rights != Rights::NONE {
            vm.map_fresh_frames(cursor, seg_s, target_rights)?;
        }
        if mapped {
            let done =
                unsafe { silica_rt::mem::protect_growing(seg_s, seg_e - seg_s, target_rights) };
            let gone = || {
                vm.windows(seg_s, seg_e)
                    .first()
                    .is_some_and(|at| vm.window_gone(*at))
            };
            if let Err(e) = done
                && !gone()
            {
                return Err(match e {
                    sys::Error::NoMemory => ENOMEM,
                    sys::Error::NoRights => EACCES,
                    _ => EINVAL,
                });
            }
        } else if target_rights != Rights::NONE {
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
    if !vm.windows(start, end).is_empty() {
        return Ok(());
    }
    let p_start = vm.vma_prot_at(start);
    let p_end = vm.vma_prot_at(end.saturating_sub(1));
    vm.split_chunk_at(start, p_start)?;
    vm.split_chunk_at(end, p_end)?;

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
    let _ = silica_rt::mem::trim();
    Ok(())
}
