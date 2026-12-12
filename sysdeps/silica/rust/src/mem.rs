//! Untyped-backed anonymous memory and virtual mappings (`mmap`/`munmap`/`mprotect`).
//!
//! Enforces Silica's W^X invariant: any request for `PROT_WRITE | PROT_EXEC`
//! fails closed with `EACCES`. Every mapping is paid out of the process's own
//! `Untyped` memory via `silica_rt::mem` / `alloc`.

use crate::errno::*;
use crate::sync::Lock;
use alloc::vec::Vec;
use core::alloc::Layout;

const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FIXED: i32 = 0x10;

struct AnonBlock {
    ptr: usize,
    size: usize,
}

static BLOCKS: Lock<Vec<AnonBlock>> = Lock::new(Vec::new());

pub fn heap_malloc(size: usize) -> *mut u8 {
    let req = size.max(1);
    // POSIX requires `alignof(max_align_t) = 16`. `silica_rt::HEAP` tracks every
    // allocation's size in out-of-band unit records and naturally aligns every
    // power-of-two allocation to its own size (so `>= 4 KiB` is page-aligned,
    // `>= 1 MiB` is 1 MiB-aligned) with zero inline header overhead.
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
    // Fast in-place path: stay in the same power-of-two bucket without copying.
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
    let aligned = size.checked_add(4095).ok_or(ENOMEM)? & !4095;
    let layout = Layout::from_size_align(aligned, 4096).map_err(|_| ENOMEM)?;
    // SAFETY: `aligned >= 4096` and `align == 4096`.
    let ptr = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if ptr.is_null() {
        return Err(ENOMEM);
    }
    BLOCKS.lock().push(AnonBlock { ptr: ptr as usize, size: aligned });
    Ok(ptr)
}

pub fn anon_free(ptr: *mut u8, size: usize) -> Result<(), i32> {
    if ptr.is_null() || size == 0 {
        return Ok(());
    }
    let addr = ptr as usize;
    let removed = {
        let mut blocks = BLOCKS.lock();
        if let Some(i) = blocks.iter().position(|b| b.ptr == addr) {
            Some(blocks.swap_remove(i))
        } else {
            None
        }
    };
    if let Some(b) = removed {
        if let Ok(layout) = Layout::from_size_align(b.size, 4096) {
            // SAFETY: `b.ptr` was allocated with `layout` in `anon_alloc`.
            unsafe { alloc::alloc::dealloc(b.ptr as *mut u8, layout) };
        }
    }
    Ok(())
}

pub fn vm_map(hint: *mut u8, size: usize, prot: i32, flags: i32, fd: i32, offset: i64) -> Result<*mut u8, i32> {
    if size == 0 {
        return Err(EINVAL);
    }
    // Enforce W^X: never grant simultaneous write + execute permissions.
    if (prot & PROT_WRITE != 0) && (prot & PROT_EXEC != 0) {
        return Err(EACCES);
    }
    if prot & PROT_EXEC != 0 {
        // Dynamic code generation is disabled (W^X).
        return Err(EACCES);
    }
    let _ = (hint, prot & PROT_READ);
    if flags & MAP_FIXED != 0 {
        return Err(ENOSYS);
    }
    if flags & MAP_ANONYMOUS != 0 {
        return anon_alloc(size);
    }
    // Read-only / private file-backed mmap: allocate anonymous backing and fill from `fd` at `offset`.
    if fd < 0 || offset < 0 {
        return Err(EBADF);
    }
    let ptr = anon_alloc(size)?;
    // SAFETY: `ptr` has at least `size` writable bytes from `anon_alloc`.
    let dst = unsafe { core::slice::from_raw_parts_mut(ptr, size) };
    let mut done = 0usize;
    while done < size {
        match crate::fs::pread(fd, &mut dst[done..], offset as u64 + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) => {
                let _ = anon_free(ptr, size);
                return Err(e);
            }
        }
    }
    Ok(ptr)
}

pub fn vm_unmap(ptr: *mut u8, size: usize) -> Result<(), i32> {
    anon_free(ptr, size)
}

pub fn vm_protect(ptr: *mut u8, size: usize, prot: i32) -> Result<(), i32> {
    let _ = (ptr, size);
    if (prot & PROT_WRITE != 0) && (prot & PROT_EXEC != 0) {
        return Err(EACCES);
    }
    if prot & PROT_EXEC != 0 {
        return Err(EACCES);
    }
    Ok(())
}
