//! `silica-accel` exports the functions (`accel/src/mem.rs`); this makes
//! an object of them that libc.so, libc.a and ld-silica.so each link.
#![no_std]

extern crate silica_accel as _;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
