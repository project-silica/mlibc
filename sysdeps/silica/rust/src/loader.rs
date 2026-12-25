use crate::fs::{self, Obj};
use libc::*;
use silica_idl_rt::{CallError, TransportError};
use silica_pkg::app::SLOT_LOADER;
use silica_protocols::pkg::loader::{self, Error as LoaderError};
use silica_rt::ipc::{Channel, Handle};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType};

fn loader_cap() -> Result<Cap, i32> {
    let slot_offset =
        if let Some(g) = silica_rt::option("loader").and_then(|v| v.parse::<u64>().ok()) {
            g
        } else if silica_rt::option("app_id").is_some() {
            SLOT_LOADER
        } else {
            return Err(ENOENT);
        };
    let cap = Cap(slots::FIRST_GRANT + slot_offset);
    let ok = sys::inspect_slot(slots::SPACE, cap.0)
        .ok()
        .flatten()
        .is_some_and(|i| i.ty == ObjectType::Endpoint);
    if ok { Ok(cap) } else { Err(ENOENT) }
}

pub fn open(soname: &str) -> Result<i32, i32> {
    if soname.is_empty() || soname.len() > 128 || soname.contains('/') || soname.contains("..") {
        return Err(EINVAL);
    }
    let cap = loader_cap()?;
    let mut client = loader::Client::<Channel, Handle>::from(Channel::new(cap));
    let reply = client.load(soname).map_err(|e| match e {
        CallError::Error(LoaderError::NotFound) => ENOENT,
        CallError::Error(LoaderError::Invalid) => EINVAL,
        CallError::Error(LoaderError::Io) => EIO,
        CallError::Transport(TransportError::Revoked | TransportError::PermissionDenied) => EACCES,
        CallError::Transport(_) => EIO,
        _ => EIO,
    })?;
    fs::add(
        Obj::LoaderFrame {
            frame: reply.frame,
            mapped: None,
            len: reply.len,
            pos: 0,
        },
        true,
    )
}
