use crate::fs::{self, Obj};
use libc::*;
use silica_idl_rt::{CallError, TransportError};
use silica_pkg::app::SLOT_LOADER;
use silica_protocols::pkg::loader::{self, Error as LoaderError};
use silica_rt::ipc::{Channel, Handle};

pub fn open(soname: &str) -> Result<i32, i32> {
    if soname.is_empty() || soname.len() > 128 || soname.contains('/') || soname.contains("..") {
        return Err(EINVAL);
    }
    let cap = crate::native::granted("loader", SLOT_LOADER).ok_or(ENOENT)?;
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
