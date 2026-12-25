use crate::command_record::{Access, Counts, Error, Granted, MAX_DIRS, Record, nested, translate};
use crate::fs::{self, LentDir};
use crate::net;
use crate::process_pipe::{self, Launch, STREAM_GRANTS};
use alloc::string::String;
use alloc::vec::Vec;
use libc::*;
use silica_proc::Grant;
use silica_rt::ipc::Handle;
use silica_rt::mem::{Lent, ReadLentMemory};
use silica_rt::sys::{self, Cap, ObjectType, Rights};
use silica_rt::{ProcessInfo, slots};

const MARKER: u64 = u64::from_le_bytes(*b"command2");
const RECORD: usize = STREAM_GRANTS;
const DIRS: usize = RECORD + 1;
const PAGE_BITS: u8 = 12;

pub struct DirGrant<'a> {
    pub name: &'a [u8],
    pub path: &'a [u8],
    pub access: Access,
}

pub struct Command<'a> {
    pub args: Vec<&'a [u8]>,
    pub env: Vec<&'a [u8]>,
    pub dirs: Vec<DirGrant<'a>>,
    pub cwd: Option<&'a [u8]>,
    pub network: bool,
}

pub struct Given {
    _record: ReadLentMemory,
    _reader: Handle,
    _dirs: Vec<LentDir>,
    _network: Option<net::Delegated>,
}

pub struct Start {
    pub streams: Launch,
    pub grants: Vec<Grant>,
    pub args: [u64; 8],
    pub given: Given,
}

fn record_error(e: Error) -> i32 {
    match e {
        Error::Invalid => EINVAL,
        Error::TooBig => E2BIG,
        Error::NoMemory => ENOMEM,
    }
}

impl Start {
    pub fn new(command: &Command<'_>, modes: u64, event: Cap, fds: [i32; 3]) -> Result<Start, i32> {
        let streams = Launch::new(modes, event, fds)?;
        let names = command
            .dirs
            .iter()
            .map(|d| core::str::from_utf8(d.name).map_err(|_| EINVAL))
            .collect::<Result<Vec<_>, _>>()?;
        let mut record = Record {
            args: command.args.clone(),
            env: command.env.clone(),
            dirs: names,
            cwd: "/",
        };
        record.encode().map_err(record_error)?;

        let dirs = command
            .dirs
            .iter()
            .map(|d| fs::lend_dir(d.path, d.access == Access::Write))
            .collect::<Result<Vec<_>, _>>()?;
        let cwd = {
            let granted: Vec<Granted> = record
                .dirs
                .iter()
                .zip(&dirs)
                .zip(&command.dirs)
                .map(|((name, dir), asked)| Granted {
                    name,
                    path: &dir.path,
                    access: asked.access,
                })
                .collect();
            if !nested(&granted) {
                return Err(EINVAL);
            }
            match command.cwd {
                Some(path) => translate(&fs::existing_dir(path)?, &granted).ok_or(EACCES)?,
                None => {
                    translate(&fs::current_dir(), &granted).unwrap_or_else(|| String::from("/"))
                }
            }
        };
        record.cwd = &cwd;
        let (bytes, counts) = record.encode().map_err(record_error)?;
        let bits = (bytes.len().next_power_of_two().trailing_zeros() as u8).max(PAGE_BITS);
        let mut memory = ReadLentMemory::new(bits).map_err(|_| ENOMEM)?;
        for (word, some) in memory.words_mut().iter_mut().zip(bytes.chunks(4)) {
            let mut le = [0; 4];
            le[..some.len()].copy_from_slice(some);
            *word = u32::from_ne_bytes(le);
        }
        let reader = memory.lend().map_err(|_| EMFILE)?;

        let network = if command.network {
            net::Delegated::new()?
        } else {
            None
        };
        let mut grants = Vec::with_capacity(DIRS + dirs.len() + 2);
        grants.extend_from_slice(&streams.grants);
        grants.push(Grant::lend(reader.cap(), Rights::READ));
        grants.extend(dirs.iter().map(|d| Grant::lend(d.cap.cap(), fs::DIR_CAP)));
        if command.network {
            grants.extend(
                network
                    .as_ref()
                    .map_or([Grant::none(); 2], net::Delegated::grants),
            );
        }
        let runs = command
            .dirs
            .iter()
            .rev()
            .fold(0, |runs, d| runs << 1 | u64::from(d.access == Access::Run));
        let args = [
            MARKER,
            streams.modes,
            counts.bytes,
            counts.args,
            counts.env,
            counts.dirs,
            runs,
            u64::from(command.network),
        ];
        Ok(Start {
            streams,
            grants,
            args,
            given: Given {
                _record: memory,
                _reader: reader,
                _dirs: dirs,
                _network: network,
            },
        })
    }
}

pub struct Started {
    pub record: Record<'static>,
    pub modes: u64,
    runs: u64,
}

pub fn network(info: &ProcessInfo) -> Option<[Option<Cap>; 2]> {
    let [MARKER, _, _, _, _, dirs, _, network] = info.args else {
        return None;
    };
    let first = slots::FIRST_GRANT + DIRS as u64 + dirs;
    Some([0, 1].map(|n| (network == 1).then_some(Cap(first + n))))
}

impl Started {
    pub fn dirs(&self) -> impl Iterator<Item = (&'static str, Cap, bool)> + '_ {
        let caps = (slots::FIRST_GRANT + DIRS as u64..).map(Cap);
        self.record
            .dirs
            .iter()
            .zip(caps)
            .enumerate()
            .map(|(i, (name, cap))| (*name, cap, self.runs >> i & 1 != 0))
    }
}

pub fn started(info: &ProcessInfo) -> Result<Option<Started>, i32> {
    let [MARKER, modes, bytes, args, env, dirs, runs, network] = info.args else {
        return Ok(None);
    };
    if network > 1
        || dirs > MAX_DIRS as u64
        || runs >> dirs != 0
        || DIRS as u64 + dirs + 2 * network != info.grants
    {
        return Err(EINVAL);
    }
    let (cap, bits) = process_pipe::granted(RECORD as u64, ObjectType::Frame, Rights::READ, 0)?;
    if bytes > 1u64.checked_shl(u32::from(bits)).ok_or(EINVAL)? {
        return Err(EINVAL);
    }
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes as usize).map_err(|_| ENOMEM)?;
    copy.resize(bytes as usize, 0);
    let lent = Lent::map(cap, bits, Rights::READ).map_err(|_| ENOMEM)?;
    lent.region().read_bytes(0, &mut copy);
    drop(lent);
    unsafe { sys::cap_delete(cap) }.map_err(|_| EIO)?;
    let record = Record::decode(
        copy.leak(),
        Counts {
            bytes,
            args,
            env,
            dirs,
        },
    )
    .ok_or(EINVAL)?;
    Ok(Some(Started {
        record,
        modes,
        runs,
    }))
}
