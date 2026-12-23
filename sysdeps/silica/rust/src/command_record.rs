//! What a command is started with besides its image: its arguments, its
//! environment, the names of the directories it is given and the directory
//! it starts in. The parent writes it into a frame it pays for and lends
//! read-only; the child copies it once and checks all of it before any of
//! the program runs.
//!
//! The record is those strings, each ended by a NUL, in that order. How many
//! there are of each kind, and how long the record is, are words of the
//! startup page ([`Counts`]). Nothing in the record names a capability slot,
//! so no argument or variable can be read as a grant.
use alloc::vec::Vec;

/// The largest record, which is also the largest frame lent for one.
pub const MAX_BITS: u8 = 21;
/// The most directories one command is given. With the fixed grants they
/// stay below the slots of the child's image, whose place does not move.
pub const MAX_DIRS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub bytes: u64,
    pub args: u64,
    pub env: u64,
    pub dirs: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// A string no program could be given: one with a NUL, no arguments, an
    /// environment entry without a name, or a directory name that is no path
    /// or is there twice.
    Invalid,
    /// More than [`MAX_BITS`] or [`MAX_DIRS`] allow.
    TooBig,
    NoMemory,
}

/// A checked record. Every string is without its NUL, which follows it.
#[derive(Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub args: Vec<&'a [u8]>,
    pub env: Vec<&'a [u8]>,
    pub dirs: Vec<&'a str>,
    /// Absolute, in the child's own tree.
    pub cwd: &'a str,
}

fn is_entry(entry: &[u8]) -> bool {
    entry.iter().position(|&b| b == b'=').is_some_and(|at| at != 0)
}

fn is_name(name: &str) -> bool {
    name.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

/// The rest of `path` below `dir`: empty for `dir` itself, and otherwise it
/// starts with the slash. `None` if it is not in `dir`.
fn below<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    path.strip_prefix(dir).filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The nearest other of `names` that `name` is in.
fn around<'a>(name: &str, names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    names.filter(|n| *n != name && below(name, n).is_some()).max_by_key(|n| n.len())
}

fn check_dirs(dirs: &[&str]) -> Result<(), Error> {
    if dirs.len() > MAX_DIRS {
        return Err(Error::TooBig);
    }
    for (i, name) in dirs.iter().enumerate() {
        if !is_name(name) || dirs[..i].contains(name) {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

impl Record<'_> {
    pub fn encode(&self) -> Result<(Vec<u8>, Counts), Error> {
        if self.args.is_empty() || !self.env.iter().all(|e| is_entry(e)) || !self.cwd.starts_with('/') {
            return Err(Error::Invalid);
        }
        check_dirs(&self.dirs)?;
        let strings = || {
            let dirs = self.dirs.iter().map(|d| d.as_bytes());
            self.args.iter().chain(&self.env).copied().chain(dirs).chain([self.cwd.as_bytes()])
        };
        let mut bytes = 0usize;
        for s in strings() {
            if s.contains(&0) {
                return Err(Error::Invalid);
            }
            // A string is at most half the address space and the total is
            // checked at each, so this cannot overflow.
            bytes += s.len() + 1;
            if bytes > 1 << MAX_BITS {
                return Err(Error::TooBig);
            }
        }
        let mut out = Vec::new();
        out.try_reserve_exact(bytes).map_err(|_| Error::NoMemory)?;
        for s in strings() {
            out.extend_from_slice(s);
            out.push(0);
        }
        let counts = Counts {
            bytes: bytes as u64,
            args: self.args.len() as u64,
            env: self.env.len() as u64,
            dirs: self.dirs.len() as u64,
        };
        Ok((out, counts))
    }
}

impl<'a> Record<'a> {
    /// `None` for anything [`Record::encode`] does not write.
    pub fn decode(bytes: &'a [u8], counts: Counts) -> Option<Record<'a>> {
        // Every string takes a byte at least, so counts that pass here are
        // no larger than the record, and nor is what is set aside for them.
        let strings = counts.args.checked_add(counts.env)?.checked_add(counts.dirs)?.checked_add(1)?;
        if bytes.len() as u64 != counts.bytes || strings > counts.bytes || counts.args == 0 {
            return None;
        }
        let mut rest = bytes.strip_suffix(&[0])?.split(|&b| b == 0);
        let mut take = |n: u64| {
            let mut some = Vec::with_capacity(n as usize);
            for _ in 0..n {
                some.push(rest.next()?);
            }
            Some(some)
        };
        let args = take(counts.args)?;
        let env = take(counts.env)?;
        let dirs = take(counts.dirs)?
            .into_iter()
            .map(|d| core::str::from_utf8(d).ok())
            .collect::<Option<Vec<_>>>()?;
        let cwd = core::str::from_utf8(take(1)?[0]).ok()?;
        let whole = rest.next().is_none();
        (whole && env.iter().all(|e| is_entry(e)) && check_dirs(&dirs).is_ok() && cwd.starts_with('/'))
            .then_some(Record { args, env, dirs, cwd })
    }
}

/// What a command may do in a directory it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    /// Read, and start the programs in it by name. It is no right a reader
    /// lacks, who could load what it reads: the parent says here which
    /// programs those are, and nowhere the command can write one.
    Run,
}

impl Access {
    /// As callers write it.
    pub fn from_word(word: u64) -> Option<Access> {
        [Access::Read, Access::Write, Access::Run].into_iter().nth(usize::try_from(word).ok()?)
    }
}

/// A directory a command is given.
#[derive(Clone, Copy, Debug)]
pub struct Granted<'a> {
    /// Its name in the child's tree.
    pub name: &'a str,
    /// Its path in the parent's.
    pub path: &'a str,
    pub access: Access,
}

/// Whether every directory given inside another is really there, and is given
/// for more than reading inside one that is not to be changed. Anything else
/// would look like something it is not: another directory in the place of the
/// one there, or one that seems safe from a child who can change it by the
/// way around it.
pub fn nested(dirs: &[Granted]) -> bool {
    dirs.iter().all(|inner| {
        let Some(name) = around(inner.name, dirs.iter().map(|d| d.name)) else { return true };
        dirs.iter().find(|d| d.name == name).is_some_and(|outer| {
            below(inner.path, outer.path) == below(inner.name, outer.name)
                && inner.access != Access::Read
                && inner.access != outer.access
                && outer.access != Access::Write
        })
    })
}

/// Of directories by their names, all to be given to read, those to give: one
/// inside another of them is read through that one.
pub fn outermost(names: &[&str]) -> alloc::vec::Vec<bool> {
    names.iter().map(|name| around(name, names.iter().copied()).is_none()).collect()
}

/// Where `path`, a directory of the parent's, is in the child's tree: under
/// the granted directory nearest above it. `None` if it is in none of them.
pub fn translate(path: &str, dirs: &[Granted]) -> Option<alloc::string::String> {
    let (dir, rest) = dirs
        .iter()
        .filter_map(|dir| Some((dir, below(path, dir.path)?)))
        .max_by_key(|(dir, _)| dir.path.len())?;
    Some(alloc::format!("/{}{rest}", dir.name))
}
