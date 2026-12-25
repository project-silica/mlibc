use alloc::vec::Vec;

pub const MAX_BITS: u8 = 21;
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
    Invalid,
    TooBig,
    NoMemory,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Record<'a> {
    pub args: Vec<&'a [u8]>,
    pub env: Vec<&'a [u8]>,
    pub dirs: Vec<&'a str>,
    pub cwd: &'a str,
}

fn is_entry(entry: &[u8]) -> bool {
    entry
        .iter()
        .position(|&b| b == b'=')
        .is_some_and(|at| at != 0)
}

fn is_name(name: &str) -> bool {
    name.split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn below<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    path.strip_prefix(dir)
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn around<'a>(name: &str, names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    names
        .filter(|n| *n != name && below(name, n).is_some())
        .max_by_key(|n| n.len())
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
        if self.args.is_empty()
            || !self.env.iter().all(|e| is_entry(e))
            || !self.cwd.starts_with('/')
        {
            return Err(Error::Invalid);
        }
        check_dirs(&self.dirs)?;
        let strings = || {
            let dirs = self.dirs.iter().map(|d| d.as_bytes());
            self.args
                .iter()
                .chain(&self.env)
                .copied()
                .chain(dirs)
                .chain([self.cwd.as_bytes()])
        };
        let mut bytes = 0usize;
        for s in strings() {
            if s.contains(&0) {
                return Err(Error::Invalid);
            }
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
    pub fn decode(bytes: &'a [u8], counts: Counts) -> Option<Record<'a>> {
        let strings = counts
            .args
            .checked_add(counts.env)?
            .checked_add(counts.dirs)?
            .checked_add(1)?;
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
        (whole
            && env.iter().all(|e| is_entry(e))
            && check_dirs(&dirs).is_ok()
            && cwd.starts_with('/'))
        .then_some(Record {
            args,
            env,
            dirs,
            cwd,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Run,
}

impl Access {
    pub fn from_word(word: u64) -> Option<Access> {
        [Access::Read, Access::Write, Access::Run]
            .into_iter()
            .nth(usize::try_from(word).ok()?)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Granted<'a> {
    pub name: &'a str,
    pub path: &'a str,
    pub access: Access,
}

pub fn nested(dirs: &[Granted]) -> bool {
    dirs.iter().all(|inner| {
        let Some(name) = around(inner.name, dirs.iter().map(|d| d.name)) else {
            return true;
        };
        dirs.iter().find(|d| d.name == name).is_some_and(|outer| {
            below(inner.path, outer.path) == below(inner.name, outer.name)
                && inner.access != Access::Read
                && inner.access != outer.access
                && outer.access != Access::Write
        })
    })
}

pub fn outermost(names: &[&str]) -> alloc::vec::Vec<bool> {
    names
        .iter()
        .map(|name| around(name, names.iter().copied()).is_none())
        .collect()
}

pub fn translate(path: &str, dirs: &[Granted]) -> Option<alloc::string::String> {
    let (dir, rest) = dirs
        .iter()
        .filter_map(|dir| Some((dir, below(path, dir.path)?)))
        .max_by_key(|(dir, _)| dir.path.len())?;
    Some(alloc::format!("/{}{rest}", dir.name))
}
