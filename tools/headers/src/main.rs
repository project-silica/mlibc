mod bindings;
mod clang;
mod compare;
mod config;
mod syscalls;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::clang::Location;

const USAGE: &str = "usage:
  headers compare [-mMfstv] --config FILE [--arch ARCH] [--ld-library-path DIR] [--clang-version N]
                  [--exit-with-zero-for-abi-mismatches] REFERENCE MLIBC [HEADER]
  headers bindings SCRIPTS HEADERS COMPILER [HEADER]
  headers syscalls LINUX-SOURCE SYSDEPS-LINUX";

#[derive(Debug)]
pub struct Fault(pub String);

impl From<String> for Fault {
    fn from(why: String) -> Self {
        Self(why)
    }
}

pub fn no_system_includes(at: &Location, level: u32) -> bool {
    level != 1 || at.file.as_deref().is_some_and(|f| !f.starts_with("/usr/include"))
}

pub fn relative(base: &Path, file: &str) -> String {
    Path::new(file).strip_prefix(base).unwrap_or(Path::new(file)).to_string_lossy().into_owned()
}

pub fn headers_under(base: &Path) -> Result<Vec<PathBuf>, Fault> {
    let mut found = Vec::new();
    let mut left = vec![base.to_owned()];
    while let Some(at) = left.pop() {
        for entry in std::fs::read_dir(&at).map_err(|e| Fault(format!("{}: {e}", at.display())))? {
            let path = entry.map_err(|e| Fault(e.to_string()))?.path();
            if path.is_dir() {
                left.push(path);
            } else if path.extension().is_some_and(|e| e == "h") {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

fn compare(args: &[String]) -> Result<compare::Options, Fault> {
    let mut o = compare::Options {
        missing: false,
        macros: false,
        signatures: false,
        structs: false,
        typedefs: false,
        verbose: false,
        accept: false,
        config: PathBuf::new(),
        arch: "x86_64".to_owned(),
        library_path: None,
        clang_version: None,
        reference: PathBuf::new(),
        mlibc: PathBuf::new(),
        file: None,
    };
    let mut paths = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().cloned().ok_or_else(|| Fault(format!("{arg} needs a value")));
        match arg.as_str() {
            "--config" => o.config = value()?.into(),
            "--arch" => o.arch = value()?,
            "--ld-library-path" => o.library_path = Some(value()?),
            "--clang-version" => o.clang_version = Some(value()?),
            "--exit-with-zero-for-abi-mismatches" => o.accept = true,
            _ if arg.starts_with('-') => {
                for flag in arg.chars().skip(1) {
                    match flag {
                        'm' => o.missing = true,
                        'M' => o.macros = true,
                        'f' => o.signatures = true,
                        's' => o.structs = true,
                        't' => o.typedefs = true,
                        'v' => o.verbose = true,
                        _ => return Err(Fault(USAGE.to_owned())),
                    }
                }
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }
    let mut paths = paths.into_iter();
    let (Some(reference), Some(mlibc)) = (paths.next(), paths.next()) else { return Err(Fault(USAGE.to_owned())) };
    (o.reference, o.mlibc, o.file) = (tidy(&reference), tidy(&mlibc), paths.next());
    if o.config.as_os_str().is_empty() || paths.next().is_some() {
        return Err(Fault(USAGE.to_owned()));
    }
    Ok(o)
}

fn tidy(path: &Path) -> PathBuf {
    path.components().collect()
}

fn run() -> Result<u32, Fault> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words[..] {
        ["compare", ..] => compare::run(&compare(&args[1..])?),
        ["bindings", scripts, headers, compiler, ref file @ ..] if file.len() < 2 => {
            let file = file.first().map(PathBuf::from);
            let (text, errors) = bindings::run(Path::new(scripts), &tidy(Path::new(headers)), compiler, file)?;
            print!("{text}");
            Ok(errors)
        }
        ["syscalls", linux, out] => syscalls::run(Path::new(linux), Path::new(out)).map(|()| 0),
        _ => Err(Fault(USAGE.to_owned())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(errors) => ExitCode::from(errors.min(255) as u8),
        Err(Fault(why)) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
