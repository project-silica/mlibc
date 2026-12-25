use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::Fault;

const PREFIX: &str = "__NR_";

const TABLES: [(&str, &str, &str, &[&str]); 6] = [
    ("riscv", "riscv64", "riscv64", &["__LP64__"]),
    ("x86", "x86_64", "x86_64", &["__LP64__"]),
    ("x86", "i386", "x86", &["__i386__"]),
    ("arm64", "arm64", "aarch64", &[]),
    ("m68k", "m68k", "m68k", &[]),
    ("loongarch", "loongarch64", "loongarch64", &["_LOONGARCH_SZLONG=64"]),
];

const OTHERS: [(&str, &str, &[&str]); 13] = [
    ("arm", "armoabi", &[]),
    ("arm", "arm", &["__ARM_EABI_"]),
    ("mips", "mipso32", &["_MIPS_SIM=_MIPS_SIM_ABI32"]),
    ("mips", "mips64n32", &["_MIPS_SIM=_MIPS_SIM_NABI32"]),
    ("mips", "mips64", &["_MIPS_SIM=_MIPS_SIM_ABI64"]),
    ("powerpc", "powerpc", &[]),
    ("riscv", "riscv32", &["__SIZEOF_POINTER__=4"]),
    ("s390", "s390", &[]),
    ("sparc", "sparc", &["__32bit_syscall_numbers__"]),
    ("sparc", "sparc64", &["__arch64__"]),
    ("tile", "tile", &[]),
    ("tile", "tile64", &["__LP64__", "__tilegx__"]),
    ("x86", "x32", &["__ILP32__"]),
];

const DEAD: [&str; 20] = [
    "Linux",
    "afs_syscall",
    "break",
    "ftime",
    "gtty",
    "lock",
    "mpx",
    "oldwait4",
    "prof",
    "profil",
    "putpmsg",
    "security",
    "stty",
    "tuxcall",
    "ulimit",
    "vserver",
    "arm_sync_file_range",
    "utimesat",
    "ni_syscall",
    "xtensa",
];

pub fn run(linux: &Path, out: &Path) -> Result<(), Fault> {
    let scratch = std::env::temp_dir().join(format!("syscalls-{}", std::process::id()));
    std::fs::create_dir(&scratch).map_err(|e| Fault(format!("{}: {e}", scratch.display())))?;
    let done = generate(linux, out, &scratch);
    let _ = std::fs::remove_dir_all(&scratch);
    done
}

fn generate(linux: &Path, out: &Path, scratch: &Path) -> Result<(), Fault> {
    let mut all = BTreeSet::new();
    let mut directories = BTreeSet::new();
    let entries = std::fs::read_dir(linux.join("arch")).map_err(|e| Fault(format!("{}: {e}", linux.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| Fault(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path().is_dir() && name != "um" && !name.starts_with('.') {
            directories.insert(name);
        }
    }
    for directory in directories {
        let mut tables: Vec<(&str, Option<&str>, &[&str])> = Vec::new();
        tables.extend(TABLES.iter().filter(|t| t.0 == directory).map(|t| (t.1, Some(t.2), t.3)));
        tables.extend(OTHERS.iter().filter(|t| t.0 == directory).map(|t| (t.1, None, t.2)));
        if tables.is_empty() {
            tables.push((&directory, None, &[]));
        }
        let headers = scratch.join("headers").join(&directory);
        let made = Command::new("make")
            .arg("-sC")
            .arg(linux)
            .arg(format!("ARCH={directory}"))
            .arg(format!("O={}", headers.display()))
            .arg("headers_install")
            .status()
            .map_err(|e| Fault(format!("make: {e}")))?;
        if !made.success() {
            return Err(Fault(format!("installing the headers of {directory} failed")));
        }
        for (name, to, defines) in tables {
            let numbers = numbers(&headers.join("usr/include"), scratch, defines)?;
            if let Some(to) = to {
                write(&out.join(to).join("syscallnos.h"), &table(&numbers))?;
            }
            println!("{name}: {} system calls", numbers.len());
            all.extend(numbers.into_keys());
        }
    }
    write(&out.join("include/bits/syscall_aliases.h"), &aliases(&all))
}

fn numbers(include: &Path, scratch: &Path, defines: &[&str]) -> Result<BTreeMap<String, i64>, Fault> {
    let flags: Vec<String> = defines.iter().map(|d| format!("-D{d}")).collect();
    let source = scratch.join("list.c");
    write(&source, "#include <asm/unistd.h>\n")?;
    let macros = collect(
        Command::new("gcc").args(["-E", "-dM", "-I"]).arg(include).args(&flags).arg(&source),
    )?;
    let mut program = String::from("#include <stdio.h>\n#include <asm/unistd.h>\nint main(void) {\n");
    for name in macros.lines().filter_map(call) {
        let _ = writeln!(program, "\tprintf(\"{name} %d\\n\", {PREFIX}{name});");
    }
    program.push_str("}\n");
    write(&source, &program)?;
    let binary = scratch.join("list");
    collect(Command::new("gcc").args(&flags).arg("-o").arg(&binary).arg("-I").arg(include).arg(&source))?;
    collect(&mut Command::new(&binary))?
        .lines()
        .map(|l| {
            let (name, number) = l.split_once(' ').ok_or_else(|| Fault(format!("no number in '{l}'")))?;
            Ok((name.to_owned(), number.parse().map_err(|e| Fault(format!("{l}: {e}")))?))
        })
        .collect()
}

fn call(line: &str) -> Option<&str> {
    let name = line.strip_prefix("#define ")?.split_whitespace().next()?.strip_prefix(PREFIX)?;
    let live = !name.contains("SYSCALL")
        && !["available", "reserved", "unused"].iter().any(|p| name.starts_with(p))
        && !DEAD.contains(&name);
    live.then_some(name)
}

fn table(numbers: &BTreeMap<String, i64>) -> String {
    let mut sorted: Vec<_> = numbers.iter().collect();
    sorted.sort_by_key(|(name, number)| (**number, name.as_str()));
    let mut text = String::from("#ifndef __MLIBC_SYSCALLNOS_h\n#define __MLIBC_SYSCALLNOS_h\n");
    for (name, number) in sorted {
        let _ = writeln!(text, "#define {PREFIX}{name} {number}");
    }
    text.push_str("#endif\n");
    text
}

fn aliases(all: &BTreeSet<String>) -> String {
    let mut text = String::from("#ifndef __MLIBC_SYSCALL_ALIAS_BIT\n#define __MLIBC_SYSCALL_ALIAS_BIT\n");
    for name in all {
        let _ = writeln!(text, "#ifdef\t{PREFIX}{name}\n#\tdefine SYS_{name} {PREFIX}{name}\n#endif");
    }
    text.push_str("#endif\n");
    text
}

fn collect(command: &mut Command) -> Result<String, Fault> {
    let program = command.get_program().to_owned();
    let out = command
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| Fault(format!("{}: {e}", OsStr::to_string_lossy(&program))))?;
    if !out.status.success() {
        return Err(Fault(format!("{} failed", program.to_string_lossy())));
    }
    String::from_utf8(out.stdout).map_err(|e| Fault(e.to_string()))
}

fn write(path: &Path, text: &str) -> Result<(), Fault> {
    std::fs::write(path, text).map_err(|e| Fault(format!("{}: {e}", path.display())))
}
