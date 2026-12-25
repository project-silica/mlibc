use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::clang::{Cursor, Location, Token, Type, Unit, cursor, kind, token};
use crate::config::Value;
use crate::{Fault, headers_under, no_system_includes, relative};

pub struct Options {
    pub missing: bool,
    pub macros: bool,
    pub signatures: bool,
    pub structs: bool,
    pub typedefs: bool,
    pub verbose: bool,
    pub accept: bool,
    pub config: PathBuf,
    pub arch: String,
    pub library_path: Option<String>,
    pub clang_version: Option<String>,
    pub reference: PathBuf,
    pub mlibc: PathBuf,
    pub file: Option<PathBuf>,
}

struct Ordered<T> {
    index: HashMap<String, usize>,
    items: Vec<(String, T)>,
}

impl<T> Default for Ordered<T> {
    fn default() -> Self {
        Self { index: HashMap::new(), items: Vec::new() }
    }
}

impl<T> Ordered<T> {
    fn set(&mut self, name: &str, value: T) {
        if let Some(&at) = self.index.get(name) {
            self.items[at].1 = value;
        } else {
            self.index.insert(name.to_owned(), self.items.len());
            self.items.push((name.to_owned(), value));
        }
    }

    fn get(&self, name: &str) -> Option<&T> {
        self.index.get(name).map(|&at| &self.items[at].1)
    }

    fn has(&self, name: &str) -> bool {
        self.index.contains_key(name)
    }

    fn sorted(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.items.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        names
    }
}

struct Function {
    result: Type,
    arguments: Vec<Type>,
    location: Location,
}

#[derive(Clone)]
struct Layout {
    align: i64,
    size: i64,
    location: Location,
}

#[derive(Clone)]
enum Constant {
    Macro { first: Option<Token>, location: Location },
    Enum { location: Location },
}

impl Constant {
    fn location(&self) -> &Location {
        match self {
            Self::Macro { location, .. } | Self::Enum { location } => location,
        }
    }
}

#[derive(Default)]
struct Headers {
    functions: Ordered<Function>,
    macros: Ordered<Constant>,
    enums: Ordered<Constant>,
    structs: Ordered<Layout>,
    typedefs: Ordered<Layout>,
}

impl Headers {
    fn constant(&self, name: &str) -> Option<&Constant> {
        self.enums.get(name).or_else(|| self.macros.get(name))
    }

    fn constants(&self) -> Vec<(&str, &Constant)> {
        let first = self.macros.items.iter().map(|(n, c)| (n.as_str(), self.enums.get(n).unwrap_or(c)));
        let rest = self.enums.items.iter().filter(|(n, _)| !self.macros.has(n)).map(|(n, c)| (n.as_str(), c));
        first.chain(rest).collect()
    }
}

struct Seen {
    ty: Type,
    kind: i32,
    name: String,
    same_as: Option<String>,
}

fn plain(name: &str) -> &str {
    let name = name.strip_suffix("restrict").unwrap_or(name);
    name.strip_prefix("const ").unwrap_or(name)
}

struct Comparison<'a> {
    options: &'a Options,
    config: Value,
    errors: u32,
}

pub fn run(options: &Options) -> Result<u32, Fault> {
    let config = Value::read(&options.config)?;
    let mut comparison = Comparison { options, config, errors: 0 };
    let resources = comparison.resources()?;
    let reference = comparison.read(&options.reference, &resources)?;
    let mlibc = comparison.read(&options.mlibc, &resources)?;
    comparison.report(&reference, mlibc)?;
    if comparison.errors > 0 {
        println!("\n{} errors emitted.", comparison.errors);
    } else {
        println!("No ABI differences found.");
    }
    Ok(if options.accept { 0 } else { comparison.errors })
}

impl Comparison<'_> {
    fn error(&mut self, what: &str, detail: &str) {
        eprintln!("{what}: {detail}");
        self.errors += 1;
    }

    fn compiler(&self, name: &str) -> Command {
        let mut command = match &self.options.clang_version {
            Some(version) => Command::new(format!("{name}-{version}")),
            None => Command::new(name),
        };
        command.arg(format!("--target={}-linux-gnu", self.options.arch));
        command
    }

    fn cxx(&self, include: &Path) -> Command {
        let mut command = if self.options.arch == "m68k" {
            Command::new("m68k-linux-gnu-g++")
        } else {
            self.compiler("clang++")
        };
        command.arg("-std=c++23").arg("-I").arg(include).args([
            "-D_GNU_SOURCE",
            "-D_FILE_OFFSET_BITS=64",
            "-D_TIME_BITS=64",
            "-D_REGEX_LARGE_OFFSETS",
            "-Wno-macro-redefined",
        ]);
        command
    }

    fn resources(&self) -> Result<String, Fault> {
        let out = output(self.compiler("clang").arg("-print-resource-dir"))?;
        if !out.status.success() {
            return Err(Fault(format!("clang has no resource directory: {}", lossy(&out.stderr))));
        }
        Ok(format!("{}/include", lossy(&out.stdout).trim()))
    }

    fn ignored(&self, what: &str, name: &str) -> bool {
        if what == "macros" && (name.starts_with('_') || name.starts_with("MLIBC_")) && name.ends_with("_H") {
            return true;
        }
        if self.config.at(&format!("forced_{what}")).has(name) {
            return false;
        }
        name.starts_with("__") || self.config.at(&format!("ignored_{what}")).has(name)
    }

    fn listed(&self, base: &Path, file: &str, directories: &str, files: &str) -> bool {
        base == self.options.reference
            && (self.config.at(directories).items().iter().any(|d| Path::new(file).starts_with(base.join(d.text())))
                || self.config.at(files).has(&relative(base, file)))
    }

    fn ignored_file(&self, base: &Path, file: &str) -> bool {
        !Path::new(file).starts_with(base)
            || self.listed(base, file, "base_ignored_directories", "base_ignored_files")
            || self.config.at("ignored_files").has(&relative(base, file))
            || self.config.at("includes").items().iter().any(|p| base.to_string_lossy().starts_with(p.text()))
    }

    fn skipped_file(&self, base: &Path, file: &str) -> bool {
        self.ignored_file(base, file) || self.listed(base, file, "base_skipped_directories", "base_skipped_files")
    }

    fn read(&mut self, base: &Path, resources: &str) -> Result<Headers, Fault> {
        let mut found = Headers::default();
        let files = match &self.options.file {
            Some(file) => vec![base.join(file)],
            None => headers_under(base)?,
        };
        let target = format!("{}-linux-gnu", self.options.arch);
        let mut args = vec![format!("-I{resources}")];
        args.extend(self.config.at("includes").items().iter().map(|p| format!("-I{}", p.text())));
        args.push(format!("-I{}", base.display()));
        args.push(format!("-I{}", base.join(&target).display()));
        args.push(format!("--target={target}"));
        args.extend(
            ["-D_GNU_SOURCE", "-D_FILE_OFFSET_BITS=64", "-D_TIME_BITS=64", "-Wno-macro-redefined"].map(String::from),
        );
        for file in files {
            let unit = match Unit::parse(&file, &args) {
                Ok(unit) => unit,
                Err(e) => {
                    self.error("parsing error", &format!("{}: {e}", file.display()));
                    continue;
                }
            };
            if self.skipped_file(base, &file.to_string_lossy()) {
                continue;
            }
            let diagnostics = unit.diagnostics();
            for d in &diagnostics {
                self.error("compile error", d);
            }
            if !diagnostics.is_empty() {
                return Err(Fault(format!("{} errors emitted", self.errors)));
            }
            if self.options.verbose {
                println!("{}", file.display());
            }
            self.walk(base, unit.cursor(), &mut found, 0);
        }
        Ok(found)
    }

    fn walk(&mut self, base: &Path, at: Cursor, found: &mut Headers, level: u32) {
        let location = at.location();
        if location.file.as_deref().is_some_and(|f| self.ignored_file(base, f)) || !no_system_includes(&location, level)
        {
            return;
        }
        let name = at.spelling();
        match at.kind() {
            cursor::TRANSLATION_UNIT => {
                for child in at.children() {
                    self.walk(base, child, found, level + 1);
                }
            }
            cursor::FUNCTION_DECL => {
                let name = at.mangled();
                if !name.starts_with("__") {
                    let arguments = at.arguments().into_iter().map(Cursor::ty).collect();
                    found.functions.set(&name, Function { result: at.result(), arguments, location });
                }
            }
            cursor::ENUM_DECL if !self.ignored("enums", &name) => {
                for x in at.children() {
                    found.enums.set(&x.spelling(), Constant::Enum { location: x.location() });
                }
            }
            cursor::MACRO_DEFINITION if !self.ignored("macros", &name) => {
                let first = at.tokens().into_iter().nth(1);
                found.macros.set(&name, Constant::Macro { first, location });
            }
            cursor::STRUCT_DECL if !self.ignored("structs", &name) && at.is_definition() => {
                found.structs.set(&name, layout(at));
            }
            cursor::UNION_DECL if !self.ignored("unions", &name) && at.is_definition() => {
                found.structs.set(&name, layout(at));
            }
            cursor::TYPEDEF_DECL if !self.ignored("typedefs", &name) => {
                let Some(&child) = at.children().first() else { return };
                found.typedefs.set(&name, layout(at));
                if child.kind() == cursor::TYPE_REF {
                    let of = child.spelling();
                    if let Some(s) = found.structs.get(of.strip_prefix("struct ").unwrap_or(&of)).cloned() {
                        found.structs.set(&name, s);
                    }
                }
            }
            cursor::ENUM_DECL
            | cursor::MACRO_DEFINITION
            | cursor::STRUCT_DECL
            | cursor::UNION_DECL
            | cursor::TYPEDEF_DECL
            | cursor::INCLUSION_DIRECTIVE
            | cursor::STATIC_ASSERT
            | cursor::UNEXPOSED_DECL
            | cursor::MACRO_EXPANSION
            | cursor::VAR_DECL => {}
            _ => self.error("unhandled cursor type", &format!("{} {name} {location}", at.kind_name())),
        }
    }

    fn see(&self, ty: Type) -> Seen {
        let spelled = ty.spelling();
        let name = plain(&spelled).to_owned();
        let mut seen = Seen { ty, kind: ty.kind(), name, same_as: None };
        match ty.kind() {
            kind::ELABORATED | kind::RECORD => {
                if let Some(to) = self.config.at("map_record_to_struct").pair(&seen.name) {
                    seen.same_as = Some(plain(to).to_owned());
                    if ty.kind() == kind::RECORD {
                        seen.kind = kind::POINTER;
                    }
                }
            }
            kind::POINTER => {
                let pointee = ty.pointee().spelling();
                if let Some(to) = self.config.at("equivalent_structs").pair(plain(&pointee)) {
                    seen.same_as = Some(format!("{} *", plain(to)));
                }
            }
            _ => {}
        }
        seen
    }

    fn pointee(&mut self, of: &Seen) -> Option<Seen> {
        match of.kind {
            kind::POINTER => Some(self.see(of.ty.pointee())),
            kind::INCOMPLETE_ARRAY | kind::CONSTANT_ARRAY | kind::VARIABLE_ARRAY => Some(self.see(of.ty.element())),
            kind::ELABORATED => None,
            other => {
                self.error("unhandled pointee resolution", &Type::kind_name(other));
                None
            }
        }
    }

    fn same(&mut self, a: &Seen, b: &Seen) -> bool {
        const ARRAYS: [i32; 3] = [kind::INCOMPLETE_ARRAY, kind::CONSTANT_ARRAY, kind::VARIABLE_ARRAY];
        if a.kind != b.kind {
            if ARRAYS.contains(&a.kind) || ARRAYS.contains(&b.kind) {
                let (a, b) = (self.pointee(a), self.pointee(b));
                return a.zip(b).is_some_and(|(a, b)| self.same(&a, &b));
            }
            return (a.kind == kind::ELABORATED || b.kind == kind::ELABORATED)
                && a.ty.size() == b.ty.size()
                && a.ty.align() == b.ty.align();
        }
        a.name == b.name || a.same_as.as_ref() == Some(&b.name) || a.same_as == b.same_as
    }

    fn print(&mut self, title: &str, lines: &[String]) {
        self.errors += lines.len() as u32;
        if !lines.is_empty() {
            println!("\n{title}:");
            for line in lines {
                println!("\t{line}");
            }
        }
    }

    fn report(&mut self, a: &Headers, mut b: Headers) -> Result<(), Fault> {
        if self.options.signatures {
            self.signatures(a, &b);
        }
        if self.options.missing {
            self.missing(a, &b);
        }
        if self.options.structs {
            self.structs(a, &mut b);
        }
        if self.options.typedefs {
            self.typedefs(a, &b);
        }
        if self.options.macros {
            self.macros(a, &b)?;
        }
        Ok(())
    }

    fn signatures(&mut self, a: &Headers, b: &Headers) {
        let mut lines = Vec::new();
        for name in a.functions.sorted() {
            let (Some(f), Some(g)) = (a.functions.get(name), b.functions.get(name)) else { continue };
            let (x, y) = (self.see(f.result.canonical()), self.see(g.result.canonical()));
            if !self.same(&x, &y) && f.result.spelling() != g.result.spelling() {
                lines.push(format!("{name}: mismatched return type ({} vs. {})", x.name, y.name));
            }
            if f.arguments.len() != g.arguments.len() {
                lines.push(format!(
                    "{name}: argument count mismatch ({} vs. {})",
                    f.arguments.len(),
                    g.arguments.len()
                ));
            }
            for (i, (s, t)) in f.arguments.iter().zip(&g.arguments).enumerate() {
                let (x, y) = (self.see(*s), self.see(*t));
                if self.same(&x, &y) {
                    continue;
                }
                let (cx, cy) = (self.see(s.canonical()), self.see(t.canonical()));
                if !self.same(&cx, &cy) {
                    lines.push(format!(
                        "{name}: mismatched type for argument at position {} ({} ({}) vs. {} ({}))",
                        i + 1,
                        x.name,
                        Type::kind_name(x.kind),
                        y.name,
                        Type::kind_name(y.kind)
                    ));
                }
            }
        }
        let names: BTreeSet<_> = a.functions.sorted().into_iter().chain(b.functions.sorted()).collect();
        self.print(&format!("checking {} functions for signature mismatches", names.len()), &lines);
    }

    fn missing(&self, a: &Headers, b: &Headers) {
        let only = |x: &Headers, y: &Headers, path: &Path| {
            let names = x.functions.sorted();
            let names: Vec<_> = names.into_iter().filter(|n| !y.functions.has(n)).collect();
            if !names.is_empty() {
                println!("\n{} symbols only defined in {}:", names.len(), path.display());
            }
            for n in names {
                if let Some(f) = x.functions.get(n) {
                    println!("{n} defined in {}", f.location);
                }
            }
        };
        if self.options.verbose {
            only(a, b, &self.options.reference);
        }
        only(b, a, &self.options.mlibc);
    }

    fn structs(&mut self, a: &Headers, b: &mut Headers) {
        for (x, y) in self.config.at("equivalent_structs").items().iter().flat_map(Value::entries) {
            let x = x.strip_prefix("struct ").unwrap_or(x);
            let y = y.text().strip_prefix("struct ").unwrap_or(y.text());
            if !a.structs.has(x)
                || self.ignored("structs", x)
                || self.ignored("structs", y)
                || (a.typedefs.has(x) && self.ignored("typedefs", x))
                || self.ignored("typedefs", y)
            {
                continue;
            }
            if let Some(s) = b.structs.get(y).cloned() {
                b.structs.set(x, s);
            }
        }
        let common: Vec<_> = a.structs.sorted().into_iter().filter(|n| b.structs.has(n)).collect();
        let mut lines = Vec::new();
        for name in &common {
            if self.ignored("typedefs", name) {
                continue;
            }
            if let (Some(x), Some(y)) = (a.structs.get(name), b.structs.get(name)) {
                differences(name, x, y, false, &mut lines);
            }
        }
        self.print(&format!("checking {} structs for size/alignment mismatches", common.len()), &lines);
    }

    fn typedefs(&mut self, a: &Headers, b: &Headers) {
        let common: Vec<_> = a.typedefs.sorted().into_iter().filter(|n| b.typedefs.has(n)).collect();
        let mut lines = Vec::new();
        for name in &common {
            if (a.structs.has(name) || b.structs.has(name)) && self.ignored("structs", name) {
                continue;
            }
            if let (Some(x), Some(y)) = (a.typedefs.get(name), b.typedefs.get(name)) {
                differences(name, x, y, true, &mut lines);
            }
        }
        self.print(&format!("checking {} typedefs for size/alignment mismatches", common.len()), &lines);
    }

    fn macros(&mut self, a: &Headers, b: &Headers) -> Result<(), Fault> {
        let scratch = Scratch::new()?;
        let (mut from_a, mut from_b, mut tested) = (Vec::new(), Vec::new(), Vec::new());
        for (name, constant) in b.constants() {
            let other = a.constant(name);
            if let Some(file) = other.and_then(|o| o.location().file.as_deref()) {
                let header = relative(&self.options.reference, file);
                if !from_a.contains(&header) && !self.skipped_file(&self.options.reference, file) {
                    from_a.push(header);
                }
            }
            if let Some(file) = &constant.location().file {
                let header = relative(&self.options.mlibc, file);
                if !from_b.contains(&header) {
                    from_b.push(header);
                }
            }
            let printable = match constant {
                Constant::Macro { first, .. } => first.as_ref().is_some_and(|t| t.kind == token::LITERAL),
                Constant::Enum { .. } => !self.ignored("enum_constants", name),
            };
            if other.is_some() && printable {
                tested.push(name);
            }
        }
        let mut printed = Vec::new();
        for (side, base, headers) in
            [("a", &self.options.reference, &from_a), ("b", &self.options.mlibc, &from_b)]
        {
            printed.push(self.values(&scratch, side, base, headers, &tested)?);
        }
        let [x, y] = [&scratch.0.join("a.out"), &scratch.0.join("b.out")];
        write(x, &printed[0])?;
        write(y, &printed[1])?;
        let diff = lossy(&output(Command::new("diff").arg(x).arg(y))?.stdout);
        if !diff.trim().is_empty() {
            println!("\ndiff of macro definitions:\n{}", diff.trim());
            self.errors += diff.lines().filter(|l| l.starts_with("< ")).count() as u32;
        }
        Ok(())
    }

    fn values(
        &mut self,
        scratch: &Scratch,
        side: &str,
        base: &Path,
        headers: &[String],
        tested: &[&str],
    ) -> Result<String, Fault> {
        let scripts = self
            .options
            .config
            .parent()
            .unwrap_or(Path::new("."))
            .canonicalize()
            .map_err(|e| Fault(format!("{}: {e}", self.options.config.display())))?;
        let mut includes = format!("#include \"{}/linux-headers.h\"\n", scripts.display());
        for h in headers {
            let _ = writeln!(includes, "#include <{h}>");
        }
        let mut primary = includes.clone();
        for name in tested {
            let _ = writeln!(primary, "const auto __v_{name} = {name};");
        }
        let path = |name: &str| scratch.0.join(format!("{side}-{name}"));
        write(&path("primary.hpp"), &primary)?;
        let expanded = output(
            self.cxx(base).args(["-E", "-nostdlib", "-o"]).arg(path("expanded.hpp")).arg(path("primary.hpp")),
        )?;
        if !expanded.status.success() {
            let why = format!("{}: {}", base.display(), lossy(&expanded.stderr));
            return Err(Fault(format!("preprocessing the macro list failed: {why}")));
        }
        let expanded = std::fs::read_to_string(path("expanded.hpp")).map_err(|e| Fault(e.to_string()))?;
        let mut source = includes;
        source.push_str(&definitions(&expanded));
        let _ = writeln!(source, "#include \"{}/to_integral.hpp\"\nint main() {{", scripts.display());
        for name in tested {
            let _ = writeln!(source, "\tmacro_print(\"{name}\", __v_{name});");
        }
        source.push_str("\treturn 0;\n}\n");
        write(&path("print.cpp"), &source)?;
        let built = output(self.cxx(base).arg("-o").arg(path("print")).arg(path("print.cpp")))?;
        if !built.status.success() {
            let why = format!("{}: {}", base.display(), lossy(&built.stderr));
            return Err(Fault(format!("compiling the macro test failed: {why}")));
        }
        let mut run = if self.options.arch == "x86_64" {
            Command::new(path("print"))
        } else {
            let mut qemu = Command::new(format!("qemu-{}", self.options.arch));
            if let Some(library_path) = &self.options.library_path {
                qemu.args(["-L", library_path]);
            }
            qemu.arg(path("print"));
            qemu
        };
        let ran = output(&mut run)?;
        if !ran.status.success() {
            self.error("running the macro test failed", &format!("{}: {}", base.display(), ran.status));
        }
        Ok(lossy(&ran.stdout))
    }
}

fn definitions(expanded: &str) -> String {
    let mut kept = String::new();
    let mut inside = false;
    for line in expanded.lines() {
        if line.starts_with("const auto __v_") || (inside && !line.trim_start().starts_with('#')) {
            kept.push_str(line);
            kept.push('\n');
            inside = !line.trim_end().ends_with(';');
        }
    }
    kept
}

fn layout(at: Cursor) -> Layout {
    Layout { align: at.ty().align(), size: at.ty().size(), location: at.location() }
}

fn differences(name: &str, x: &Layout, y: &Layout, complete: bool, lines: &mut Vec<String>) {
    for (what, p, q) in [("alignment", x.align, y.align), ("size", x.size, y.size)] {
        if p != q && (!complete || (p > 0 && q > 0)) {
            lines.push(format!("{name}: {what} {p} vs. {q} ({}, {})", x.location, y.location));
        }
    }
}

fn output(command: &mut Command) -> Result<Output, Fault> {
    command.output().map_err(|e| Fault(format!("{}: {e}", command.get_program().to_string_lossy())))
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn write(path: &Path, text: &str) -> Result<(), Fault> {
    std::fs::write(path, text).map_err(|e| Fault(format!("{}: {e}", path.display())))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, Fault> {
        let path = std::env::temp_dir().join(format!("abi-compare-{}", std::process::id()));
        std::fs::create_dir(&path).map_err(|e| Fault(format!("{}: {e}", path.display())))?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
