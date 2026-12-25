use std::path::{Path, PathBuf};
use std::process::Command;

use crate::clang::{Cursor, Token, Type, Unit, cursor, kind, token};
use crate::config::Value;
use crate::{Fault, headers_under, no_system_includes, relative};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    Functions,
    Structs,
    Unions,
}

impl Block {
    fn opening(self) -> &'static str {
        match self {
            Self::Functions => "extern \"C\" {",
            Self::Structs => "s! {",
            Self::Unions => "s_no_extra_traits! {",
        }
    }
}

struct Generator {
    config: Value,
    out: String,
    errors: u32,
    open: Option<Block>,
    functions: Vec<String>,
    macros: Vec<String>,
    types: Vec<String>,
    structs: Vec<String>,
}

pub fn run(scripts: &Path, headers: &Path, compiler: &str, file: Option<PathBuf>) -> Result<(String, u32), Fault> {
    let config = Value::read(&scripts.join("rust-libc-config.yml"))?;
    let header = scripts.join("rust-libc-header.rs");
    let out = std::fs::read_to_string(&header).map_err(|e| Fault(format!("{}: {e}", header.display())))?;
    let mut args = vec![format!("-I{}", compiler_headers(compiler)?.display())];
    args.extend(config.at("includes").items().iter().map(|p| format!("-I{}", p.text())));
    args.push(format!("-I{}", headers.display()));
    args.push("-D_GNU_SOURCE".to_owned());
    let mut g = Generator {
        config,
        out,
        errors: 0,
        open: None,
        functions: Vec::new(),
        macros: Vec::new(),
        types: Vec::new(),
        structs: Vec::new(),
    };
    let files = match file {
        Some(file) => vec![headers.join(file)],
        None => headers_under(headers)?,
    };
    for file in files {
        if g.ignored_file(headers, &file.to_string_lossy()) {
            continue;
        }
        let unit = match Unit::parse(&file, &args) {
            Ok(unit) => unit,
            Err(e) => {
                g.error("parsing error", &format!("{}: {e}", file.display()));
                continue;
            }
        };
        let diagnostics = unit.diagnostics();
        for d in &diagnostics {
            g.error("compile error", d);
        }
        if !diagnostics.is_empty() {
            return Err(Fault(format!("{} errors emitted", g.errors)));
        }
        g.emit("");
        g.walk(headers, unit.cursor(), 0);
        g.within(None);
    }
    Ok((g.out, g.errors))
}

fn compiler_headers(compiler: &str) -> Result<PathBuf, Fault> {
    let out = Command::new(compiler)
        .arg("-print-search-dirs")
        .output()
        .map_err(|e| Fault(format!("{compiler}: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let install = text
        .lines()
        .find_map(|l| l.strip_prefix("install:"))
        .ok_or_else(|| Fault(format!("{compiler} does not say where its headers are")))?;
    let path = Path::new(install.trim()).join("include");
    path.canonicalize().map_err(|e| Fault(format!("{}: {e}", path.display())))
}

fn escaped(name: &str) -> String {
    if matches!(name, "type" | "in") { format!("r#{name}") } else { name.to_owned() }
}

fn name_of(c: Cursor) -> String {
    let d = c.ty().declaration();
    if d.is_null() || !d.is_anonymous() {
        return escaped(&c.display_name());
    }
    let at = d.location();
    let file = at.file.unwrap_or_default();
    let stem = Path::new(&file).file_stem().unwrap_or_default().to_string_lossy().into_owned();
    format!("anon_{stem}_line{}", at.line)
}

fn is_va_list(ty: Type) -> bool {
    ty.kind() == kind::ELABORATED && ty.declaration().display_name() == "__builtin_va_list"
}

fn is_number(text: &str) -> bool {
    text.strip_prefix("0x").unwrap_or(text).chars().all(|c| c.is_ascii_hexdigit())
}

fn number(literal: &str) -> (String, Option<(&'static str, bool)>) {
    const SUFFIXES: [(&str, &str, bool); 5] =
        [("ULL", "longlong", true), ("LL", "longlong", false), ("UL", "long", true), ("L", "long", false), ("U", "int", true)];
    let (mut digits, mut ty) = (literal, None);
    for (suffix, name, unsigned) in SUFFIXES {
        if let Some(rest) = literal.strip_suffix(suffix).filter(|r| is_number(r)) {
            (digits, ty) = (rest, Some((name, unsigned)));
            break;
        }
    }
    if is_number(digits) && digits.starts_with('0') && !digits.starts_with("0x") && digits != "0" {
        return (format!("0o{}", &digits[1..]), ty);
    }
    (digits.to_owned(), ty)
}

impl Generator {
    fn emit(&mut self, line: &str) {
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn error(&mut self, what: &str, detail: &str) {
        eprintln!("{what}: {detail}");
        self.errors += 1;
    }

    fn within(&mut self, block: Option<Block>) {
        if self.open == block {
            return;
        }
        if self.open.is_some() {
            self.emit("}");
        }
        if let Some(block) = block {
            self.emit(block.opening());
        }
        self.open = block;
    }

    fn ignored(&self, what: &str, done: &[String], name: &str) -> bool {
        if (what == "macros" && name.starts_with('_') && name.ends_with("_H")) || done.iter().any(|d| d == name) {
            return true;
        }
        if self.config.at(&format!("forced_{what}")).has(name) {
            return false;
        }
        name.starts_with("__") || self.config.at(&format!("ignored_{what}")).has(name)
    }

    fn ignored_file(&self, base: &Path, file: &str) -> bool {
        !Path::new(file).starts_with(base) || self.config.at("ignored_files").has(&relative(base, file))
    }

    fn pointer(&mut self, c: Cursor, pointee: Type) -> String {
        if pointee.kind() == kind::FUNCTION_PROTO {
            let args: Vec<_> = pointee.arguments().into_iter().map(|a| self.ty(c, a, false)).collect();
            let result = self.ty(c, pointee.result(), false);
            let result = if result == "c_void" { String::new() } else { format!(" -> {result}") };
            let signature = format!("extern \"C\" fn({}){result}", args.join(", "));
            return if self.config.at("force_raw_function_pointer").has(&c.parent().spelling()) {
                signature
            } else {
                format!("Option<unsafe {signature}>")
            };
        }
        let mut prefix = String::from(if pointee.spelling().starts_with("const") { "*const " } else { "*mut " });
        let mut of = pointee;
        while of.kind() == kind::POINTER {
            prefix.push_str("*mut ");
            of = of.pointee();
        }
        let spelled = of.spelling();
        let name = spelled.strip_prefix("const ").unwrap_or(&spelled);
        let words: Vec<_> = name.split(' ').collect();
        let named = match words[..] {
            ["char", ..] => "c_char".to_owned(),
            ["struct", x, ..] if self.config.at("force_local_type").has(x) => x.to_owned(),
            ["struct", x, ..] => format!("crate::{x}"),
            ["int", ..] => "c_int".to_owned(),
            ["unsigned", "char", ..] => "c_uchar".to_owned(),
            ["unsigned", "short", ..] => "c_ushort".to_owned(),
            ["unsigned", "int", ..] => "c_uint".to_owned(),
            ["unsigned", "long", ..] => "c_ulong".to_owned(),
            ["unsigned", ..] => {
                self.error("unhandled unsigned type", &format!("'{name}'"));
                name.to_owned()
            }
            ["void", ..] => "c_void".to_owned(),
            ["double", ..] => "c_double".to_owned(),
            _ => format!("crate::{name}"),
        };
        prefix + &named
    }

    fn ty(&mut self, c: Cursor, ty: Type, arrays_decay: bool) -> String {
        let name = match ty.kind() {
            kind::VOID => "c_void",
            kind::LONG => "c_long",
            kind::LONGLONG => "c_longlong",
            kind::UINT => "c_uint",
            kind::INT => "c_int",
            kind::ULONG => "c_ulong",
            kind::ULONGLONG => "c_ulonglong",
            kind::USHORT => "c_ushort",
            kind::SHORT => "c_short",
            kind::CHAR_S => "c_char",
            kind::UCHAR => "c_uchar",
            kind::DOUBLE => "c_double",
            kind::LONGDOUBLE => "c_longdouble",
            kind::FLOAT => "c_float",
            kind::RECORD => "",
            kind::CONSTANT_ARRAY if arrays_decay => return self.pointer(c, ty.element()),
            kind::CONSTANT_ARRAY => return format!("[{}; {}]", self.ty(c, ty.element(), false), ty.elements()),
            kind::INCOMPLETE_ARRAY => return format!("*mut {}", self.ty(c, ty.element(), false)),
            kind::POINTER => return self.pointer(c, ty.pointee()),
            kind::TYPEDEF => return ty.spelling(),
            kind::ELABORATED if is_va_list(ty) => "*mut c_char",
            kind::ELABORATED if c.is_anonymous() => return format!("crate::{}", name_of(c)),
            kind::ELABORATED => {
                let declared = ty.declaration().display_name();
                match declared.as_str() {
                    "uint8_t" | "__mlibc_uint8" => "u8",
                    "int8_t" | "__mlibc_int8" => "i8",
                    "uint16_t" | "__mlibc_uint16" => "u16",
                    "int16_t" | "__mlibc_int16" => "i16",
                    "uint32_t" | "__mlibc_uint32" => "u32",
                    "int32_t" | "__mlibc_int32" => "i32",
                    "uint64_t" | "__mlibc_uint64" => "u64",
                    "int64_t" | "__mlibc_int64" => "i64",
                    "intptr_t" | "__mlibc_intptr" => "isize",
                    "__mlibc_size" => "usize",
                    _ => return format!("crate::{declared}"),
                }
            }
            other => {
                self.error("unhandled type", &format!("{} '{}'", Type::kind_name(other), ty.spelling()));
                return ty.spelling();
            }
        };
        name.to_owned()
    }

    fn constant(&mut self, name: &str, tokens: &[Token]) {
        if tokens.is_empty() {
            return;
        }
        let (mut text, mut of, mut unsigned) = (String::new(), "int", false);
        for (i, t) in tokens.iter().enumerate() {
            of = "int";
            match t.kind {
                token::PUNCTUATION if matches!(t.text.as_str(), "(" | ")") => {
                    if i != 0 && i != tokens.len() - 1 {
                        text.push_str(&t.text);
                    }
                }
                token::PUNCTUATION if t.text == "-" => {
                    text.push('-');
                    unsigned = false;
                }
                token::LITERAL | token::IDENTIFIER | token::PUNCTUATION => {
                    let (digits, ty) = number(&t.text);
                    text.push_str(&digits);
                    if let Some((name, sign)) = ty {
                        (of, unsigned) = (name, sign);
                    }
                }
                _ => {
                    self.error("unexpected token", &format!("'{}' in macro '{name}'", t.text));
                    break;
                }
            }
        }
        if self.ignored("macros", &self.macros, name) {
            return;
        }
        let forced = self.config.at("force_macro_type").entries().iter().find(|(_, of)| of.has(name));
        let ty = forced
            .map_or_else(|| format!("c_{}{of}", if unsigned { "u" } else { "" }), |(ty, _)| ty.clone());
        self.emit(&format!("pub const {name}: {ty} = {text};"));
        self.macros.push(name.to_owned());
    }

    fn field(&mut self, of: Cursor, c: Cursor, inner: &mut Vec<Cursor>) {
        let name = c.display_name();
        let forced = self
            .config
            .at("force_struct_member_type")
            .at(&name_of(of))
            .items()
            .iter()
            .find(|m| m.at("name").text() == name)
            .cloned();
        if let Some(forced) = forced {
            if let Some(ty) = forced.get("type") {
                let to = forced.get("rename-to").map_or(name.as_str(), Value::text);
                self.emit(&format!("\t\tpub {}: {},", escaped(to), ty.text()));
                if inner.last().is_some_and(|i| i.usr() == c.ty().declaration().usr()) {
                    inner.pop();
                }
            } else if let Some(members) = forced.get("replace") {
                for m in members.items() {
                    self.emit(&format!("\t\tpub {}: {},", m.at("name").text(), m.at("type").text()));
                }
            } else {
                self.error("invalid configuration", &format!("missing info for override for struct '{name}'"));
            }
            return;
        }
        let ty = if c.is_anonymous() { name_of(c) } else { self.ty(c, c.ty(), false) };
        self.emit(&format!("\t\tpub {}: {ty},", escaped(&name)));
    }

    fn data(&mut self, at: Cursor, level: u32) {
        let name = name_of(at);
        let children = at.children();
        if children.is_empty() && !self.config.at("forced_empty_structs").has(&name) {
            return;
        }
        match at.kind() {
            cursor::STRUCT_DECL => {
                self.within(Some(Block::Structs));
                if children.iter().any(|m| m.kind() == cursor::PACKED_ATTR) {
                    self.emit("\t#[repr(packed)]");
                }
                self.emit(&format!("\tpub struct {name} {{"));
            }
            cursor::UNION_DECL => {
                self.within(Some(Block::Unions));
                self.emit("\t#[repr(C)]");
                self.emit(&format!("\tpub union {name} {{"));
            }
            cursor::ENUM_DECL => {
                self.within(None);
                if at.ty().declaration().is_anonymous() && level == 1 {
                    return;
                }
                self.emit(&format!("pub enum {name} {{"));
            }
            _ => {
                self.error("unhandled data struct kind", &at.kind_name());
                return;
            }
        }
        self.structs.push(name.clone());
        let mut inner = Vec::new();
        if self.config.at("force_struct_zero_fill").has(&name) {
            self.emit("\t\t#[doc(hidden)]");
            self.emit(&format!("\t\tsize: [u8; {}],", at.ty().size()));
        } else {
            for c in children {
                match c.kind() {
                    cursor::FIELD_DECL => self.field(at, c, &mut inner),
                    cursor::STRUCT_DECL | cursor::UNION_DECL => inner.push(c),
                    cursor::ENUM_CONSTANT_DECL => {
                        self.emit(&format!("\t\t{} = {},", c.display_name(), c.enum_value()));
                    }
                    cursor::PACKED_ATTR | cursor::ALIGNED_ATTR => {}
                    _ => self.error("unhandled member", &format!("{} in {name}", c.kind_name())),
                }
            }
        }
        self.emit("\t}");
        if at.kind() == cursor::ENUM_DECL {
            self.emit(&format!("impl Copy for {name} {{}}"));
            self.emit(&format!("impl Clone for {name} {{\n\tfn clone(&self) -> {name} {{\n\t\t*self\n\t}}\n}}"));
        }
        for s in inner {
            self.data(s, level + 1);
        }
    }

    fn function(&mut self, at: Cursor) {
        let mut args = Vec::new();
        for (i, c) in at.arguments().into_iter().enumerate() {
            let ty = self.ty(c, c.ty(), true);
            let name = match c.display_name() {
                name if !name.is_empty() => name,
                _ if is_va_list(c.ty()) => "arg_list".to_owned(),
                _ => format!("arg{i}"),
            };
            if !ty.is_empty() {
                args.push(format!("{}: {ty}", escaped(&name)));
            }
        }
        if at.ty().is_variadic() {
            args.push("...".to_owned());
        }
        let result = self.ty(at, at.ty().result(), false);
        let result = if result == "c_void" { String::new() } else { format!(" -> {result}") };
        self.within(Some(Block::Functions));
        self.emit(&format!("\tpub fn {}({}){result};", at.spelling(), args.join(", ")));
        self.functions.push(at.spelling());
    }

    fn walk(&mut self, base: &Path, at: Cursor, level: u32) {
        let location = at.location();
        if location.file.as_deref().is_some_and(|f| self.ignored_file(base, f)) || !no_system_includes(&location, level)
        {
            return;
        }
        let block = match at.kind() {
            cursor::FUNCTION_DECL => Block::Functions,
            _ => Block::Structs,
        };
        if self.open != Some(block) {
            self.within(None);
        }
        let name = at.display_name();
        match at.kind() {
            cursor::TRANSLATION_UNIT => {
                for c in at.children() {
                    self.walk(base, c, level + 1);
                }
            }
            cursor::MACRO_DEFINITION => {
                if !self.ignored("macros", &[], &name) {
                    self.within(None);
                    self.constant(&name, at.tokens().get(1..).unwrap_or_default());
                }
            }
            cursor::STRUCT_DECL if !self.ignored("structs", &self.structs, &name) => self.data(at, level),
            cursor::UNION_DECL if !self.ignored("unions", &self.structs, &name) => self.data(at, level),
            cursor::ENUM_DECL if !self.ignored("enums", &self.structs, &name) => self.data(at, level),
            cursor::TYPEDEF_DECL if !self.ignored("types", &self.types, &name) => {
                let underlying = self.ty(at, at.underlying(), false);
                let declared = at.underlying().declaration();
                if !declared.is_null() && declared.location().file.is_some() {
                    self.walk(base, declared, level);
                }
                if !self.structs.contains(&name) {
                    self.within(None);
                    self.emit(&format!("pub type {name} = {underlying};"));
                }
                self.types.push(name);
            }
            cursor::FUNCTION_DECL if !self.ignored("functions", &self.functions, &at.spelling()) => self.function(at),
            cursor::VAR_DECL if !self.ignored("var_declarations", &[], &at.spelling()) => {
                self.error("unhandled variable", &at.spelling());
            }
            cursor::STRUCT_DECL
            | cursor::UNION_DECL
            | cursor::ENUM_DECL
            | cursor::TYPEDEF_DECL
            | cursor::FUNCTION_DECL
            | cursor::VAR_DECL
            | cursor::INCLUSION_DIRECTIVE
            | cursor::STATIC_ASSERT
            | cursor::UNEXPOSED_DECL
            | cursor::MACRO_EXPANSION => {}
            _ => self.error("unhandled cursor type", &format!("{} {name} {location}", at.kind_name())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::number;

    #[test]
    fn numbers_lose_their_suffix_and_octal_gains_a_prefix() {
        assert_eq!(number("0x10UL"), ("0x10".into(), Some(("long", true))));
        assert_eq!(number("7ULL"), ("7".into(), Some(("longlong", true))));
        assert_eq!(number("0644"), ("0o644".into(), None));
        assert_eq!(number("0"), ("0".into(), None));
        assert_eq!(number("SIGNAL"), ("SIGNAL".into(), None));
        assert_eq!(number("|"), ("|".into(), None));
    }
}
