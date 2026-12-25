use std::ffi::{CStr, CString, c_char, c_int, c_longlong, c_uint, c_ulonglong, c_void};
use std::path::Path;
use std::ptr;

pub mod cursor {
    pub const UNEXPOSED_DECL: i32 = 1;
    pub const STRUCT_DECL: i32 = 2;
    pub const UNION_DECL: i32 = 3;
    pub const ENUM_DECL: i32 = 5;
    pub const FIELD_DECL: i32 = 6;
    pub const ENUM_CONSTANT_DECL: i32 = 7;
    pub const FUNCTION_DECL: i32 = 8;
    pub const VAR_DECL: i32 = 9;
    pub const TYPEDEF_DECL: i32 = 20;
    pub const TYPE_REF: i32 = 43;
    pub const TRANSLATION_UNIT: i32 = 350;
    pub const PACKED_ATTR: i32 = 408;
    pub const ALIGNED_ATTR: i32 = 441;
    pub const MACRO_DEFINITION: i32 = 501;
    pub const MACRO_EXPANSION: i32 = 502;
    pub const INCLUSION_DIRECTIVE: i32 = 503;
    pub const STATIC_ASSERT: i32 = 602;
}

pub mod kind {
    pub const VOID: i32 = 2;
    pub const UCHAR: i32 = 5;
    pub const USHORT: i32 = 8;
    pub const UINT: i32 = 9;
    pub const ULONG: i32 = 10;
    pub const ULONGLONG: i32 = 11;
    pub const CHAR_S: i32 = 13;
    pub const SHORT: i32 = 16;
    pub const INT: i32 = 17;
    pub const LONG: i32 = 18;
    pub const LONGLONG: i32 = 19;
    pub const FLOAT: i32 = 21;
    pub const DOUBLE: i32 = 22;
    pub const LONGDOUBLE: i32 = 23;
    pub const POINTER: i32 = 101;
    pub const RECORD: i32 = 105;
    pub const ENUM: i32 = 106;
    pub const TYPEDEF: i32 = 107;
    pub const FUNCTION_PROTO: i32 = 111;
    pub const CONSTANT_ARRAY: i32 = 112;
    pub const INCOMPLETE_ARRAY: i32 = 114;
    pub const VARIABLE_ARRAY: i32 = 115;
    pub const ELABORATED: i32 = 119;
}

pub mod token {
    pub const PUNCTUATION: i32 = 0;
    pub const IDENTIFIER: i32 = 2;
    pub const LITERAL: i32 = 3;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawCursor {
    kind: c_int,
    xdata: c_int,
    data: [*const c_void; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawType {
    kind: c_int,
    data: [*mut c_void; 2],
}

#[repr(C)]
struct RawString {
    data: *const c_void,
    flags: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawLocation {
    ptr: [*const c_void; 2],
    int: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawRange {
    ptr: [*const c_void; 2],
    begin: c_uint,
    end: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawToken {
    int: [c_uint; 4],
    ptr: *mut c_void,
}

type Visitor = extern "C" fn(RawCursor, RawCursor, *mut c_void) -> c_int;

#[link(name = "clang")]
unsafe extern "C" {
    fn clang_createIndex(exclude_pch: c_int, diagnostics: c_int) -> *mut c_void;
    fn clang_parseTranslationUnit2(
        index: *mut c_void,
        file: *const c_char,
        args: *const *const c_char,
        count: c_int,
        unsaved: *mut c_void,
        unsaved_count: c_uint,
        options: c_uint,
        out: *mut *mut c_void,
    ) -> c_int;
    fn clang_getTranslationUnitCursor(unit: *mut c_void) -> RawCursor;
    fn clang_Cursor_getTranslationUnit(cursor: RawCursor) -> *mut c_void;
    fn clang_getNumDiagnostics(unit: *mut c_void) -> c_uint;
    fn clang_getDiagnostic(unit: *mut c_void, index: c_uint) -> *mut c_void;
    fn clang_defaultDiagnosticDisplayOptions() -> c_uint;
    fn clang_formatDiagnostic(diagnostic: *mut c_void, options: c_uint) -> RawString;
    fn clang_disposeDiagnostic(diagnostic: *mut c_void);
    fn clang_getCString(string: RawString) -> *const c_char;
    fn clang_disposeString(string: RawString);
    fn clang_visitChildren(parent: RawCursor, visitor: Visitor, data: *mut c_void) -> c_uint;
    fn clang_getCursorSpelling(cursor: RawCursor) -> RawString;
    fn clang_getCursorDisplayName(cursor: RawCursor) -> RawString;
    fn clang_getCursorKindSpelling(kind: c_int) -> RawString;
    fn clang_getCursorUSR(cursor: RawCursor) -> RawString;
    fn clang_Cursor_getMangling(cursor: RawCursor) -> RawString;
    fn clang_Cursor_isNull(cursor: RawCursor) -> c_int;
    fn clang_Cursor_isAnonymous(cursor: RawCursor) -> c_uint;
    fn clang_isCursorDefinition(cursor: RawCursor) -> c_uint;
    fn clang_getCursorSemanticParent(cursor: RawCursor) -> RawCursor;
    fn clang_getCursorLocation(cursor: RawCursor) -> RawLocation;
    fn clang_getCursorExtent(cursor: RawCursor) -> RawRange;
    fn clang_getExpansionLocation(
        location: RawLocation,
        file: *mut *mut c_void,
        line: *mut c_uint,
        column: *mut c_uint,
        offset: *mut c_uint,
    );
    fn clang_getFileName(file: *mut c_void) -> RawString;
    fn clang_getCursorType(cursor: RawCursor) -> RawType;
    fn clang_getCursorResultType(cursor: RawCursor) -> RawType;
    fn clang_getTypedefDeclUnderlyingType(cursor: RawCursor) -> RawType;
    fn clang_getEnumDeclIntegerType(cursor: RawCursor) -> RawType;
    fn clang_getEnumConstantDeclValue(cursor: RawCursor) -> c_longlong;
    fn clang_getEnumConstantDeclUnsignedValue(cursor: RawCursor) -> c_ulonglong;
    fn clang_Cursor_getNumArguments(cursor: RawCursor) -> c_int;
    fn clang_Cursor_getArgument(cursor: RawCursor, index: c_uint) -> RawCursor;
    fn clang_getTypeSpelling(ty: RawType) -> RawString;
    fn clang_getTypeKindSpelling(kind: c_int) -> RawString;
    fn clang_getCanonicalType(ty: RawType) -> RawType;
    fn clang_getPointeeType(ty: RawType) -> RawType;
    fn clang_getArrayElementType(ty: RawType) -> RawType;
    fn clang_getNumElements(ty: RawType) -> c_longlong;
    fn clang_getTypeDeclaration(ty: RawType) -> RawCursor;
    fn clang_Type_getSizeOf(ty: RawType) -> c_longlong;
    fn clang_Type_getAlignOf(ty: RawType) -> c_longlong;
    fn clang_getResultType(ty: RawType) -> RawType;
    fn clang_getNumArgTypes(ty: RawType) -> c_int;
    fn clang_getArgType(ty: RawType, index: c_uint) -> RawType;
    fn clang_isFunctionTypeVariadic(ty: RawType) -> c_uint;
    fn clang_tokenize(unit: *mut c_void, range: RawRange, tokens: *mut *mut RawToken, count: *mut c_uint);
    fn clang_getTokenKind(token: RawToken) -> c_int;
    fn clang_getTokenSpelling(unit: *mut c_void, token: RawToken) -> RawString;
    fn clang_disposeTokens(unit: *mut c_void, tokens: *mut RawToken, count: c_uint);
}

fn text(raw: RawString) -> String {
    unsafe {
        let data = clang_getCString(RawString { ..raw });
        let owned = if data.is_null() {
            String::new()
        } else {
            CStr::from_ptr(data).to_string_lossy().into_owned()
        };
        clang_disposeString(raw);
        owned
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Location {
    pub file: Option<String>,
    pub line: u32,
}

impl std::fmt::Display for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.file.as_deref().unwrap_or("<none>"), self.line)
    }
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: i32,
    pub text: String,
}

#[derive(Clone, Copy)]
pub struct Cursor(RawCursor);

#[derive(Clone, Copy)]
pub struct Type {
    raw: RawType,
    written: bool,
}

pub struct Unit(*mut c_void);

impl Unit {
    pub fn parse(file: &Path, args: &[String]) -> Result<Self, String> {
        const DETAILED_PREPROCESSING: c_uint = 1;
        const SKIP_FUNCTION_BODIES: c_uint = 0x40;
        let name = CString::new(file.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
        let args: Vec<CString> =
            args.iter().map(|a| CString::new(a.as_str()).map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
        let raw: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
        let mut unit = ptr::null_mut();
        let code = unsafe {
            clang_parseTranslationUnit2(
                clang_createIndex(0, 0),
                name.as_ptr(),
                raw.as_ptr(),
                raw.len() as c_int,
                ptr::null_mut(),
                0,
                DETAILED_PREPROCESSING | SKIP_FUNCTION_BODIES,
                &raw mut unit,
            )
        };
        if code != 0 || unit.is_null() {
            return Err(format!("libclang error {code}"));
        }
        Ok(Self(unit))
    }

    pub fn cursor(&self) -> Cursor {
        Cursor(unsafe { clang_getTranslationUnitCursor(self.0) })
    }

    pub fn diagnostics(&self) -> Vec<String> {
        unsafe {
            (0..clang_getNumDiagnostics(self.0))
                .map(|i| {
                    let d = clang_getDiagnostic(self.0, i);
                    let s = text(clang_formatDiagnostic(d, clang_defaultDiagnosticDisplayOptions()));
                    clang_disposeDiagnostic(d);
                    s
                })
                .collect()
        }
    }
}

extern "C" fn collect(cursor: RawCursor, _: RawCursor, data: *mut c_void) -> c_int {
    const CONTINUE: c_int = 1;
    unsafe { (*data.cast::<Vec<Cursor>>()).push(Cursor(cursor)) };
    CONTINUE
}

impl Cursor {
    pub fn kind(self) -> i32 {
        self.0.kind
    }

    pub fn kind_name(self) -> String {
        text(unsafe { clang_getCursorKindSpelling(self.0.kind) })
    }

    pub fn children(self) -> Vec<Cursor> {
        let mut found: Vec<Cursor> = Vec::new();
        unsafe { clang_visitChildren(self.0, collect, (&raw mut found).cast()) };
        found
    }

    pub fn spelling(self) -> String {
        text(unsafe { clang_getCursorSpelling(self.0) })
    }

    pub fn display_name(self) -> String {
        text(unsafe { clang_getCursorDisplayName(self.0) })
    }

    pub fn mangled(self) -> String {
        text(unsafe { clang_Cursor_getMangling(self.0) })
    }

    pub fn usr(self) -> String {
        text(unsafe { clang_getCursorUSR(self.0) })
    }

    pub fn is_null(self) -> bool {
        unsafe { clang_Cursor_isNull(self.0) != 0 }
    }

    pub fn is_anonymous(self) -> bool {
        let of = if self.kind() == cursor::FIELD_DECL { self.ty().declaration() } else { self };
        unsafe { clang_Cursor_isAnonymous(of.0) != 0 }
    }

    pub fn is_definition(self) -> bool {
        unsafe { clang_isCursorDefinition(self.0) != 0 }
    }

    pub fn parent(self) -> Cursor {
        Cursor(unsafe { clang_getCursorSemanticParent(self.0) })
    }

    pub fn location(self) -> Location {
        let (mut file, mut line) = (ptr::null_mut(), 0);
        unsafe {
            clang_getExpansionLocation(
                clang_getCursorLocation(self.0),
                &raw mut file,
                &raw mut line,
                ptr::null_mut(),
                ptr::null_mut(),
            );
        }
        let file = (!file.is_null()).then(|| text(unsafe { clang_getFileName(file) }));
        Location { file, line }
    }

    pub fn ty(self) -> Type {
        let written = !matches!(self.kind(), cursor::STRUCT_DECL | cursor::UNION_DECL | cursor::ENUM_DECL);
        Type { raw: unsafe { clang_getCursorType(self.0) }, written }
    }

    pub fn result(self) -> Type {
        Type { raw: unsafe { clang_getCursorResultType(self.0) }, written: true }
    }

    pub fn underlying(self) -> Type {
        Type { raw: unsafe { clang_getTypedefDeclUnderlyingType(self.0) }, written: true }
    }

    pub fn arguments(self) -> Vec<Cursor> {
        unsafe {
            (0..clang_Cursor_getNumArguments(self.0).max(0))
                .map(|i| Cursor(clang_Cursor_getArgument(self.0, i as c_uint)))
                .collect()
        }
    }

    pub fn enum_value(self) -> String {
        let of = unsafe { clang_getEnumDeclIntegerType(self.parent().0) };
        if (kind::UCHAR - 1..=kind::ULONGLONG + 1).contains(&of.kind) {
            unsafe { clang_getEnumConstantDeclUnsignedValue(self.0) }.to_string()
        } else {
            unsafe { clang_getEnumConstantDeclValue(self.0) }.to_string()
        }
    }

    pub fn tokens(self) -> Vec<Token> {
        let (mut raw, mut count) = (ptr::null_mut(), 0);
        unsafe {
            let unit = clang_Cursor_getTranslationUnit(self.0);
            clang_tokenize(unit, clang_getCursorExtent(self.0), &raw mut raw, &raw mut count);
            if raw.is_null() {
                return Vec::new();
            }
            let found = std::slice::from_raw_parts(raw, count as usize)
                .iter()
                .map(|t| Token { kind: clang_getTokenKind(*t), text: text(clang_getTokenSpelling(unit, *t)) })
                .collect();
            clang_disposeTokens(unit, raw, count);
            found
        }
    }
}

impl Type {
    pub fn kind(self) -> i32 {
        match self.raw.kind {
            kind::RECORD | kind::ENUM | kind::TYPEDEF if self.written => kind::ELABORATED,
            kind => kind,
        }
    }

    pub fn kind_name(kind: i32) -> String {
        text(unsafe { clang_getTypeKindSpelling(kind) }).to_uppercase()
    }

    pub fn spelling(self) -> String {
        text(unsafe { clang_getTypeSpelling(self.raw) })
    }

    pub fn canonical(self) -> Type {
        Type { raw: unsafe { clang_getCanonicalType(self.raw) }, written: false }
    }

    pub fn pointee(self) -> Type {
        Type { raw: unsafe { clang_getPointeeType(self.raw) }, ..self }
    }

    pub fn element(self) -> Type {
        Type { raw: unsafe { clang_getArrayElementType(self.raw) }, ..self }
    }

    pub fn elements(self) -> i64 {
        unsafe { clang_getNumElements(self.raw) }
    }

    pub fn declaration(self) -> Cursor {
        Cursor(unsafe { clang_getTypeDeclaration(self.raw) })
    }

    pub fn size(self) -> i64 {
        unsafe { clang_Type_getSizeOf(self.raw) }
    }

    pub fn align(self) -> i64 {
        unsafe { clang_Type_getAlignOf(self.raw) }
    }

    pub fn result(self) -> Type {
        Type { raw: unsafe { clang_getResultType(self.raw) }, ..self }
    }

    pub fn arguments(self) -> Vec<Type> {
        unsafe {
            (0..clang_getNumArgTypes(self.raw).max(0))
                .map(|i| Type { raw: clang_getArgType(self.raw, i as c_uint), ..self })
                .collect()
        }
    }

    pub fn is_variadic(self) -> bool {
        unsafe { clang_isFunctionTypeVariadic(self.raw) != 0 }
    }
}
