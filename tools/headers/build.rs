use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-env-changed=LIBCLANG_PATH");
    let dir = std::env::var("LIBCLANG_PATH").ok().or_else(|| {
        let out = Command::new("llvm-config").arg("--libdir").output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
    });
    let Some(dir) = dir else {
        panic!("neither LIBCLANG_PATH nor llvm-config says where libclang is");
    };
    assert!(PathBuf::from(&dir).join("libclang.so").exists(), "{dir} has no libclang.so");
    println!("cargo::rustc-link-search=native={dir}");
    println!("cargo::rustc-link-arg=-Wl,-rpath,{dir}");
}
