use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=ebpf/core7.bpf.c");
    println!("cargo:rerun-if-changed=ebpf/core7_qdisc.bpf.c");
    println!("cargo:rerun-if-changed=ebpf/core7_shared.h");
    println!("cargo:rerun-if-changed=csrc/core7_native.c");
    println!("cargo:rerun-if-env-changed=FLIT_VMLINUX_H");
    println!("cargo:rerun-if-env-changed=CORE7_VMLINUX_H");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let bpf_arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "-D__TARGET_ARCH_x86",
        Ok("aarch64") => "-D__TARGET_ARCH_arm64",
        arch => panic!("unsupported Flit eBPF architecture: {arch:?}"),
    };

    // 1. Ensure vmlinux.h exists (prefer FLIT_VMLINUX_H/CORE7_VMLINUX_H, else vendored Linux 7.3 BTF header, else /root/core7-build/vmlinux.h, else generate via bpftool).
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let vendored_dir = manifest_dir.join("ebpf/vmlinux").join(&target_arch);
    let vendored_header = vendored_dir.join("vmlinux.h");
    let vmlinux_dir = if let Some(p) = env::var_os("FLIT_VMLINUX_H").or_else(|| env::var_os("CORE7_VMLINUX_H")) {
        let source = PathBuf::from(p);
        println!("cargo:rerun-if-changed={}", source.display());
        let header = out_dir.join("vmlinux.h");
        if source != header {
            std::fs::copy(&source, &header).expect("copy supplied vmlinux.h");
        }
        out_dir.clone()
    } else if vendored_header.exists() {
        println!("cargo:rerun-if-changed={}", vendored_header.display());
        vendored_dir
    } else if Path::new("/root/core7-build/vmlinux.h").exists() {
        PathBuf::from("/root/core7-build")
    } else {
        let gen_path = out_dir.join("vmlinux.h");
        if !gen_path.exists() {
            let output = Command::new("bpftool")
                .args(["btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"])
                .output()
                .expect("failed to execute bpftool to generate vmlinux.h");
            assert!(
                output.status.success(),
                "bpftool btf dump failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            std::fs::write(&gen_path, &output.stdout).expect("write vmlinux.h");
        }
        out_dir.clone()
    };

    // 2. Compile ebpf/core7.bpf.c -> OUT_DIR/core7.bpf.o using clang -target bpf -mcpu=v4
    let bpf_src = manifest_dir.join("ebpf/core7.bpf.c");
    let bpf_obj = out_dir.join("core7.bpf.o");
    let ebpf_inc = manifest_dir.join("ebpf");

    let status = Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-target",
            "bpf",
            "-mcpu=v4",
            bpf_arch,
            "-Wall",
            "-Wno-unused-value",
            "-Wno-pointer-sign",
            "-Wno-compare-distinct-pointer-types",
        ])
        .arg(format!("-I{}", vmlinux_dir.display()))
        .arg(format!("-I{}", ebpf_inc.display()))
        .arg("-c")
        .arg(&bpf_src)
        .arg("-o")
        .arg(&bpf_obj)
        .status()
        .expect("failed to invoke clang for core7.bpf.c");
    assert!(status.success(), "clang failed compiling core7.bpf.c");

    // 2b. Compile ebpf/core7_qdisc.bpf.c -> OUT_DIR/core7_qdisc.bpf.o (Linux 7.x Qdisc_ops)
    if env::var_os("CARGO_FEATURE_BPF_QDISC").is_some() {
        let qdisc_src = manifest_dir.join("ebpf/core7_qdisc.bpf.c");
        let qdisc_obj = out_dir.join("core7_qdisc.bpf.o");
        let q_status = Command::new("clang")
            .args([
                "-O2", "-g", "-target", "bpf", "-mcpu=v4", bpf_arch, "-Wall",
                "-Wno-unused-value", "-Wno-pointer-sign", "-Wno-compare-distinct-pointer-types",
            ])
            .arg(format!("-I{}", vmlinux_dir.display()))
            .arg(format!("-I{}", ebpf_inc.display()))
            .arg("-c")
            .arg(&qdisc_src)
            .arg("-o")
            .arg(&qdisc_obj)
            .status()
            .expect("failed to invoke clang for core7_qdisc.bpf.c");
        assert!(q_status.success(), "clang failed compiling core7_qdisc.bpf.c");
    }

    // 3. Compile tiny C shim for libbpf + liburing (avoids heavy bindgen / crate-fetch latency)
    let c_shim = manifest_dir.join("csrc/core7_native.c");
    let c_obj = out_dir.join("core7_native.o");
    let c_lib = out_dir.join("libcore7_native.a");
    // Cross builds select target tools without changing the host clang BPF backend.
    let target = env::var("TARGET").unwrap().replace('-', "_");
    let tool = |name: &str, default: &str| {
        let key = format!("{name}_{target}");
        println!("cargo:rerun-if-env-changed={key}");
        env::var_os(key).unwrap_or_else(|| default.into())
    };
    let c_status = Command::new(tool("CC", "gcc"))
        .args(["-O2", "-pthread", "-Wall", "-Wextra", "-c"])
        .arg(format!("-I{}", ebpf_inc.display()))
        .arg(&c_shim)
        .arg("-o")
        .arg(&c_obj)
        .status()
        .expect("failed to invoke gcc for core7_native.c");
    assert!(c_status.success(), "gcc failed compiling core7_native.c");

    let ar_status = Command::new(tool("AR", "ar"))
        .args(["rcs"])
        .arg(&c_lib)
        .arg(&c_obj)
        .status()
        .expect("failed to run ar");
    assert!(ar_status.success(), "ar failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=core7_native");
    println!("cargo:rustc-link-lib=bpf");
    println!("cargo:rustc-link-lib=elf");
    println!("cargo:rustc-link-lib=z");
    println!("cargo:rustc-link-lib=uring");
    println!("cargo:rustc-link-lib=pthread");
}
