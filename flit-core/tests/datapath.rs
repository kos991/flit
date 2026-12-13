#[cfg(target_os = "linux")]
#[test]
fn native_bpf_ttl_and_device_decisions() {
    use std::process::Command;
    // Cargo may reuse a cached test binary after the target directory moves.
    let exe = std::env::current_exe()
        .unwrap()
        .with_extension("native-test");
    assert!(
        Command::new("cc")
            .args(["-O2", "-Wall", "-Werror", "tests/datapath.c", "-o"])
            .arg(&exe)
            .status()
            .unwrap()
            .success()
    );
    assert!(Command::new(exe).status().unwrap().success());
}
