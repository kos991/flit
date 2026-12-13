#[cfg(target_os = "linux")]
#[test]
fn native_bpf_ttl_and_device_decisions() {
    use std::process::Command;
    let exe = std::path::Path::new(env!("OUT_DIR")).join("datapath-native-test");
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
