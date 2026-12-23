fn main() {
    println!("cargo:rerun-if-changed=proto");
    prost_build::compile_protos(
        &[
            "proto/session.proto",
            "proto/wifi_scan.proto",
            "proto/wifi_config.proto",
        ],
        &["proto"],
    )
    .unwrap();
}
