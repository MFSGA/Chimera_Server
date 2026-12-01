fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc_path = protoc_bin_vendored::protoc_bin_path()
        .map_err(|err| format!("failed to locate vendored protoc: {err}"))?;
    // Safety: build.rs runs single-threaded and we set PROTOC before any other
    // threads or environment reads are introduced in this process.
    unsafe {
        std::env::set_var("PROTOC", protoc_path);
    }

    let proto_root = "proto";
    println!("cargo:rerun-if-changed={}", proto_root);
    tonic_prost_build::configure()
        .compile_protos(&["proto/common/geodata/geodat.proto"], &[proto_root])?;
    Ok(())
}
