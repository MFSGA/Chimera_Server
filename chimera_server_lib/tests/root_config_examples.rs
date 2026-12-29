use std::path::PathBuf;

use chimera_server_lib::{ConfigFormat, ConfigType, Options, validate};

#[test]
fn multi_inbound_fixture_validates_through_public_config_path() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest.join("tests/fixtures/all-combos.json5");
    validate(Options {
        config: ConfigType::File(path.to_string_lossy().into_owned()),
        config_format: Some(ConfigFormat::Json5),
        cwd: Some(
            manifest
                .parent()
                .expect("workspace root")
                .to_string_lossy()
                .into_owned(),
        ),
        rt: None,
        log_file: None,
    })
    .expect("multi-inbound fixture should validate");
}
