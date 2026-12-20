use std::{fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let schema_dir = root.join("schemas");
    fs::create_dir_all(&schema_dir)?;
    for (name, schema) in fabric_protocol::schemas() {
        fs::write(
            schema_dir.join(format!("{name}.schema.json")),
            format!("{}\n", serde_json::to_string_pretty(&schema)?),
        )?;
    }
    println!("wrote schemas to {}", schema_dir.display());
    Ok(())
}
