use crate::args::SchemaFile;

pub(crate) fn schema(file: SchemaFile) -> anyhow::Result<()> {
    let schema = match file {
        SchemaFile::Global => openfirewall_config::global_file_schema(),
        SchemaFile::Sites => openfirewall_config::sites_file_schema(),
    };
    println!("{}", serde_json::to_string_pretty(&schema)?);
    Ok(())
}
