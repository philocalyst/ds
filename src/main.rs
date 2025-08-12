use clap::Parser;
use dsstore-parser::{parse_dsstore, FieldKey, Record, Value};
use miette::{miette, IntoDiagnostic, Result};
use std::fs;

#[derive(Parser, Debug)]
#[command(name = "dsstore-parse")]
#[command(about = "Parse and pretty-print a .DS_Store file")]
struct Cli {
    /// Path to .DS_Store file
    path: String,

    /// Strict mode: treat validation warnings as errors
    #[arg(long)]
    strict: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let bytes = fs::read(&cli.path).into_diagnostic()?;
    let res = if cli.strict {
        dsstore_parser_strict(&bytes)
    } else {
        parse_dsstore(&bytes)
    };
    let store = res.map_err(|e| miette!(e))?;

    if !store.warnings.is_empty() {
        eprintln!("Warnings:");
        for w in &store.warnings {
            eprintln!(
                "- @0x{:08x}: {}{}",
                w.offset,
                w.message,
                w.suggestion
                    .as_ref()
                    .map(|s| format!(" (hint: {})", s))
                    .unwrap_or_default()
            );
        }
        eprintln!();
    }

    for rec in store.records {
        print_record(&rec);
    }
    Ok(())
}

fn dsstore_parser_strict(bytes: &[u8]) -> Result<dsstore_parser::DSStore, dsstore_parser::DSError>
{
    dsstore_parser::parse_dsstore_with_strict(bytes, true)
}

fn print_record(rec: &Record) {
    println!("{}", rec.name);
    println!("\t{}", format_field(&rec.field, &rec.value));
}

fn format_field(field: &FieldKey, value: &Value) -> String {
    match (field, value) {
        (FieldKey::Bkgd, Value::Blob(bytes)) => {
            if bytes.len() >= 4 {
                let cc = String::from_utf8_lossy(&bytes[0..4]).to_string();
                match cc.as_str() {
                    "DefB" => "Background: Default".to_string(),
                    "ClrB" if bytes.len() >= 10 => {
                        let color = &bytes[4..10];
                        format!(
                            "Background: Color #{:02x}{:02x}{:02x}",
                            color[0], color[1], color[2]
                        )
                    }
                    "PctB" => "Background: Picture (see 'pict')".to_string(),
                    _ => format!("Background (raw): 0x{}", hex(bytes)),
                }
            } else {
                format!("Background (raw): 0x{}", hex(bytes))
            }
        }
        (FieldKey::cmmt, Value::Ustr(s)) | (FieldKey::cmmt, Value::Blob(_)) => {
            format!("Comments: {}", render_value(value))
        }
        (FieldKey::Iloc, Value::Blob(b)) if b.len() >= 8 => {
            let x = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            let y = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
            format!("Icon location: x {} px, y {} px", x, y)
        }
        _ => format!("{}: {}", format_field_key(field), render_value(value)),
    }
}

fn format_field_key(field: &FieldKey) -> String {
    match field {
        FieldKey::Unknown(cc) => format!("{} (unknown)", cc),
        _ => format!("{:?}", field),
    }
}

fn render_value(v: &Value) -> String {
    match v {
        Value::Bool(b) => b.to_string(),
        Value::Shor(n) => format!("short {}", n),
        Value::Long(n) => format!("long {}", n),
        Value::Comp(n) => format!("comp {}", n),
        Value::Dutc(n) => format!("dutc {}", n),
        Value::Type(cc) => format!("type {}", cc),
        Value::Blob(b) => format!("blob 0x{}", hex(b)),
        Value::Ustr(s) => s.clone(),
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", x);
    }
    s
}
