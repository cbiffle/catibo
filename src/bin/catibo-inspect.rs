use std::error::Error;

use clap::Parser;

/// Extracts and prints header information from supported volumetric file types.
#[derive(Parser, Debug)]
#[command(name = "catibo-inspect", max_term_width = 80)]
struct Args {
    /// File to read.
    input: std::path::PathBuf,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();

    let input_image = std::fs::read(args.input)?;
    let parsed = catibo::input::parse_file(&input_image)?;

    match parsed.header {
        catibo::input::Headers::Split {
            header,
            ext_config,
            ext_config2,
        } => {
            println!("--- file header ---");
            println!("{:#x?}", header);
            println!("--- ext_config ---");
            println!("{:#x?}", ext_config);
            println!("--- ext_config2 ---");
            println!("{:#x?}", ext_config2);
        }
        catibo::input::Headers::Omni(omni) => {
            println!("--- unified file header ---");
            println!("{:#x?}", omni);
        }
    }

    println!("--- machine type ---");
    if let Ok(s) = std::str::from_utf8(&parsed.machine_type) {
        println!("{}", s);
    } else {
        println!("{:x?}", parsed.machine_type);
    }
    println!("--- large preview image ---");
    println!("{:#x?}", parsed.large_preview_header);
    println!("--- small preview image ---");
    println!("{:#x?}", parsed.small_preview_header);
    println!("--- layer table ---");
    for (i, layer) in parsed.layer_table.iter().enumerate() {
        println!("{}: {:#x?}", i, layer);
    }
    if !parsed.layer_ex.is_empty() {
        println!("--- extended layer records (v3) ---");
        for (i, ex) in parsed.layer_ex.iter().enumerate() {
            println!("{}: {:#x?}", i, ex);
        }
    }

    Ok(())
}
