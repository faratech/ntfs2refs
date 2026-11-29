//! Measures what an open of a walked object costs on a mounted volume.
//!
//!   lab-open-cost --root \\?\Volume{…}\ --threads 1,8 --repeat 2 --output open-cost.json
//!
//! Every object below the root is opened by its full path, relative to its
//! parent directory's handle, and by its 128-bit file ID, with the walk's
//! metadata rights and with its read rights, on each thread count: the
//! microseconds of an open (mean, 99th percentile) and the process's kernel
//! time per pass, as JSON. Nothing is written to the volume. Run it elevated
//! (the backup and security privileges are enabled for the walk's rights).
use anyhow::{Context, Result};
use clap::Parser;
use n2r_win32::shadow_native::open_cost_probe::{Options, run};
use std::path::PathBuf;

#[derive(Parser)]
struct Args {
    /// The volume, as `\\?\Volume{…}\` or a drive root such as E:\
    #[arg(long)]
    root: String,
    /// The thread counts to measure on, separated by commas.
    #[arg(long, value_delimiter = ',', default_value = "1,8")]
    threads: Vec<usize>,
    /// How many passes of each kind.
    #[arg(long, default_value_t = 2)]
    repeat: usize,
    /// At most this many objects, the first in the walk's order.
    #[arg(long)]
    limit: Option<usize>,
    /// Where the JSON goes; standard output without it.
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let report = run(&Options {
        root: args.root.clone(),
        threads: args.threads,
        repeat: args.repeat,
        limit: args.limit,
    })
    .with_context(|| format!("measuring opens below {}", args.root))?;
    let text = serde_json::to_string_pretty(&report)?;
    match args.output {
        Some(path) => {
            std::fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?
        }
        None => println!("{text}"),
    }
    Ok(())
}
