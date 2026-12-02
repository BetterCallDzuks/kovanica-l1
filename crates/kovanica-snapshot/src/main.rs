use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use kovanica_storage::Storage;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "kovanica-snapshot",
    about = "State snapshot export/verify/import"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Export {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Verify {
        #[arg(long)]
        file: PathBuf,
    },
    Import {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        force: bool,
        /// Permit importing legacy (version 0) or unverified snapshots
        #[arg(long, default_value_t = false)]
        allow_unverified: bool,
    },
    /// Inspect a snapshot manifest (directory or JSON file) without mutating files
    InspectManifest {
        #[arg(long)]
        path: PathBuf,
    },
    /// Verify a snapshot manifest and all referenced chunk files (non-destructive)
    VerifyManifest {
        #[arg(long)]
        path: PathBuf,
    },
}

fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("state.redb")
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Export { data_dir, out } => {
            let storage = Storage::new(db_path(&data_dir)).context("open storage")?;
            let txn = storage.begin_read().context("begin read")?;
            storage
                .state()
                .export_snapshot(&txn, &out)
                .context("export snapshot")?;
            println!("exported {}", out.display());
        }
        Cmd::Verify { file } => {
            let bytes = std::fs::read(&file).context("read file")?;
            let data = kovanica_storage::state_store::StateStore::decode_snapshot(&bytes)
                .context("decode snapshot")?;
            kovanica_storage::state_store::StateStore::verify_snapshot_integrity(&data)
                .context("verify snapshot integrity")?;
            println!(
                "verified version={} height={} state_root={:?}",
                data.version, data.height, data.state_root
            );
        }
        Cmd::Import {
            data_dir,
            file,
            force,
            allow_unverified,
        } => {
            if !force {
                anyhow::bail!("import requires --force");
            }
            if !allow_unverified {
                let bytes = std::fs::read(&file).context("read file")?;
                let data = kovanica_storage::state_store::StateStore::decode_snapshot(&bytes)
                    .context("decode snapshot")?;
                kovanica_storage::state_store::StateStore::verify_snapshot_integrity(&data)
                    .context(
                        "verify snapshot integrity (pass --allow-unverified for legacy snapshots)",
                    )?;
            }
            std::fs::create_dir_all(&data_dir).context("create data dir")?;
            let storage = Storage::new(db_path(&data_dir)).context("open storage")?;
            let txn = storage.begin_write().context("begin write")?;
            storage
                .state()
                .import_snapshot(&txn, &file)
                .context("import snapshot")?;
            txn.commit().context("commit")?;
            println!("imported into {}", data_dir.display());
        }
        Cmd::InspectManifest { path } => {
            let summary = kovanica_snapshot::inspect_snapshot_manifest(&path)
                .context("inspect snapshot manifest")?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Cmd::VerifyManifest { path } => {
            let report = kovanica_snapshot::verify_snapshot_report(&path);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if !report.ok {
                anyhow::bail!("snapshot verification failed");
            }
        }
    }
    Ok(())
}
