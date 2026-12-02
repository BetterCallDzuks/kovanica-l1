//! Library surface of the `kovanica` command-line wallet.
//!
//! The `kovanica` binary (`src/main.rs`) and other tools such as `kovanica-faucet`
//! and `generate-validators` consume these modules via `kovanica_cli::...`.

pub mod address_inspect;
pub mod amount;
pub mod comms;
pub mod contract_inspect;
pub mod contracts;
pub mod key_inspect;
pub mod miner;
pub mod mining;
pub mod node;
pub mod node_doctor;
pub mod output;
pub mod rpc;
pub mod rpc_health;
pub mod rpc_probe;
pub mod snapshot_verify;
pub mod stake;
pub mod stratum_client;
pub mod stratum_status;
pub mod tui;
pub mod tx;
pub mod tx_decode;
pub mod tx_envelope;
pub mod tx_inspect;
pub mod wallet;

#[cfg(test)]
mod version {
    /// The CLI reports the workspace version. Mainnet activation is tracked by
    /// the `v1.0.0-mainnet` tag, not by the crate version, so the crate no
    /// longer has to stay pre-1.0.
    #[test]
    fn package_version_is_release_semver() {
        let version = env!("CARGO_PKG_VERSION");
        let parts: Vec<&str> = version.split('.').collect();
        assert_eq!(parts.len(), 3, "{version}");
        assert!(
            parts.iter().all(|part| part.parse::<u64>().is_ok()),
            "{version}"
        );
    }
}

pub mod balance_provider;
