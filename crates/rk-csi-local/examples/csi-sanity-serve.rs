//! Serves the built-in `local.csi.rustkube.io` driver on a CSI v1 Unix
//! socket, standalone, so upstream `csi-sanity` (kubernetes-csi/csi-test)
//! can drive Identity + Controller + Node exactly as a CO would.
//!
//! The driver is the shipped [`LocalDriver`] (same crash-safe records,
//! confinement and publish modes); only the process around it is a test
//! fixture: no kubelet, no registration socket. It runs until killed.
//!
//! ```text
//! csi-sanity-serve --endpoint <sock> --storage <dir> --target-root <dir>
//!                  [--node-id <id>] [--backend auto|portable|btrfs]
//!                  [--publish bind|symlink|auto]
//! ```
//!
//! `--target-root` is the only tree the driver publishes / stages into (its
//! `allowed_target_roots`): point csi-sanity's `--csi.mountdir` and
//! `--csi.stagingdir` beneath it. `READY <endpoint>` is written to stderr
//! once the socket accepts connections.

use std::io::Write;
use std::path::PathBuf;

use rk_csi_local::{BackendSelection, LocalDriver, LocalDriverConfig, PublishMode, serve};

/// Parsed command line.
struct Args {
    endpoint: PathBuf,
    storage: PathBuf,
    target_root: PathBuf,
    node_id: String,
    backend: BackendSelection,
    publish: PublishMode,
}

fn usage(why: &str) -> Box<dyn std::error::Error> {
    format!(
        "{why}\nusage: csi-sanity-serve --endpoint <sock> --storage <dir> --target-root <dir> \
         [--node-id <id>] [--backend auto|portable|btrfs] [--publish bind|symlink|auto]"
    )
    .into()
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Args, Box<dyn std::error::Error>> {
    let (mut endpoint, mut storage, mut target_root) = (None, None, None);
    let mut node_id = "csi-sanity-node".to_owned();
    let mut backend = BackendSelection::Auto;
    let mut publish = PublishMode::Auto;
    while let Some(flag) = argv.next() {
        let mut value = || {
            argv.next()
                .ok_or_else(|| usage(&format!("{flag} needs a value")))
        };
        match flag.as_str() {
            "--endpoint" => endpoint = Some(PathBuf::from(value()?)),
            "--storage" => storage = Some(PathBuf::from(value()?)),
            "--target-root" => target_root = Some(PathBuf::from(value()?)),
            "--node-id" => node_id = value()?,
            "--backend" => {
                backend = match value()?.as_str() {
                    "auto" => BackendSelection::Auto,
                    "portable" => BackendSelection::Portable,
                    "btrfs" => BackendSelection::Btrfs,
                    other => return Err(usage(&format!("unknown --backend {other:?}"))),
                };
            }
            "--publish" => {
                publish = match value()?.as_str() {
                    "auto" => PublishMode::Auto,
                    "bind" => PublishMode::BindMount,
                    "symlink" => PublishMode::Symlink,
                    other => return Err(usage(&format!("unknown --publish {other:?}"))),
                };
            }
            other => return Err(usage(&format!("unknown argument {other:?}"))),
        }
    }
    Ok(Args {
        endpoint: endpoint.ok_or_else(|| usage("--endpoint is required"))?,
        storage: storage.ok_or_else(|| usage("--storage is required"))?,
        target_root: target_root.ok_or_else(|| usage("--target-root is required"))?,
        node_id,
        backend,
        publish,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse(std::env::args().skip(1))?;
    std::fs::create_dir_all(&args.storage)?;
    std::fs::create_dir_all(&args.target_root)?;
    let mut config = LocalDriverConfig::new(&args.node_id, &args.storage);
    config.backend = args.backend;
    config.publish_mode = args.publish;
    config.allowed_target_roots = vec![args.target_root.clone()];
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let _served = runtime.block_on(async {
        let driver = LocalDriver::open(config)?;
        let served = serve(&driver, &args.endpoint, None)?;
        Ok::<_, Box<dyn std::error::Error>>((driver, served))
    })?;
    writeln!(std::io::stderr(), "READY {}", args.endpoint.display())?;
    loop {
        std::thread::park();
    }
}
