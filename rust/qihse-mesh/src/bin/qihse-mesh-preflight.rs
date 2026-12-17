//! Read-only Rust provisioning preflight. Does not enroll nodes or modify QIHSE.
use qihse_mesh::provisioning::{preflight, read_enrollment};
use std::path::Path;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 || args[1] != "--manifest" {
        eprintln!("Usage: qihse-mesh-preflight --manifest PATH");
        std::process::exit(2);
    }
    match read_enrollment(Path::new(&args[2])).and_then(|c| preflight(&c)) {
        Ok(report) => {
            println!(
                "QIHSE mesh enrollment material verified (not yet admitted by live federation)"
            );
            println!(
                "cluster={:02x?} node={:02x?} epoch={} interface={} port={}",
                report.cluster, report.node, report.epoch, report.interface, report.federation_port
            );
        }
        Err(e) => {
            eprintln!("QIHSE enrollment preflight refused: {e}");
            std::process::exit(1);
        }
    }
}
