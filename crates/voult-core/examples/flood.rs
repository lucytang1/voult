//! How long `Graph::load` takes for 20,000 member frames that a hostile member
//! wrote, per shape of the log (`testkit::flood`).
//!
//! `cargo run --release -p voult-core --features testkit --example flood [frames] [shape]`

use std::time::Instant;

use voult_core::graph::Graph;
use voult_core::testkit::flood::{SHAPES, frames};

fn main() {
    let mut args = std::env::args().skip(1);
    let count: usize = args.next().map_or(20_000, |n| n.parse().expect("frames"));
    let only = args.next();
    for shape in SHAPES {
        if only.as_deref().is_some_and(|o| o != shape) {
            continue;
        }
        for branches in [1, 100] {
            let mut all = frames(shape, count, branches).into_iter();
            let genesis = all.next().expect("genesis");
            let start = Instant::now();
            let (graph, rejected) = Graph::load(genesis, all.collect()).expect("load");
            let members = graph.membership().members.len();
            println!(
                "{shape:9} branches {branches:3}: {:7.2} s, {} admitted, {} refused, {members} members",
                start.elapsed().as_secs_f64(),
                graph.len(),
                rejected.len(),
            );
        }
    }
}
