//! Somebody on the network in the middle of a join, for
//! `scripts/test-lan/test_daemon_lan.py`. It stands in for the existing
//! computer and swaps that computer's keys for its own on the way through.

use voult_core::crypto::DeviceKeys;
use voult_sync::lan;

/// Where the inviter's keys sit in a `Reply`: after the variant, the session
/// and the vault id (voult-sync DESIGN section 4).
const E_PUBS: std::ops::Range<usize> = 49..145;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a network attacker, run by scripts/test-lan/test_daemon_lan.py"]
async fn swapping_proxy() {
    let interfaces = lan::interfaces().await;
    let mut announcer = lan::join::announce(interfaces.clone()).await.unwrap();
    println!("proxy announces");
    let mut new = announcer.accept().await.expect("nobody came");
    let hello = new.recv().await.unwrap().expect("no Hello");
    println!("proxy has the Hello");
    // Only now does the real computer open up: the new one is already ours.
    let mut finder = lan::join::find(interfaces).await.unwrap();
    let mut old = loop {
        let mut found = finder.next().await.expect("no computer to relay to");
        if found.send(&hello).await.is_ok() {
            break found;
        }
    };
    let mut reply = old.recv().await.unwrap().expect("no Reply");
    assert_eq!(reply.len(), 177);
    let own = DeviceKeys::generate().pubs();
    reply[E_PUBS].copy_from_slice(&[own.sign, own.kem, own.net].concat());
    new.send(&reply).await.unwrap();
    let reveal = new.recv().await.unwrap().expect("no Reveal");
    old.send(&reveal).await.unwrap();
    println!("proxy swapped the keys");
    // Holds both sides open while the numbers are read.
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
}
