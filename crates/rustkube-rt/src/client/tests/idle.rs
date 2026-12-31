//! Idle pooled connections.

use super::*;

/// A parked connection is told apart from one whose runtime went away.
#[test]
fn an_idle_connection_knows_that_its_runtime_is_gone() {
    let (sock, srv) = scripted_rt("idle-open", vec![(1, 100)], |_, _| None);
    let mut c = Client::connect(&sock).unwrap();
    c.version().unwrap();
    assert!(c.is_idle_and_open());
    assert!(c.is_idle_and_open(), "looking takes nothing");
    // The scripted runtime hangs up on this request.
    c.list_sandboxes().unwrap_err();
    srv.join().unwrap();
    assert!(!c.is_idle_and_open());
}
