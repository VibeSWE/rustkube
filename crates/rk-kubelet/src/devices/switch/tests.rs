#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::super::tests::{Fake, GPU};
use super::*;

struct Host {
    plugin: Arc<Fake>,
    starts: AtomicUsize,
    fail: AtomicBool,
}

impl DevicePluginHost for Host {
    fn start(&self) -> std::io::Result<Arc<dyn DevicePlugins>> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("socket busy"));
        }
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(self.plugin.clone())
    }
}

fn host() -> Arc<Host> {
    Arc::new(Host {
        plugin: Fake::with(&["g0"]),
        starts: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
    })
}

#[test]
fn the_service_follows_the_runtime() {
    let h = host();
    let sw = PluginSwitch::new(h.clone());
    // Unknown before the first answer: stays stopped, serves nothing.
    assert_eq!(sw.follow(None), SwitchChange::None);
    assert!(sw.resource(GPU).is_none());
    assert!(sw.resource_names().is_empty());
    assert_eq!(sw.follow(Some(false)), SwitchChange::None);
    assert_eq!(sw.follow(Some(true)), SwitchChange::Started);
    assert_eq!(sw.follow(Some(true)), SwitchChange::None);
    // A failed probe keeps it running.
    assert_eq!(sw.follow(None), SwitchChange::None);
    assert_eq!(h.starts.load(Ordering::SeqCst), 1);
    assert_eq!(sw.resource(GPU).unwrap().healthy, ["g0"]);
    assert_eq!(sw.resource_names(), [GPU]);
    // A rollback stops it and drops the service.
    assert_eq!(sw.follow(Some(false)), SwitchChange::Stopped);
    assert!(!sw.is_running());
    assert_eq!(Arc::strong_count(&h.plugin), 1);
    assert!(sw.resource(GPU).is_none());
    assert_eq!(sw.follow(Some(true)), SwitchChange::Started);
    assert_eq!(h.starts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn calls_fail_while_stopped() {
    let h = host();
    let sw = PluginSwitch::new(h.clone());
    let e = sw.allocate(GPU, vec!["g0".to_owned()]).await.unwrap_err();
    assert!(e.contains("cannot create device nodes"), "{e}");
    assert!(sw.pre_start(GPU, Vec::new()).await.is_err());
    sw.follow(Some(true));
    assert!(sw.allocate(GPU, vec!["g0".to_owned()]).await.is_ok());
    assert_eq!(h.plugin.allocs.load(Ordering::SeqCst), 1);
}

#[test]
fn a_start_failure_is_reported_once_and_retried() {
    let h = host();
    h.fail.store(true, Ordering::SeqCst);
    let sw = PluginSwitch::new(h.clone());
    assert_eq!(
        sw.follow(Some(true)),
        SwitchChange::Failed("socket busy".to_owned())
    );
    assert_eq!(sw.follow(Some(true)), SwitchChange::None);
    assert!(!sw.is_running());
    h.fail.store(false, Ordering::SeqCst);
    assert_eq!(sw.follow(Some(true)), SwitchChange::Started);
}
