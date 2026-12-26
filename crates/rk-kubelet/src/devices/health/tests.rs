#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use tokio::sync::watch;

use super::super::tests::{Fake, GPU, ctr, mgr, pod};
use super::super::{DeviceManager, DevicePlugins};
use crate::checkpoint::CheckpointDir;

/// The reported `(id, health)` pairs of container `c` of `p`.
fn health(m: &DeviceManager, p: &v1::Pod) -> Vec<(String, String)> {
    let c = &p.spec.containers.as_ref().unwrap()[0];
    let status = m.resource_health(p, c);
    let [gpu] = status.as_slice() else {
        panic!("one resource expected: {status:?}");
    };
    assert_eq!(gpu.name, GPU);
    assert!(gpu.resources.iter().all(|r| r.message.is_none()));
    gpu.resources
        .iter()
        .map(|r| (r.resource_id.clone(), r.health.clone()))
        .collect()
}

fn pairs(want: &[(&str, &str)]) -> Vec<(String, String)> {
    want.iter()
        .map(|(id, h)| ((*id).to_owned(), (*h).to_owned()))
        .collect()
}

#[tokio::test]
async fn only_the_holders_of_a_changed_device_are_updated() {
    let f = Fake::with(&["g0", "g1", "g2", "g3"]);
    let m = mgr(&f, &Arc::new(CheckpointDir::in_memory()));
    let a = pod("a", vec![], vec![ctr("c", "2")]);
    let b = pod("b", vec![], vec![ctr("c", "1")]);
    m.allocate_pod(&a).await.unwrap();
    m.allocate_pod(&b).await.unwrap();
    assert_eq!(m.refresh_health(), Vec::<String>::new());
    assert_eq!(
        health(&m, &a),
        pairs(&[("g0", "Healthy"), ("g1", "Healthy")])
    );

    f.list(&["g0", "g2", "g3"], &["g1"]);
    assert_eq!(m.refresh_health(), ["a"]);
    assert_eq!(
        health(&m, &a),
        pairs(&[("g0", "Healthy"), ("g1", "Unhealthy")])
    );
    assert_eq!(health(&m, &b), pairs(&[("g2", "Healthy")]));
    assert_eq!(m.refresh_health(), Vec::<String>::new());

    // A device nobody holds updates nobody.
    f.list(&["g0", "g2"], &["g1", "g3"]);
    assert_eq!(m.refresh_health(), Vec::<String>::new());
    f.list(&["g0", "g1", "g3"], &["g2"]);
    assert_eq!(m.refresh_health(), ["a", "b"]);
    assert_eq!(health(&m, &b), pairs(&[("g2", "Unhealthy")]));

    // Containers without devices have nothing to report.
    let none = pod("none", vec![], vec![v1::Container::default()]);
    let c = &none.spec.containers.as_ref().unwrap()[0];
    assert!(m.resource_health(&none, c).is_empty());
}

#[tokio::test]
async fn the_last_known_health_outlives_the_plugin_and_the_containers() {
    let f = Fake::with(&["g0"]);
    let m = mgr(&f, &Arc::new(CheckpointDir::in_memory()));
    let p = pod("a", vec![], vec![ctr("c", "1")]);
    m.allocate_pod(&p).await.unwrap();
    f.list(&[], &["g0"]);
    assert_eq!(m.refresh_health(), ["a"]);
    let unhealthy = pairs(&[("g0", "Unhealthy")]);

    // Registered again after its grace, before its first device list.
    f.list(&[], &[]);
    assert_eq!(m.refresh_health(), Vec::<String>::new());
    assert_eq!(health(&m, &p), unhealthy);
    f.resources.lock().unwrap().clear();
    assert_eq!(m.refresh_health(), Vec::<String>::new());
    assert_eq!(health(&m, &p), unhealthy);

    // The final status of a pod whose containers all stopped.
    m.deactivate("a");
    assert_eq!(health(&m, &p), unhealthy);
    m.remove_pod("a").unwrap();
    let c = &p.spec.containers.as_ref().unwrap()[0];
    assert!(m.resource_health(&p, c).is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_monitor_follows_a_restarted_plugin_service() {
    /// A service that is replaced, as [`super::super::PluginSwitch`] does.
    struct Replaced(Mutex<Option<Arc<Fake>>>);
    impl Replaced {
        fn now(&self) -> Option<Arc<Fake>> {
            self.0.lock().unwrap().clone()
        }
    }
    impl DevicePlugins for Replaced {
        fn resource(&self, name: &str) -> Option<super::super::PluginResource> {
            self.now()?.resource(name)
        }
        fn preferred<'a>(
            &'a self,
            _: &'a str,
            _: rk_device_plugin::api::ContainerPreferredAllocationRequest,
        ) -> super::super::DeviceCall<'a, Vec<String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn allocate<'a>(
            &'a self,
            resource: &'a str,
            ids: Vec<String>,
        ) -> super::super::DeviceCall<'a, rk_device_plugin::api::ContainerAllocateResponse>
        {
            Box::pin(async move { self.now().unwrap().allocate(resource, ids).await })
        }
        fn pre_start<'a>(&'a self, _: &'a str, _: Vec<String>) -> super::super::DeviceCall<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn resource_names(&self) -> Vec<String> {
            self.now().map(|f| f.resource_names()).unwrap_or_default()
        }
        fn changes(&self) -> Option<watch::Receiver<u64>> {
            self.now()?.changes()
        }
    }

    let first = Fake::with(&["g0"]);
    let service = Arc::new(Replaced(Mutex::new(Some(first.clone()))));
    let plugins: Arc<dyn DevicePlugins> = service.clone();
    let store = Arc::new(CheckpointDir::in_memory());
    let m = Arc::new(DeviceManager::new(plugins, store, Vec::new()));
    let p = pod("a", vec![], vec![ctr("c", "1")]);
    m.allocate_pod(&p).await.unwrap();

    let (switched, on_switch) = watch::channel(0);
    let (stop, on_stop) = watch::channel(false);
    let (woken, mut wakes) = tokio::sync::mpsc::channel(8);
    let monitor = tokio::spawn({
        let m = Arc::clone(&m);
        let wake = move |uids: &[String]| woken.try_send(uids.to_vec()).unwrap();
        async move { m.follow_health(on_switch, wake, on_stop).await }
    });
    let mut woken_for = async |want: &str| {
        let got = tokio::time::timeout(Duration::from_secs(1), wakes.recv()).await;
        assert_eq!(got.expect("woken").unwrap(), ["a"]);
        assert_eq!(health(&m, &p), pairs(&[("g0", want)]));
    };
    tokio::time::sleep(Duration::from_millis(1)).await;
    first.list(&[], &["g0"]);
    woken_for("Unhealthy").await;

    // Stopped: its lists end, which must neither spin nor end the monitor.
    *service.0.lock().unwrap() = None;
    drop(first);
    tokio::time::sleep(Duration::from_secs(1)).await;
    switched.send_modify(|v| *v += 1);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = Fake::with(&["g0"]);
    *service.0.lock().unwrap() = Some(second.clone());
    switched.send_modify(|v| *v += 1);
    woken_for("Healthy").await;
    second.list(&[], &["g0"]);
    woken_for("Unhealthy").await;

    stop.send_replace(true);
    monitor.await.unwrap();
}
