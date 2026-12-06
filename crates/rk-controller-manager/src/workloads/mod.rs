//! Workload controllers (upstream `pkg/controller/{daemon,statefulset,job,
//! cronjob,disruption,nodelifecycle,tainteviction,ttlafterfinished}`).

pub mod common;
pub mod cronjob;
pub mod daemonset;
pub mod disruption;
pub mod history;
pub mod job;
pub mod nodelifecycle;
pub mod statefulset;
pub mod timer;

pub use cronjob::{CronJobController, CronJobInformers};
pub use daemonset::{DaemonSetController, DaemonSetInformers};
pub use disruption::{DisruptionController, DisruptionInformers};
pub use job::{JobController, JobInformers};
pub use nodelifecycle::{NodeLifecycleConfig, NodeLifecycleController, NodeLifecycleInformers};
pub use statefulset::{StatefulSetController, StatefulSetInformers};
pub use timer::DeadlineTimer;
