//! Pod status writes that race other writers: conflicts, slow retries and
//! replies that arrive long after the write was applied.

use std::future::Future;
use std::time::Duration;

use rk_client_api::{ClientError, RawObject};

use super::{FakeApiServer, FakeVerb, lock};

impl FakeApiServer {
    /// Force the next pod status patch off the lister path, then stall
    /// its live retry. Returns the previous number of pod reads so tests
    /// can witness entry into the delayed GET.
    #[must_use]
    pub fn delay_pod_status_retry(&self, name: &str, delay: Duration) -> usize {
        let reads = self.count(FakeVerb::Get, "pods");
        self.delay_gets("pods", delay);
        self.inject_fault(
            FakeVerb::PatchStatus,
            "pods",
            ClientError::from_status(rk_api_meta::Status::conflict(
                rk_api_meta::GroupResource {
                    group: "",
                    resource: "pods",
                },
                name,
                "retry against live status",
            )),
        );
        reads
    }

    /// The next applied `pods/status` patch is stored and watched at once,
    /// but answered only after `d` (tokio time), like a write to an
    /// overloaded server: other writers and the caller's own watch get
    /// ahead of the reply.
    pub fn hold_next_pod_status_reply(&self, d: Duration) {
        lock(&self.inner.state).pod_status_reply_hold = Some(d);
    }

    /// `true` until a patch took the hold of
    /// [`Self::hold_next_pod_status_reply`].
    #[must_use]
    pub fn pod_status_reply_hold_armed(&self) -> bool {
        lock(&self.inner.state).pod_status_reply_hold.is_some()
    }

    pub(super) fn reply_to_pod_status(
        &self,
        resource: &str,
        out: Result<RawObject, ClientError>,
    ) -> impl Future<Output = Result<RawObject, ClientError>> + Send + use<> {
        let hold = (resource == "pods" && out.is_ok())
            .then(|| lock(&self.inner.state).pod_status_reply_hold.take())
            .flatten();
        async move {
            if let Some(d) = hold {
                tokio::time::sleep(d).await;
            }
            out
        }
    }
}
