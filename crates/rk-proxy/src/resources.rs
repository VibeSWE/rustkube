//! Typed [`ResourceObject`] adapters for `v1/Service` and
//! `discovery.k8s.io/v1/EndpointSlice` backed by `rk-wire`'s zero-`serde_json`
//! JSON and `k8s\0` protobuf codecs.

use core::ops::{Deref, DerefMut};

use rk_api_core::Service;
use rk_api_discovery::EndpointSlice;
use rk_api_meta::ObjectMeta;
use rk_api_meta::schema::Message;
use rk_client_api::{
    ClientError, ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource, ResourceObject,
};
use rk_wire::{DecodeOptions, ScratchBuf, WireFormat, decode, encode};

/// Zero-overhead `#[repr(transparent)]` [`ResourceObject`] wrapper around
/// `rk_api_core::Service` (`v1/Service`) for [`rk_informer::SharedIndexInformer`].
#[derive(Clone, Debug, Default, PartialEq)]
#[repr(transparent)]
pub struct ServiceResource(pub Service);

impl ServiceResource {
    /// Consumes this wrapper and returns the inner [`Service`].
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> Service {
        self.0
    }
}

impl From<Service> for ServiceResource {
    #[inline]
    fn from(value: Service) -> Self {
        Self(value)
    }
}

impl Deref for ServiceResource {
    type Target = Service;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ServiceResource {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl ResourceObject for ServiceResource {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("services")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Service")
    }

    fn is_namespaced() -> bool {
        true
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        encode_message(&self.0, format)
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_message::<Service>(body).map(Self)
    }
}

/// Zero-overhead `#[repr(transparent)]` [`ResourceObject`] wrapper around
/// `rk_api_discovery::EndpointSlice` (`discovery.k8s.io/v1/EndpointSlice`) for
/// [`rk_informer::SharedIndexInformer`].
#[derive(Clone, Debug, Default, PartialEq)]
#[repr(transparent)]
pub struct EndpointSliceResource(pub EndpointSlice);

impl EndpointSliceResource {
    /// Consumes this wrapper and returns the inner [`EndpointSlice`].
    #[inline]
    #[must_use]
    pub fn into_inner(self) -> EndpointSlice {
        self.0
    }
}

impl From<EndpointSlice> for EndpointSliceResource {
    #[inline]
    fn from(value: EndpointSlice) -> Self {
        Self(value)
    }
}

impl Deref for EndpointSliceResource {
    type Target = EndpointSlice;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for EndpointSliceResource {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl ResourceObject for EndpointSliceResource {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::new("discovery.k8s.io", "v1", "endpointslices")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new("discovery.k8s.io", "v1", "EndpointSlice")
    }

    fn is_namespaced() -> bool {
        true
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        encode_message(&self.0, format)
    }

    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_message::<EndpointSlice>(body).map(Self)
    }
}

fn to_wire_format(format: ContentFormat) -> Result<WireFormat, ClientError> {
    match format {
        ContentFormat::Json => Ok(WireFormat::Json),
        ContentFormat::Protobuf => Ok(WireFormat::Protobuf),
        ContentFormat::Cbor => Err(ClientError::codec(
            "CBOR wire format is not supported by rk-proxy codecs",
        )),
    }
}

fn encode_message<M: Message>(msg: &M, format: ContentFormat) -> Result<EncodedBody, ClientError> {
    let wf = to_wire_format(format)?;
    let mut out = Vec::with_capacity(512);
    let mut tmp = ScratchBuf::new();
    encode(msg, wf, false, &mut out, &mut tmp)
        .map_err(|err| ClientError::codec(err.to_string()))?;
    Ok(EncodedBody::new(format, out))
}

fn decode_message<M: Message>(body: &EncodedBody) -> Result<M, ClientError> {
    let wf = to_wire_format(body.format)?;
    let mut warnings = Vec::new();
    decode(
        body.as_slice(),
        wf,
        &DecodeOptions::default(),
        &mut warnings,
    )
    .map_err(|err| ClientError::codec(err.to_string()))
}

/// Defines a `#[repr(transparent)]` [`ResourceObject`] wrapper for a typed
/// built-in kind (the NetworkPolicy controller's informers).
macro_rules! typed_resource {
    ($(#[$doc:meta])* $name:ident($ty:ty), $group:literal, $resource:literal, $kind:literal, $namespaced:literal) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq)]
        #[repr(transparent)]
        pub struct $name(pub $ty);

        impl ResourceObject for $name {
            fn gvr() -> GroupVersionResource {
                GroupVersionResource::new($group, "v1", $resource)
            }

            fn gvk() -> GroupVersionKind {
                GroupVersionKind::new($group, "v1", $kind)
            }

            fn is_namespaced() -> bool {
                $namespaced
            }

            fn metadata(&self) -> &ObjectMeta {
                &self.0.metadata
            }

            fn metadata_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }

            fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
                encode_message(&self.0, format)
            }

            fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
                decode_message::<$ty>(body).map(Self)
            }
        }
    };
}

typed_resource!(
    /// `networking.k8s.io/v1/NetworkPolicy`.
    NetworkPolicyResource(rk_api_networking::NetworkPolicy),
    "networking.k8s.io",
    "networkpolicies",
    "NetworkPolicy",
    true
);
typed_resource!(
    /// `v1/Pod`.
    PodResource(rk_api_core::Pod),
    "",
    "pods",
    "Pod",
    true
);
typed_resource!(
    /// `v1/Namespace`.
    NamespaceResource(rk_api_core::Namespace),
    "",
    "namespaces",
    "Namespace",
    false
);
typed_resource!(
    /// `v1/Node`.
    NodeResource(rk_api_core::Node),
    "",
    "nodes",
    "Node",
    false
);
