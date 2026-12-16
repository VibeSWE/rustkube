//! Presentation (`meta.k8s.io/v1` `Table` printers) and version-conversion
//! (`autoscaling/v1` <-> `autoscaling/v2` HPA) helpers split out of
//! `rk-apiserver` so they compile in parallel with the core request pipeline.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod hpa;
pub mod table;
