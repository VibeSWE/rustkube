//! `includes` of the `kubernetes.lists` library (version 1, v1.37).

use rk_dyndoc::DynNode;

use super::{arg_req, collect_list_items};
use crate::cost::CostTracker;
use crate::error::CelError;
use crate::value::{CelValue, cel_eq_metered};

/// `<dyn>.includes(<dyn>)` (`kubernetes.lists` version 1): a list receiver
/// contains the argument, or any other receiver equals it. Lets a DRA selector
/// treat a scalar and a list-valued attribute alike.
pub(super) fn eval_includes<'a>(
    recv: &CelValue<'a>,
    args: &[CelValue<'a>],
    scratch_bytes: &mut Vec<u8>,
    cost: &mut CostTracker,
) -> Result<CelValue<'a>, CelError> {
    let wanted = arg_req(args, 0, "includes")?;
    let is_list = match recv {
        CelValue::List(_) => true,
        CelValue::DocRef(d, _) => matches!(d.raw(), DynNode::Array(_)),
        _ => false,
    };
    if !is_list {
        return cel_eq_metered(recv, wanted, scratch_bytes, cost).map(CelValue::Bool);
    }
    let items = collect_list_items(recv, scratch_bytes)?;
    cost.charge((items.len() as u64).max(1))?;
    for item in items.iter() {
        if cel_eq_metered(item, wanted, scratch_bytes, cost)? {
            return Ok(CelValue::Bool(true));
        }
    }
    Ok(CelValue::Bool(false))
}
