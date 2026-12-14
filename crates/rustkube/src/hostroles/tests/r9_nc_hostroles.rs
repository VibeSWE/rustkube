//! DO-NOT-LAND: the r9 R8-1 discovery defect test on the r8 head.

use super::*;

#[test]
fn nc_r8_1_a_main_process_is_evidence_without_a_unit_file() {
    let block = |id: &str, pid: u32| {
        format!(
            "Id={id}\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nFragmentPath=\n\
             DropInPaths=\nControlGroup=\nMainPID={pid}\n"
        )
    };
    let show = [
        block(service::SERVER_UNIT, 0),
        block(service::AGENT_UNIT, 0),
        block(service::AGENT_RT_UNIT, 13),
    ]
    .join("\n");
    let units = parse_show(&show, &service::ALL_UNITS);
    if let Ok(roles) = discover(units, &reader(&[])) {
        panic!(
            "R8-1 DEFECT: {} with MainPID=13 and no unit file was discovered as absent \
             (agent_rt={}, unit={:?})",
            service::AGENT_RT_UNIT,
            roles.agent_rt,
            roles.unit(service::AGENT_RT_UNIT)
        );
    }
}
