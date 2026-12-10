#![no_main]

//! Compile arbitrary text as a CEL expression against the default Kubernetes
//! validation environment. CRD authors control this input, so the lexer,
//! parser, type checker and static cost estimator must all be panic-free.

use libfuzzer_sys::fuzz_target;
use rk_cel::{CompileEnv, CompiledProgram};

fuzz_target!(|data: &[u8]| {
    let Ok(source) = std::str::from_utf8(data) else {
        return;
    };
    let env = CompileEnv::default();
    if let Ok(program) = CompiledProgram::compile(source, &env) {
        // Compilation succeeded: the static cost estimate must succeed too.
        let _ = program.celgo_max_cost(&env, 1 << 20);
    }
});
