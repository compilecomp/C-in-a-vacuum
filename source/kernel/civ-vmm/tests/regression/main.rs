// CEP:FILE: source/kernel/civ-vmm/tests/regression/main.rs
// CEP:WHAT: The crate root of the civ-vmm regression test target: declares the walk-geometry regression matrix modules (the classification matrix and the near-miss negative matrix) and their shared scaffolding.
// CEP:WHY: Cargo discovers one integration-test target per directory main; the 50-test regression matrix for the walk_covering deepest-level classification defect (standards 61.3) exceeds the 800-line CC file bound as one file, so it ships as two domain modules over one scaffolding module, the same split convention the wave C test files recorded.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion in any declared module fails the cargo test run and blocks CI.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm --test regression; results recorded in verification/evidence/test-run.log.

//! Regression matrices for the civ-vmm walk engine.

mod scaffold;
mod vmm_walk_geometry_matrix;
mod vmm_walk_negative_matrix;
