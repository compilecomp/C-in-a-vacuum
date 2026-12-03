// CEP:FILE: source/kernel/civ-vmm/tests/iommu/main.rs
// CEP:WHAT: The crate root of the civ-vmm iommu test target: declares the four device matrices (mapping MEM-c18, translate MEM-c19, window MEM-c20, ring MEM-c21) and their shared scaffolding module.
// CEP:WHY: Cargo discovers one integration-test target per directory main; the four device matrices exceed the 800-line CC file bound as one file, so they ship as four domain modules over one scaffolding module, the same split convention the regression target and the wave C test files recorded.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion in any declared module fails the cargo test run and blocks CI.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm --test iommu; results recorded in verification/evidence/test-run.log.

//! The IOMMU device test target: four adversarial matrices over one shared
//! scaffolding module.

mod iova_matrix;
mod ring_matrix;
mod scaffold;
mod translate_matrix;
mod window_matrix;
