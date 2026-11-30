// CEP:FILE: fixtures/ud_compliant.rs
// CEP:WHAT: Self-test fixture for a configured rule scenario.
// CEP:WHY: The gate requires one violating and one compliant scenario per rule; this fixture is that scenario.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; fixture only.
// CEP:ASSUMES: fixture only.
// CEP:COST: offline; runtime cost irrelevant.
// CEP:EVIDENCE: cep_lint --self-test scenario.
// CEP:SECURITY: fixture contains no secrets.

// CEP:WHAT: An unsafe block with the documenting field.
// CEP:WHY: Exercises the unsafe-doc check in its passing form.
// CEP:STATUS: complete
// CEP:FAILURE: none; fixture only.
// CEP:ASSUMES: fixture only.
// CEP:COST: offline; runtime cost irrelevant.
// CEP:EVIDENCE: cep_lint --self-test scenario UNSAFE-DOC.
// CEP:UNSAFE: the store writes a fixed MMIO register; the address is a hardware constant.
fn masked_write() {
    unsafe { let register = 1; }
}
