# civ-vfs proof_permission_default_deny

Function ID: CS-e24 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete raw mode and capability widths with the principal class and access kind masked to their enumerations: the gate grants exactly when the caller's class triple holds the kind bit and the presented capability set holds the class bit the kind requires (an independent reference recomputes the condition from the documented layout), every denial is one of the two typed arms, and no input combination crashes.

## Tier 2: Silicon Reality

Bounded model: full symbolic u16 mode and u8 capability spaces, three-by-three class and kind discriminants, and one shift-mask comparison per side recomputed independently inside the harness; unwind bound 10. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the grant condition is an exact iff.
2. Truncation: the modeled masks drop only bits the shifts cannot see, and the iff over full widths pins that.
3. Wrapping: none exercised; shifts and masks only.
4. Error codes: PermissionDenied, CapabilityMissing pinned by the declared-set assertion.
