# test_cascade_delivers_far_deadlines_exactly

Function ID: CS-c95 (domain CS)

## Tier 1: Beginner

Checks that far-future timers still fire exactly on time: one timer is set just past the 64-tick mark, one just past the 4096-tick mark, and one just past the 262144-tick mark. Each fires exactly once, at exactly its deadline, after the wheel has carried it down through every cascade level on the way.

## Tier 2: Silicon Reality

Three wheels, each with one one-shot in the level-one (64 + 5), level-two (4096 + 5), and level-three (262144 + 5) windows; the driver advances one tick at a time across every intermediate cascade boundary, so a missed boundary (late fire) or an early cascade into the visited level-zero slot (early fire) both fail the exact (tick, identifier) assertion. The level-three scenario drives 262144 model ticks - the full coarsest-level slot visit period - which is the dominant runtime of the suite and the reason the symbolic harnesses (CS-b43) bound their windows near zero instead; the placement accounting is asserted per level before the drive (level_count 1 at levels one, two, three respectively), and the wheels end empty with overflow_drops 0. The cascade moves entries without re-minting identifiers, so the fired identifier equality also pins identifier stability across moves.

## Silent Failure Checklist

1. Fallbacks: none; each scenario asserts exactly one fire per timer with the scheduled identifier.
2. Truncation: none; deadlines and identifiers are compared whole.
3. Wrapping: none exercised (bounded 2^24-tick horizon window); the tick counter advances by checked-add one at a time.
4. Error codes: none expected on the accepted paths; an unexpected typed failure fails the test via the driver's expect.
