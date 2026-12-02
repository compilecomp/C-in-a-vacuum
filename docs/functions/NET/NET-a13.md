# test_ethernet_round_trip_classifies_exactly

Function ID: NET-a13 (domain NET)

## Tier 1: Beginner

The Ethernet classification witness: every EtherType value classifies into exactly IPv4, ARP, or the typed Unsupported carrying the raw value; the dispatch gate fails closed with the exact error for unknown types; and construct-then-parse is the field-exact identity.

## Tier 2: Silicon Reality

Host-side test witness over the known EtherTypes plus unknown values; pins the total classification (a valid frame parses whatever it carries) and the gate (the two modeled protocols reach consumers, everything else is typed data), the same properties harness NET-b02 proves symbolically.

## Silent Failure Checklist

1. Fallbacks: none; unknown types are typed classifications, never silent drops.
2. Truncation: none; fixed-width fields.
3. Wrapping: none; fixed-width fields.
4. Error codes: UnsupportedEtherType carrying the raw value for every type outside IPv4 and ARP.
