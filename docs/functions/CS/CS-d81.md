# civ-pci scan_function

Function ID: CS-d81 (domain CS)

## Tier 1: Beginner

Reads one function's identity through the validated read layer: the maker's number, which doubles as the presence test (the all-ones value means nothing is wired at the address, and that is a named rejection before anything else is read); then the model number, the category code, and the header shape with its multi-function flag. The result is one small copyable record the bus walk and the device registry consume; nothing is written and no address-window probing happens here (the write-all-ones probe protocol belongs to the port layer, tickets CEP-129 and CEP-130).

## Tier 2: Silicon Reality

O(1): four seam reads (the vendor and device words, the class dword, the header word) each behind the offset gate, plus one presence classification, one header decode, and one flag extraction; constant memory, no allocation, no state mutation. The absent vendor short-circuits after the first read, so no register of an absent function is ever trusted or stored.

## Silent Failure Checklist

1. Fallbacks: none; the absent vendor is a typed rejection, never a zeroed identity record.
2. Truncation: not reachable here: the offset gate bounds every read inside the 256-byte space; short or absent backing is the port layer's concern (ticket CEP-129).
3. Wrapping: none; identity fields are copied verbatim, not computed with.
4. Error codes: VendorAbsent for the all-ones vendor; BadDevice and BadFunction from the address constructor; BadOffset only if a named register offset were invalid (unreachable with the shipped constants).
