# TicketLock::acquire

Function ID: CS-a72 (domain CS)

## Tier 1: Beginner

Takes a number (a ticket) from the lock's counter and returns it. The caller owns the critical section exactly when its ticket number equals the lock's now-serving counter. If the counter is at its 32-bit ceiling, the call refuses with a typed error and nothing changes.

## Tier 2: Silicon Reality

O(1): one comparison against u32::MAX, one read of next_ticket, one increment, one Ticket construction; allocation-free. The linearization point is the next_ticket increment (the ticket allocation transition); the intended x86-64 mapping is LOCK XADD on the ticket counter returning the pre-increment value, with the caller spinning on now_serving via acquire loads (plain x86-64 loads already carry acquire semantics). Modeled memory-ordering contract: the allocation transition is atomic and totally ordered; on the port, a LOCK-prefixed read-modify-write is sequentially consistent on x86-64, at least the Acquire/Release pairing this model requires (exact AtomicU32 ordering choice recorded under ticket CEP-96). The u32 counter width bounds the lock's lifetime to 2^32-1 total acquires; the fail-closed ceiling keeps ticket values unique, which is the no-ABA argument (tickets never reuse a value, so a served ticket can never become the holder again; the width bound is ticket CEP-97).

## Silent Failure Checklist

1. Fallbacks: none; refusal returns TicketOverflow rather than reusing a ticket value.
2. Truncation: none; the ticket is the full u32 counter value.
3. Wrapping: next_ticket never wraps; acquire fails closed at u32::MAX (the 2^32-1 boundary), and the guarded increment is overflow-free (pinned by harness CS-b22).
4. Error codes: TicketOverflow when next_ticket == u32::MAX, state unchanged.
