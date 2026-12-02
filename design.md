# CIV-MASTER-001
# REAL-TIME EXECUTION, CONCURRENCY, ISOLATION, AND LOW-LATENCY GRAPHICS EXPANSION

**Proposed revision:** 1.2  
**Document status:** Architectural expansion; implementation and proof obligations remain open  
**Applies to:** CIV-MASTER-001 §§1, 3, 4, 5, 8, 9, 10, 12, 14, 15, 16, 19, 21, and 22  
**Architecture:** x86-64 monolithic kernel; Rust primary implementation; x86-64 assembly for narrowly defined low-level paths  
**Graphics interface:** Vulkan  
**Formal foundation:** Lean 4, supplemented by concurrency, model-checking, SMT, SAT, and TQBF tools

---

## 0.4 Expansion scope and architectural rules

This expansion adds detailed requirements for predictable execution, concurrency control, authority isolation, device-memory protection, and low-latency interactive workloads. It extends the existing CIV architecture. It does not replace the monolithic-kernel design, the existing memory manager, the Vulkan interface, or the existing formal-verification strategy.

The expansion introduces a shared **Real-Time and Isolation Framework (RTIF)**. RTIF is a set of cooperating kernel services and contracts, not a single global scheduler, global lock, or centralized execution bottleneck.

RTIF coordinates:

- CPU topology and NUMA locality.
- Scheduling classes, deadlines, budgets, and affinity.
- Interrupt placement and deferred work.
- Synchronization and reclamation policies.
- CPU, memory, GPU, and device isolation.
- Latency-sensitive graphics, audio, and input paths.
- Resource accounting and interference telemetry.

RTIF MUST preserve subsystem ownership. The scheduler remains responsible for CPU dispatch; the memory manager remains responsible for memory mappings; the IOMMU manager remains responsible for DMA translation; the GPU manager remains responsible for GPU address spaces and queues; and the authority system remains responsible for granting access.

### 0.4.1 Design rules

1. Fast paths SHOULD remain local to the CPU, NUMA node, device, or queue that owns the relevant state.
2. Global coordination MUST NOT be placed on routine high-frequency paths unless correctness requires it.
3. Every real-time guarantee MUST state its workload, hardware, interference, and admission assumptions.
4. Lock-free MUST NOT be used as a synonym for wait-free.
5. Zero-copy MUST NOT be interpreted as zero synchronization, zero validation, or unrestricted device access.
6. A formal proof MUST identify its model boundary and assumptions.
7. Hardware features MUST be discovered and validated at runtime. Optional x86-64 features MUST NOT be assumed universally available.
8. Performance claims MUST be supported by reproducible measurements, including tail latency and worst observed interference.
9. Security mechanisms MUST fail closed when required isolation hardware is absent or malfunctioning.
10. A subsystem MUST provide a safe fallback when an optional optimization is unavailable.

---

## 0.5 Additional system requirements

The following requirements extend CIV-REQ-001 through CIV-REQ-015.

| Requirement | Name | Requirement |
|---|---|---|
| CIV-REQ-016 | Contention control | Minimize synchronization contention while preserving the specified correctness and progress guarantees. |
| CIV-REQ-017 | Conditional starvation freedom | Provide starvation freedom for eligible work under declared fairness, admission, and resource-feasibility assumptions. |
| CIV-REQ-018 | NUMA locality | Prefer memory- and execution-local scheduling and allocation when doing so does not violate stronger scheduling or security constraints. |
| CIV-REQ-019 | Deadline contracts | Support explicit execution budgets and deadlines for admitted real-time work. |
| CIV-REQ-020 | Primitive contracts | Specify memory ordering, linearization, ownership, cancellation, and progress guarantees for every synchronization primitive. |
| CIV-REQ-021 | Capability authority | Mediate access to protected kernel and device objects through explicit, unforgeable authority. |
| CIV-REQ-022 | DMA authorization | Prevent a device from accessing memory outside its currently authorized DMA mappings. |
| CIV-REQ-023 | Hardware isolation | Apply supported CPU, IOMMU, GPU, and memory isolation controls according to declared hardware profiles. |
| CIV-REQ-024 | Cryptographic leakage analysis | Verify cryptographic functional correctness and analyze implementation leakage at the relevant compiler and machine-code layers. |
| CIV-REQ-025 | Adversarial state-space analysis | Use bounded adversarial models to discover and document reachable security failures within declared model limits. |
| CIV-REQ-026 | GPU submission latency | Minimize avoidable CPU overhead, copying, and synchronization in authorized Vulkan submission paths. |
| CIV-REQ-027 | Direct scanout | Support direct scanout when display hardware, surface properties, security policy, and presentation conditions permit. |
| CIV-REQ-028 | Audio latency | Provide bounded and measurable latency behavior for admitted audio workloads. |
| CIV-REQ-029 | Input latency | Provide low-overhead, ordered, timestamped input delivery with explicit authorization and isolation. |
| CIV-REQ-030 | CPU shielding | Support reservation and shielding of CPUs for admitted latency-critical workloads. |
| CIV-REQ-031 | Interference accounting | Measure and report scheduling, interrupt, migration, cache, memory, and device interference affecting critical workloads. |
| CIV-REQ-032 | Safe overload behavior | Define deterministic degradation, throttling, rejection, or fallback behavior when resource budgets cannot be met. |
| CIV-REQ-033 | Reclamation safety | Prevent reuse of objects and memory while any permitted reader, device, or asynchronous operation may still reference them. |
| CIV-REQ-034 | Device reset containment | Ensure reset, removal, or failure invalidates stale device ownership and prevents post-reset access through obsolete mappings or handles. |

---

# 3. KERNEL CORE EXPANSION

## 3.4 Scheduler: NUMA-aware hybrid deadline and fair scheduling

### 3.4.1 Purpose

The scheduler MUST support general-purpose throughput, interactive responsiveness, and admitted real-time workloads without treating these goals as interchangeable.

CIV SHALL use a hybrid scheduling architecture composed of multiple scheduling classes. The exact class implementation MAY evolve, but the class contracts and precedence rules MUST remain explicit.

The scheduler MUST support:

- Deadline-driven execution for admitted tasks with explicit timing contracts.
- Interactive scheduling for latency-sensitive but non-hard-real-time tasks.
- Fair-share scheduling for ordinary application and service workloads.
- Throughput-oriented work distribution for parallel workloads.
- Background execution for work that may be delayed.
- CPU affinity, isolation, and NUMA-aware placement.
- Priority inheritance or an equivalent protocol for bounded priority inversion.
- Admission control and defined overload behavior.

### 3.4.2 Scheduling classes

The initial class model is:

**Class A: Critical real-time**

- Uses explicit runtime budgets and deadlines.
- Candidate policy: Earliest Deadline First (EDF) within an admitted scheduling domain.
- MUST undergo admission control.
- MUST define whether deadlines are hard, firm, or soft.
- MUST define budget replenishment, overrun handling, blocking behavior, and cancellation.
- MUST NOT be granted merely because an application requests a high priority.

**Class B: Interactive latency-sensitive**

- Uses bounded response targets and elevated dispatch preference.
- MAY use fixed priority, short scheduling quanta, or deadline-like reservations.
- MUST be prevented from permanently starving lower classes.
- MUST be rate-limited or demoted when behavior exceeds its declared profile.

**Class C: Fair-share**

- Uses a fair scheduling policy or multilevel feedback queue (MLFQ).
- MLFQ MAY classify behavior and adapt time slices.
- Fair-share policy MUST account for process or service weights and accumulated CPU usage.
- Fair-share work MUST receive service under the declared fairness assumptions.

**Class D: Throughput**

- Prioritizes CPU utilization, parallelism, cache locality, and queue balancing.
- MAY use work stealing and batch execution.
- MUST yield or be preemptible when higher classes require service.
- MUST account for NUMA placement and migration cost.

**Class E: Background**

- Runs opportunistically when higher classes do not require capacity.
- MAY be delayed or throttled under load.
- MUST remain subject to resource limits and cancellation policy.

The scheduler MUST define a precedence and budget policy across classes. A class boundary MUST NOT silently become an unbounded priority inversion.

### 3.4.3 Deadline model and admission control

Each admitted real-time thread MUST have a scheduling contract containing at least:

- Scheduling domain.
- Period or minimum inter-arrival time, where applicable.
- Relative deadline.
- Execution budget.
- Maximum permitted blocking time.
- CPU affinity or eligible CPU set.
- Memory-residency requirements, if any.
- Interrupt and device dependencies.
- Criticality level.
- Overrun policy.
- Admission result and reason.

The scheduler MUST reject or downgrade a request if the declared workload cannot be admitted under the selected analysis and resource model.

For a simple uniprocessor EDF domain with independent periodic tasks and deadlines equal to periods, utilization-based admission analysis MAY be used. More complex systems require an analysis appropriate to their actual constraints, including blocking, non-preemptible regions, interrupt execution, migration, and multiprocessor interference.

CIV MUST NOT claim that EDF alone guarantees every deadline on a multiprocessor machine. The scheduling model MUST account for the selected global, partitioned, or clustered policy and its assumptions.

### 3.4.4 NUMA-aware placement

The scheduler MUST consume topology information from the CPU topology manager and NUMA manager.

Placement policy SHOULD prefer, in order, subject to scheduling constraints:

1. The current CPU when the thread remains eligible and migration is not beneficial.
2. An idle CPU in the same core or cache-sharing domain when appropriate.
3. An idle CPU in the same NUMA node.
4. A CPU in another NUMA node when local capacity is insufficient or policy requires migration.

The scheduler MUST account for:

- Per-node runnable load.
- Memory placement and locality.
- Cache affinity.
- CPU capacity differences.
- Core and SMT sibling relationships.
- Migration cost.
- Deadline slack.
- Thermal and power constraints.
- CPU hotplug and unavailable cores.

A task MUST NOT be moved solely to equalize queue lengths if doing so causes a larger locality or deadline penalty.

### 3.4.5 Work stealing

Work stealing MAY be used for throughput and fair-share queues.

Required behavior:

- Each CPU or scheduling domain SHOULD maintain local runnable work.
- A thief SHOULD inspect local and nearby NUMA domains before remote domains.
- Stealing MUST respect affinity, security-domain restrictions, scheduling class, and deadline constraints.
- Stealing MUST use a defined ownership-transfer protocol.
- Duplicate execution of one thread MUST be impossible.
- Queue removal and insertion MUST be linearizable or otherwise proven to preserve single-owner execution.
- Steal attempts MUST be bounded or backed off under contention.
- The scheduler MUST expose steal rates, failed steals, remote steals, and migration cost.

Real-time queues MUST NOT be treated as ordinary work-stealing queues unless the real-time scheduling analysis explicitly permits migration.

### 3.4.6 Starvation freedom and fairness

CIV-REQ-017 is conditional, not absolute.

The scheduler MUST define the assumptions under which an eligible thread is guaranteed eventual service. These assumptions include:

- The thread remains runnable and eligible.
- The CPU or scheduling domain continues making progress.
- Higher-priority admitted work does not consume all available capacity.
- The thread is not indefinitely blocked on an unavailable resource.
- Interrupt and non-preemptible execution remain within modeled bounds.
- The system is not in an unrecoverable overload or hardware-failure state.

A suitable liveness objective is:

`Eligible(t) ∧ FairnessAssumptions ∧ FeasibleResources -> EventuallyScheduled(t)`

The scheduler MUST use aging, bounded priority classes, fair-share accounting, or another documented mechanism to prevent avoidable starvation in non-real-time classes.

### 3.4.7 CPU shielding and latency-critical reservations

CIV MUST support a CPU shielding profile for authorized latency-critical workloads.

The profile MAY:

- Reserve selected CPUs or cores.
- Pin selected threads.
- Restrict ordinary task migration onto reserved CPUs.
- Redirect movable device interrupts away from reserved CPUs.
- Move timer and housekeeping work to non-reserved CPUs where supported.
- Reduce scheduler tick and accounting activity on isolated CPUs.
- Restrict background work on reserved CPUs.
- Apply SMT sibling policy.
- Prefer stable frequency and power states where platform policy permits.
- Track thermal throttling and hardware interference.

The kernel MUST retain the ability to service non-maskable interrupts, machine checks, critical IPIs, and other architecturally required events. Firmware activity, SMI behavior, hardware faults, and shared-resource contention may still interrupt or delay execution. CIV MUST NOT advertise absolute uninterrupted CPU execution.

CPU shielding MUST be capability-authorized and resource-accounted. Applications MUST NOT be able to reserve arbitrary system capacity without policy approval.

### 3.4.8 Scheduler observability

Required metrics:

- Dispatch latency.
- Wake-to-run latency.
- Runtime consumed.
- Budget overruns.
- Deadline misses.
- Queue wait time.
- Preemption count.
- Voluntary and involuntary context switches.
- CPU migration count.
- NUMA-local and remote execution.
- Work-steal attempts and successes.
- Interrupt time per CPU.
- Time spent in non-preemptible regions.
- Priority-inversion duration.
- Thermal and frequency state where available.

Measurements MUST distinguish average, percentile, maximum observed, and analytically bounded values. A maximum observed value is not automatically a worst-case execution-time proof.

---

## 3.5 Synchronization infrastructure: progress, ownership, and reclamation

### 3.5.1 Primitive classification

Every synchronization primitive MUST be classified by:

- Safety properties.
- Progress guarantee.
- Memory-ordering contract.
- Linearization point.
- Ownership model.
- Cancellation behavior.
- Timeout behavior.
- Interrupt-context legality.
- CPU-hotplug behavior.
- Reclamation strategy.
- Contention behavior.
- Verification status.

CIV MUST distinguish:

- **Obstruction-free:** an operation completes if it eventually executes without interference.
- **Lock-free:** system-wide progress is guaranteed, although an individual operation may starve.
- **Wait-free:** every operation completes within a bounded number of its own steps under the stated model.
- **Blocking:** progress may depend on another thread releasing a resource.

A primitive MUST NOT be labelled wait-free unless its implementation and proof establish the required bound.

### 3.5.2 Atomic operations

The atomic subsystem MUST specify:

- Supported widths and alignment.
- Atomicity guarantees.
- Acquire, release, acquire-release, and sequentially consistent semantics.
- Compare-and-swap behavior.
- Exchange and fetch operations.
- CPU feature dependencies.
- Compiler intrinsic mapping.
- x86-64 memory-model assumptions.
- Interaction with MMIO.
- Interaction with DMA and non-coherent devices.

CPU atomics MUST NOT be assumed to provide device-memory ordering or DMA cache coherency. Device synchronization MUST use the platform's specified barriers and cache-maintenance operations.

### 3.5.3 Queue contracts

Every lock-free or bounded queue MUST declare:

- SPSC, MPSC, SPMC, or MPMC topology.
- Fixed or dynamic capacity.
- Producer and consumer ownership.
- Full-queue behavior.
- Empty-queue behavior.
- Overflow and backpressure policy.
- Memory-ordering protocol.
- Linearization point.
- Cancellation behavior.
- Shutdown behavior.
- Element lifetime and reclamation.
- CPU migration constraints.
- Interrupt-context constraints.

The default design SHOULD prefer specialized SPSC or MPSC queues over a universal MPMC queue when topology permits. The simpler ownership model is generally easier to verify and often cheaper under contention.

### 3.5.4 RCU and epoch reclamation

CIV SHALL provide an RCU or epoch-based reclamation facility for suitable read-mostly structures.

Candidate uses include:

- Device and driver registries.
- Routing and lookup tables.
- Immutable security-policy snapshots.
- Read-mostly configuration.
- Shared metadata indexes.

The implementation MUST define:

- Reader entry and exit.
- Grace-period detection.
- Epoch advancement.
- Deferred destructor execution.
- CPU removal and hotplug.
- Reader preemption behavior.
- Stalled-reader handling.
- Memory-pressure behavior.
- Shutdown and subsystem teardown.
- Safe interaction with interrupt contexts.

A writer MUST NOT reclaim an object until every reader that could hold a reference has passed through the required quiescent state or equivalent proof condition.

Epoch reclamation MUST include a policy for indefinitely stalled or offline participants. A stalled reader MUST NOT cause silent unsafe reclamation. If it prevents reclamation, CIV MUST account for the retained memory and apply a defined recovery or backpressure policy.

### 3.5.5 Locking policy

CIV MUST NOT ban locks categorically.

Spinlocks MAY be used for short, bounded critical sections where sleeping is illegal or too expensive. Mutexes SHOULD be used for longer operations that may block. Read-write locks MAY be used where measured read concurrency justifies their complexity.

Required rules:

- No sleeping while holding a spinlock.
- Interrupt masking requirements MUST be explicit.
- Lock ordering MUST be documented.
- Lock dependency tracking SHOULD detect cycles during development.
- Lock hold time SHOULD be measured for latency-sensitive locks.
- Priority inversion MUST be handled by a declared protocol where it can affect deadlines.
- Lock acquisition from interrupt context MUST be constrained and documented.
- Nested locking MUST have a verifiable ordering rule.

### 3.5.6 Futex-like interface

CIV SHALL define a user-space synchronization interface provisionally named `CIV_FUTEX`.

The fast path MUST use user-space atomics without a kernel transition when the operation can complete locally.

The blocking path MUST provide an atomic compare-and-block operation or equivalent protocol that prevents a lost wakeup between checking the user-space word and entering the kernel wait queue.

Required operations:

- Wait while the word equals an expected value.
- Wake one waiter.
- Wake a bounded number of waiters.
- Wake all waiters.
- Timed wait.
- Requeue waiters where supported.
- Priority-inheritance wait and unlock, if implemented.
- Robust owner-death handling, if implemented.
- Cancellation and process-exit cleanup.

The ABI MUST define word width, alignment, address validation, shared/private semantics, memory-ordering requirements, timeout clock, error codes, and behavior when the mapping is unmapped or replaced.

Priority inheritance MUST NOT be claimed unless ownership tracking and transitive inheritance behavior are specified.

### 3.5.7 Synchronization verification

Mandatory proof and test objectives:

- No lost wakeups.
- No duplicate queue ownership.
- No invalid queue element lifetime.
- No use-after-free during concurrent lookup and removal.
- No invalid memory-ordering execution under the supported model.
- No deadlock under the declared lock-order rules.
- No unbounded priority inversion where bounded inversion is promised.
- Claimed lock-free operations satisfy their progress condition.
- Claimed wait-free operations satisfy their per-operation bound.
- RCU/epoch reclamation does not reclaim an object visible to a valid reader.

---

# 5. DEVICE AND DRIVER INFRASTRUCTURE EXPANSION

## 5.4 DMA and IOMMU authority manager

### 5.4.1 Purpose

All device DMA MUST be mediated by an explicit mapping and ownership subsystem. Drivers MUST NOT create arbitrary physical-memory access by programming device descriptors directly.

The DMA manager MUST coordinate:

- Device identity and requester identity.
- IOMMU domain assignment.
- DMA address-space allocation.
- Buffer ownership.
- Mapping and unmapping.
- Direction and permission.
- Cache-coherency operations.
- In-flight transfer tracking.
- Completion and cancellation.
- Device reset and removal.
- Mapping invalidation completion.

### 5.4.2 DMA mapping object

Each mapping MUST record at least:

- Device or requester identity.
- IOMMU domain.
- Backing memory object.
- DMA address range.
- Length.
- Direction: device-read, device-write, or bidirectional.
- Permission set.
- Mapping generation.
- Mapping state.
- Owner.
- In-flight reference count or equivalent.
- Required cache-maintenance operations.
- Revocation state.
- Completion state.

A driver MUST submit a DMA request through a validated mapping handle. A raw physical address MUST NOT be accepted as sufficient authority.

### 5.4.3 Required invariant

The primary authorization invariant is:

`For every device d and physical page p: DMAAccess(d, p) implies AuthorizedDMA(d, p)`

The implementation MUST additionally ensure that:

- The mapping belongs to the requesting device or its authorized domain.
- The direction is permitted.
- The backing object remains alive for the transfer lifetime.
- A revoked mapping cannot be reused for a new transfer.
- Device reset invalidates stale mapping generations.
- Unmapping does not complete until required in-flight operations and IOMMU invalidations are complete.
- A failed invalidation causes fail-closed behavior or device containment.

### 5.4.4 IOMMU lifecycle

The IOMMU manager MUST specify:

- Hardware discovery and feature validation.
- Remapping-unit initialization.
- Device-to-domain assignment.
- Page-table format and allocation.
- Mapping insertion and removal.
- IOTLB invalidation.
- Interrupt remapping where supported.
- Fault reporting.
- Device isolation groups.
- Shared requester limitations.
- Hotplug and reset.
- Fault recovery.
- Shutdown.

If hardware grouping prevents safe isolation of one device from another, CIV MUST document the shared trust boundary and MUST NOT claim per-device isolation.

### 5.4.5 GPU DMA and GPU virtual memory

GPU memory mappings MUST be integrated with the GPU address-space manager and IOMMU policy.

The GPU manager MUST track:

- Process or security-domain ownership.
- GPU virtual address ranges.
- Backing memory objects.
- Access permissions.
- Queue references.
- In-flight command references.
- Page-fault behavior.
- Mapping invalidation.
- Device-loss and reset behavior.

A GPU command buffer MUST NOT retain access to a resource after its authorized lifetime has ended. Destruction MUST wait for, cancel, or otherwise safely retire all commands that may reference the resource.

---

# 8. GRAPHICS, COMPUTE, AND AUDIO EXPANSION

## 8.4 Low-latency graphics and presentation

### 8.4.1 Objective

CIV MUST provide a low-overhead graphics path for interactive applications while preserving GPU isolation, Vulkan semantics, and display ownership.

The graphics architecture SHOULD minimize:

- Unnecessary user/kernel transitions.
- Unnecessary command-buffer copies.
- Unnecessary CPU-side serialization.
- Unnecessary GPU/CPU synchronization.
- Unnecessary image copies.
- Presentation queue delay.
- Compositor work when direct scanout is valid.

Low latency MUST NOT bypass validation, capability checks, memory ownership, or device synchronization.

### 8.4.2 Vulkan submission path

The Vulkan runtime and driver interface SHOULD support:

- User-space command-buffer construction.
- Validated command submission.
- Persistent mappings where safe and supported.
- GPU-visible memory allocation.
- Explicit synchronization.
- Timeline semaphores where supported.
- Batched submission.
- Queue-family specialization.
- Per-process or per-domain GPU resource accounting.
- Low-overhead completion notification.
- Device-loss recovery.

The kernel MUST retain control over the authorization boundary for GPU resources and submission. User-space command construction MUST NOT imply unrestricted access to GPU ring buffers, privileged registers, firmware interfaces, or submission doorbells.

The driver MUST validate all kernel-relevant command metadata and memory references. Hardware command validation MAY be used where available, but its trust and coverage MUST be documented.

### 8.4.3 GPU queue policy

The GPU queue manager MUST define:

- Queue ownership.
- Queue-family capabilities.
- Submission ordering.
- Synchronization dependencies.
- Preemption and priority support.
- Resource quotas.
- Fault attribution.
- Reset behavior.
- Queue teardown.
- Cross-process isolation.

A latency-critical graphics queue MAY receive elevated scheduling preference where the GPU supports it. CIV MUST NOT promise GPU preemption or deadline guarantees on hardware that does not provide the required mechanism.

### 8.4.4 Direct scanout

The presentation engine SHOULD support direct scanout when:

- The display controller supports the required plane and format.
- The surface format, modifier, scaling, color space, and synchronization requirements are compatible.
- The buffer is authorized for scanout.
- The surface is not subject to transformations requiring composition.
- Security policy permits the direct display path.
- The display state is stable for the presentation interval.

When direct scanout is unavailable, the compositor MUST provide a correct fallback.

The compositor SHOULD support:

- Hardware overlay planes.
- Asynchronous composition where supported.
- Damage tracking.
- Frame pacing.
- Variable refresh rate where supported.
- Multi-monitor scheduling.
- Color management.
- HDR where supported.
- Explicit acquire/release synchronization.

Direct scanout MUST NOT be treated as a security bypass. Display buffers and presentation ownership remain subject to access-control and lifetime rules.

### 8.4.5 Micro-compositor

CIV SHOULD implement a low-overhead compositor path for simple and latency-sensitive desktop configurations.

The micro-compositor MAY:

- Prefer direct scanout for a single eligible fullscreen surface.
- Use hardware overlays for eligible secondary surfaces.
- Avoid full-screen recomposition when damage tracking permits.
- Use explicit synchronization rather than implicit global waits.
- Preserve a general compositor fallback for unsupported layouts.

It MUST correctly handle focus, occlusion, display hotplug, mode changes, protected content policy, and surface revocation.

---

## 8.5 Low-latency audio

### 8.5.1 Audio execution model

The audio engine MUST define:

- Sample formats.
- Channel layouts.
- Sample rates.
- Clock domains.
- Buffer sizes.
- Period sizes.
- Queue depth.
- Timestamp semantics.
- Latency targets.
- Underrun and overrun behavior.
- Device-removal behavior.
- Resampling behavior.
- Scheduling class and budget.

The real-time audio callback MUST avoid unbounded operations.

The callback path MUST NOT perform:

- General-purpose heap allocation.
- Blocking filesystem or network I/O.
- Unbounded lock acquisition.
- Synchronous device discovery.
- Unbounded logging.
- Unbounded waits for another thread.

### 8.5.2 Buffering and queues

Audio paths SHOULD use preallocated buffers and bounded single-producer/single-consumer queues where the producer-consumer topology permits.

Every audio queue MUST define:

- Producer and consumer.
- Capacity.
- Buffer ownership.
- Full and empty behavior.
- Timestamp and clock domain.
- Drop, repeat, silence-fill, or backpressure policy.
- Memory-ordering protocol.
- Device completion semantics.

The system MUST measure underruns, overruns, callback execution time, wakeup latency, queue depth, and clock drift.

### 8.5.3 Audio scheduling

Admitted audio threads MAY use the real-time scheduling class with explicit budgets and deadlines.

Audio admission MUST account for:

- Number of streams.
- Sample rate and channel count.
- Processing graph complexity.
- Buffer period.
- Resampling and mixing cost.
- Device interrupt behavior.
- CPU affinity.
- Memory residency.
- Competing real-time workloads.

When admission fails, the system MUST return a defined error or select a documented lower-quality mode. It MUST NOT silently overcommit and then claim a real-time guarantee.

---

## 8.6 Low-latency input

The input subsystem MUST provide a bounded, ordered event path from device interrupt or polling completion to the authorized consumer.

Required behavior:

- Timestamp events at the earliest reliable point available.
- Preserve per-device ordering.
- Detect dropped or malformed events.
- Validate HID reports and device state.
- Route events according to focus and capability policy.
- Avoid unnecessary copies where safe.
- Use bounded queues.
- Handle hotplug and device reset.
- Prevent one untrusted device from exhausting global input resources.

Input timestamps MUST identify their clock source and precision. The system MUST NOT claim hardware-event timestamps when only software receipt timestamps are available.

A game or interactive application MAY receive a low-latency input capability scoped to permitted devices and event classes. Focus changes and revocation MUST take effect according to a documented synchronization rule.

---

# 9. SECURITY INFRASTRUCTURE EXPANSION

## 9.7 Object-capability authority model

### 9.7.1 Purpose

CIV SHALL use object capabilities as a primary mechanism for expressing authority over protected kernel objects and services.

A capability represents authority to perform a defined set of operations on a specific object or object class. Possession of a valid capability is necessary but not always sufficient: global policy, object state, resource limits, and mandatory restrictions MAY impose additional checks.

### 9.7.2 Protected objects

The capability model SHOULD cover:

- Processes and threads.
- Address spaces and memory objects.
- Files and directories.
- Devices and device interfaces.
- GPU devices, queues, and resources.
- Network endpoints and sockets.
- IPC endpoints.
- Timers and event objects.
- Display surfaces and input devices.
- CPU reservations and real-time scheduling domains.
- DMA buffers and mapping handles.

### 9.7.3 Capability representation

A capability MUST identify or securely reference:

- Object identity.
- Granted operation set.
- Scope or subrange, where applicable.
- Object generation or lifetime identity.
- Derivation constraints.
- Revocation state or revocation mechanism.
- Optional audit metadata.

The representation MUST prevent untrusted code from forging or modifying authority. Implementation options include protected kernel tables, unforgeable handles, tagged references where supported, or another formally specified representation.

A numeric handle alone MUST NOT be treated as unforgeable if an attacker can guess or reuse it. Generation counters, namespace scoping, and validation MUST prevent stale-handle reuse.

### 9.7.4 Capability operations

The authority system MUST define:

- Creation and issuance.
- Validation.
- Derivation.
- Attenuation.
- Transfer.
- Duplication policy.
- Revocation.
- Delegation.
- Inheritance.
- Destruction.
- Audit.
- Object lifetime interaction.

Derivation MUST NOT increase authority unless a separately authorized operation explicitly grants additional rights.

Attenuation MUST be monotonic: a derived capability may grant fewer operations or a narrower scope, but not more than its parent.

### 9.7.5 Revocation

CIV MUST define revocation semantics for both direct capabilities and derived capabilities.

Candidate mechanisms include:

- Per-object generation changes.
- Revocation epochs.
- Revocation trees.
- Indirection through revocable capability records.
- Explicit capability-table invalidation.

The design MUST specify revocation latency and whether already-started operations may complete.

Revocation MUST NOT be described as instantaneous unless every relevant cache, in-flight operation, device reference, and delegated capability is covered by the mechanism.

### 9.7.6 Access invariant

The core authorization objective is:

`Access(p, o, a) implies ValidCapability(p, c) and Grants(c, o, a) and PolicyAllows(p, o, a)`

The system MUST ensure complete mediation at every protected operation boundary, including kernel entry points, driver interfaces, shared-memory control operations, GPU submission, and device mapping.

Traditional discretionary permissions MAY remain as a policy interface. Their effective authority MUST be represented through controlled capability issuance or an equivalent auditable authority path.

### 9.7.7 Capability security tests

Required tests:

- Forged-handle rejection.
- Stale-generation rejection.
- Unauthorized derivation rejection.
- Attenuation monotonicity.
- Transfer-policy enforcement.
- Revocation of direct and derived authority.
- Cross-process isolation.
- Cross-device isolation.
- Object destruction with outstanding references.
- Race testing between validation, revocation, and use.
- Audit completeness for privileged operations.

CIV MUST NOT claim privilege escalation is mathematically impossible without stating the trusted computing base, hardware assumptions, complete-mediation boundary, and verified implementation scope.

---

## 9.8 CPU and shared-resource isolation policy

CIV MUST provide a hardware-profile-driven isolation policy for shared microarchitectural resources.

The policy MUST account for:

- Last-level cache sharing.
- Private cache sharing.
- TLB sharing and invalidation behavior.
- Branch predictor sharing.
- SMT sibling execution.
- Shared execution units.
- Memory-controller contention.
- Interconnect contention.
- GPU and CPU shared-memory contention.
- Performance-counter exposure.
- Timer and scheduling leakage.

### 9.8.1 Cache partitioning

Where supported, CIV MAY use Intel Cache Allocation Technology, AMD QoS mechanisms, or equivalent hardware facilities.

The implementation MUST:

- Discover supported capabilities.
- Define allocation granularity and resource masks.
- Associate allocation policy with security domains or workload classes.
- Prevent unauthorized modification.
- Define fallback behavior.
- Measure isolation effectiveness.
- Document resources that remain shared.

Cache partitioning MUST NOT be described as complete microarchitectural isolation. It does not necessarily isolate memory controllers, interconnects, private caches, predictors, execution units, or all replacement and prefetch behavior.

### 9.8.2 SMT policy

CIV MUST support policies including:

- SMT disabled.
- Sensitive workload on an SMT core with sibling idle.
- Sensitive workload isolated from untrusted sibling threads.
- General SMT use for non-sensitive workloads.

The default policy for high-assurance security domains MUST be conservative until the hardware profile and threat analysis justify a less restrictive mode.

SMT policy changes MUST account for CPU topology, workload migration, and the possibility of a sibling becoming active after a policy transition.

### 9.8.3 Performance counters and timing sources

Access to performance counters MUST be capability-controlled.

CIV MUST restrict untrusted access to counters that can reveal another domain's activity. Timer precision MAY be reduced or virtualized for selected domains when required by the threat model, while preserving functionality that depends on timing.

Timer reduction is not a substitute for eliminating the underlying leakage channel.

---

## 9.9 Constant-time cryptographic implementation assurance

CIV MUST separate at least four distinct claims:

1. **Mathematical correctness:** the algorithm implements its intended mathematical function.
2. **Functional implementation correctness:** the source implementation refines the specified algorithm.
3. **Machine-code behavior:** the compiled instructions preserve the required control-flow and memory-access properties.
4. **Physical leakage resistance:** the implementation's timing, power, EM, and other observable behavior has been evaluated under a declared physical threat model.

Lean 4 MAY be used to prove mathematical properties, functional correctness, and refinement relations.

A Lean proof over source-level functions does NOT, by itself, prove that compiled machine code is constant-time. Compiler transformations, instruction selection, speculation, cache effects, and hardware behavior require separate analysis.

Required assurance methods SHOULD include:

- Secret-independent control flow.
- Secret-independent memory access patterns.
- Constant-time arithmetic primitives.
- Compiler and machine-code inspection.
- Leakage-oriented static analysis.
- Differential timing tests.
- Speculation-aware analysis where relevant.
- Power and EM testing for applicable threat models.
- Independent cryptographic review.

The cryptographic registry MUST record the algorithm, implementation, compiler version, target CPU profile, proof artifacts, machine-code analysis, test results, and residual risks.

---

# 10. MICROARCHITECTURAL SECURITY EXPANSION

## 10.1 Threat and mitigation matrix

For every supported CPU profile, CIV MUST record:

- Shared resource.
- Attacker-controlled activity.
- Victim activity.
- Observable channel.
- Required attacker capability.
- Applicable mitigation.
- Hardware dependency.
- Performance cost.
- Verification method.
- Residual risk.

The matrix MUST cover caches, TLBs, branch predictors, speculative execution, SMT, execution units, performance counters, memory controllers, interconnects, timers, page faults, scheduling behavior, and GPU contention.

## 10.2 Isolation policy manager

A policy manager SHOULD select mitigations according to security domain and hardware profile.

Possible actions:

- Cache allocation or partitioning.
- CPU affinity and core separation.
- SMT sibling restrictions.
- Speculation controls.
- Address-space transition mitigations.
- Performance-counter restrictions.
- Timer policy.
- Memory placement policy.
- GPU queue and memory isolation.
- Sensitive-operation scheduling.

The manager MUST expose which mitigations are active and which are unavailable. A requested policy that cannot be enforced MUST fail, downgrade with explicit consent, or report a documented residual risk. It MUST NOT silently report success.

## 10.3 Measurement limits

Microarchitectural testing MUST use repeatable workloads, controlled co-residency, multiple trials, and statistical analysis.

A test that fails to observe leakage does not prove universal absence of leakage. Results MUST be recorded as evidence for the tested hardware, software, configuration, and threat model.

---

# 12. USER-SPACE SYSTEM EXPANSION

## 12.2 Runtime synchronization ABI

The user-space runtime MUST expose the documented atomic, wait, wake, futex, shared-memory, and event interfaces.

The ABI MUST define:

- Stable operation identifiers.
- Structure layout and alignment.
- Versioning.
- Error codes.
- Timeout clock semantics.
- Cancellation semantics.
- Process-shared behavior.
- Memory-ordering requirements.
- Capability requirements.
- Compatibility policy.

Runtime libraries MUST NOT silently emulate a stronger synchronization guarantee than the kernel primitive provides.

## 12.3 Real-time workload API

CIV SHOULD expose a controlled API for requesting:

- Scheduling class.
- CPU affinity.
- Runtime budget.
- Period and deadline.
- CPU reservation or shielding.
- Memory locking or residency.
- Device queue priority where supported.
- Audio or input latency profile.

The API MUST return the effective admitted contract, not merely the requested values.

The API MUST require appropriate capabilities. It MUST enforce per-process and system-wide quotas.

Applications MUST be able to query:

- Admission status.
- Effective budget.
- Effective deadline.
- Eligible CPUs.
- Active isolation policy.
- Known unsupported guarantees.
- Runtime overruns and deadline misses.

---

# 14. FORMAL VERIFICATION EXPANSION

## 14.1 Verification tool responsibilities

CIV SHALL assign verification tasks to tools according to their strengths.

| Tool or method | Primary responsibility |
|---|---|
| Lean 4 | Definitions, invariants, functional correctness, refinement, proof-carrying certificates |
| TLA+ or equivalent | Temporal behavior, scheduler state machines, concurrency protocols, liveness |
| SMT | Arithmetic constraints, memory ranges, permissions, resource accounting, bit-vector properties |
| SAT | Bounded reachability and finite-state safety checks |
| TQBF | Alternating attacker/defender choices and bounded strategy questions |
| Alloy or equivalent | Structural relationships, ownership, authority graphs, configuration consistency |
| Model checking | State-space exploration of synchronization and lifecycle protocols |
| Machine-code analysis | Compiler output, control flow, memory access, constant-time properties |
| Dynamic testing | Runtime behavior, stress, race, fault, and performance evidence |
| Physical testing | Timing, power, EM, fault injection, and hardware-specific leakage |

No tool's output MUST be treated as proving a property outside its formal model.

## 14.2 Scheduler verification

The scheduler MUST have explicit state-machine models for:

- Runnable and blocked transitions.
- Wakeup and cancellation.
- Preemption.
- Budget accounting.
- Deadline replenishment.
- CPU migration.
- Work stealing.
- CPU hotplug.
- Interrupt interference.
- Priority inheritance.
- Overload handling.

Safety properties SHOULD include:

- A thread is never executing on two CPUs simultaneously.
- A thread is dispatched only when eligible.
- A thread cannot exceed an enforced budget without triggering the specified overrun behavior.
- CPU affinity is respected.
- A revoked reservation cannot be newly consumed.
- Scheduler accounting remains consistent across migration and preemption.

Liveness properties MUST state fairness and feasibility assumptions. Example:

`□((Runnable(t) ∧ Eligible(t) ∧ Feasible(t) ∧ Fairness) -> ◇Running(t))`

This is a conditional liveness objective, not an unconditional promise under arbitrary overload.

## 14.3 Synchronization verification

Formal models MUST cover:

- Compare-and-block futex behavior.
- Wakeup races.
- Queue insertion and removal.
- Memory reclamation.
- Epoch advancement.
- RCU grace periods.
- Lock ordering.
- Cancellation and teardown.
- CPU hotplug interaction.

The verification record MUST distinguish a proof of an abstract algorithm from validation of the concrete Rust and assembly implementation.

## 14.4 DMA and capability verification

The formal model MUST include:

- Device identity.
- IOMMU domain membership.
- Mapping permissions.
- Mapping generations.
- In-flight operations.
- Revocation.
- Reset.
- Device removal.
- Object lifetime.
- Capability derivation and transfer.

Required properties include:

`DMAAccess(d, p) -> AuthorizedDMA(d, p)`

`Access(p, o, a) -> ValidCapability(p, c) ∧ Grants(c, o, a) ∧ PolicyAllows(p, o, a)`

The model MUST include races between authorization, revocation, asynchronous completion, and object destruction.

## 14.5 Graphics and audio verification

Models SHOULD cover:

- Vulkan resource ownership.
- Queue submission and completion.
- Resource destruction with in-flight commands.
- GPU reset and device loss.
- Display surface ownership.
- Direct-scanout eligibility and revocation.
- Audio buffer ownership.
- Audio queue underflow and overflow.
- Clock-domain transitions.
- Input ordering and focus changes.

Formal proofs may establish ownership and protocol properties. They do not establish a hardware-specific frame-time or audio-latency bound without an appropriate execution-time and device model.

---

# 15. TQBF AND ADVERSARIAL ANALYSIS EXPANSION

## 15.1 Purpose

TQBF analysis SHALL be used for bounded adversarial questions where alternating attacker and defender choices matter.

It complements, rather than replaces, SAT, SMT, model checking, and ordinary testing.

## 15.2 Model construction pipeline

The analysis pipeline MUST:

1. Identify the security property.
2. Identify attacker-controlled inputs and actions.
3. Identify defender-controlled choices and policy responses.
4. Define the initial state.
5. Define state transitions.
6. Define the observation model.
7. Define resource and time bounds.
8. Encode the required quantifier order.
9. Solve the bounded formula.
10. Extract and minimize counterexamples where available.
11. Convert counterexamples into regression tests.
12. Record the model boundary and unresolved cases.

Quantifier order MUST reflect what the attacker knows and when the defender chooses. An incorrect quantifier order can make an exploit appear impossible or a defense appear stronger than it is.

## 15.3 Tool selection

- SAT SHOULD be used for bounded Boolean reachability and finite exploit paths.
- SMT SHOULD be used when arithmetic, bit-vectors, address ranges, or resource constraints matter.
- TQBF SHOULD be used when the question includes alternating existential and universal choices or bounded strategy existence.
- Temporal model checking SHOULD be used for ongoing concurrency and liveness properties.
- Lean SHOULD be used for independently checked definitions, invariants, and proof artifacts where suitable.

## 15.4 Required adversarial scenarios

The initial model inventory MUST include:

- Capability forgery and stale-handle reuse.
- Unauthorized capability derivation.
- Revocation races.
- Privilege escalation through confused deputies.
- DMA mapping and IOMMU configuration errors.
- GPU resource isolation failures.
- Interrupt and scheduler races.
- Priority-inversion abuse.
- Futex lost-wakeup and ownership races.
- RCU and epoch reclamation races.
- Cross-domain cache and SMT leakage.
- Performance-counter abuse.
- Timer and scheduling leakage.
- Device reset and hotplug races.
- Malformed device and firmware input.
- Resource-exhaustion attacks.

## 15.5 Interpretation of results

A satisfiable result MUST produce a trace or witness that can be reviewed.

An unsatisfiable result establishes only that no witness exists within the encoded model, assumptions, and bounds. It MUST NOT be represented as proof that no real-world exploit exists.

Every result MUST record:

- Formula or model identifier.
- Tool and version.
- Bounds.
- Quantifier structure.
- Assumptions.
- Result.
- Witness, if any.
- Proof or solver artifact.
- Known omissions.
- Follow-up tests.

---

# 16. PERFORMANCE ENGINEERING EXPANSION

## 16.1 Performance objectives

CIV MUST optimize for more than peak throughput.

The performance registry MUST track:

- Throughput.
- Median latency.
- Tail latency.
- Maximum observed latency.
- Deadline miss rate.
- CPU cycles per operation.
- Instructions per operation.
- Cache and TLB misses.
- Memory bandwidth.
- NUMA-remote traffic.
- Allocations and copies.
- Lock contention.
- Context switches.
- Interrupt overhead.
- GPU queue delay.
- Frame pacing.
- Audio underruns.
- Input-to-consumer latency.
- Power and thermal behavior.

Performance targets MUST identify workload, hardware, software build, test duration, and measurement method.

## 16.2 Latency budget decomposition

For each critical path, CIV MUST define a latency budget by stage.

Example input-to-display path:

1. Device event generation.
2. Interrupt or polling detection.
3. Kernel event capture.
4. Event validation and routing.
5. User-space event delivery.
6. Application processing.
7. CPU command generation.
8. GPU queue submission.
9. GPU execution.
10. Presentation scheduling.
11. Scanout.

Each stage MUST identify its owner, expected cost, maximum measured cost, and applicable bound. End-to-end latency MUST be measured; summing independent averages is not an acceptable substitute.

## 16.3 Benchmark methodology

Benchmarks MUST include:

- Warm and cold cache conditions where relevant.
- Idle and loaded system conditions.
- NUMA-local and remote cases.
- SMT enabled and disabled cases where relevant.
- Interrupt load.
- Background workload interference.
- Thermal steady state.
- Multiple hardware profiles.
- Repeated trials.
- Percentile distributions.
- Reproducible configuration.

A performance optimization MUST be rejected if it violates a required security, correctness, or reliability property.

## 16.4 Optimization policy

CIV SHOULD prioritize:

- Per-CPU data structures.
- NUMA-local allocation and execution.
- Reduced false sharing.
- Bounded queues.
- Reduced unnecessary copying.
- Explicit synchronization.
- Batched operations where latency permits.
- Read-mostly data structures.
- Reduced privilege transitions where safe.
- Efficient interrupt placement.
- GPU and audio pipeline overlap.

Optimization decisions MUST be supported by measurements and reviewed against the relevant formal and security contracts.

---

# 19. TESTING EXPANSION

## 19.6 Scheduler and real-time testing

Required tests:

- Deadline admission and rejection.
- Budget exhaustion.
- Overrun handling.
- Priority inversion.
- Starvation and fairness.
- CPU hotplug during execution.
- NUMA migration.
- Work-stealing contention.
- Interrupt storms.
- Shielded-core interference.
- Thermal throttling.
- Overload degradation.

## 19.7 Synchronization testing

Required tests:

- High-contention queue stress.
- Producer/consumer imbalance.
- Queue full and empty conditions.
- Cancellation during wait.
- Process exit during wait.
- Futex wake-before-wait and wait-before-wake races.
- RCU reader stalls.
- Epoch wraparound or generation reuse.
- Concurrent object removal and lookup.
- Lock-order violation detection.

## 19.8 DMA and authority testing

Required tests:

- Unauthorized DMA request.
- Out-of-range DMA.
- Wrong-direction DMA.
- Mapping revocation during transfer.
- IOMMU invalidation failure.
- Device reset during transfer.
- Device hot removal.
- Stale mapping generation.
- Capability forgery.
- Capability attenuation.
- Derived-capability revocation.
- Handle reuse.
- Cross-domain resource access.

## 19.9 Interactive latency testing

Required tests:

- Input-to-display latency.
- Frame pacing under CPU load.
- Frame pacing under GPU load.
- Direct-scanout eligibility and fallback.
- Compositor overload.
- Audio callback worst observed execution time.
- Audio underrun and recovery.
- Input queue saturation.
- Device hotplug during active use.
- GPU reset during active presentation.
- Audio/video clock drift.

---

# 21. REQUIRED SYSTEM-WIDE PROOFS: ADDITIONAL OBLIGATIONS

The existing system-wide proof inventory is extended with:

### Scheduling

- Single-CPU ownership of each executing thread.
- Correct budget and deadline accounting.
- Affinity correctness.
- Conditional liveness under declared fairness assumptions.
- Correct overload behavior.
- Reservation authorization.

### Synchronization

- No lost wakeups.
- Queue ownership correctness.
- Memory-ordering correctness.
- Safe object reclamation.
- Declared progress guarantees are met.
- No deadlock under specified lock-order rules.

### Authority and isolation

- Capability unforgeability within the implementation model.
- Derivation and attenuation correctness.
- Revocation semantics.
- Complete mediation.
- DMA authorization.
- GPU resource isolation.
- Correct reset and teardown behavior.

### Interactive execution

- Audio buffer ownership and bounded queue behavior.
- Input ordering and authorization.
- GPU resource lifetime.
- Presentation ownership.
- Direct-scanout policy enforcement.

Every proof MUST be linked to a requirement, implementation revision, assumptions, tool version, and acceptance test.

---

# 22. RELEASE ACCEPTANCE CRITERIA: ADDITIONAL CONDITIONS

A release claiming support for the expanded architecture MUST additionally demonstrate:

1. Scheduler classes and precedence are implemented and documented.
2. Real-time admission and overload behavior are tested.
3. NUMA placement and migration behavior are measured on each supported NUMA profile.
4. CPU shielding reports its active and unavailable controls.
5. Synchronization primitives have documented progress and memory-ordering contracts.
6. Futex-like wait/wake races pass stress and model-based tests.
7. RCU or epoch reclamation passes lifetime and stalled-reader tests.
8. DMA requests are mediated by the DMA manager.
9. IOMMU isolation is validated for every supported device grouping.
10. Capability derivation, attenuation, transfer, and revocation tests pass.
11. Microarchitectural mitigations are reported per hardware profile.
12. Constant-time claims include compiler and machine-code evidence appropriate to the claim.
13. Vulkan submission and GPU resource lifetime tests pass.
14. Direct scanout has a verified fallback path.
15. Audio and input latency are measured under declared workloads.
16. Critical-path interference metrics are available.
17. Unsupported hardware guarantees are explicitly reported.
18. No performance optimization bypasses an authority or memory-safety boundary.

A release MAY support only a subset of these capabilities on a given hardware profile. The release manifest MUST identify that subset and MUST NOT imply unsupported guarantees.

---

# 23. COMPONENT REGISTRY ADDITIONS

The following component identifiers are introduced. They are architectural identifiers; detailed implementation specifications remain separate work items.

| Component ID | Component |
|---|---|
| CIV-SCHED-001 | Scheduling-class coordinator |
| CIV-SCHED-002 | Deadline admission and budget manager |
| CIV-SCHED-003 | NUMA-aware placement and migration |
| CIV-SCHED-004 | Work-stealing subsystem |
| CIV-SCHED-005 | CPU shielding and reservation manager |
| CIV-SCHED-006 | Scheduler interference telemetry |
| CIV-SYNC-001 | Atomic operation and memory-ordering layer |
| CIV-SYNC-002 | Bounded concurrent queue library |
| CIV-SYNC-003 | RCU and epoch reclamation |
| CIV-SYNC-004 | Futex-like wait/wake subsystem |
| CIV-SYNC-005 | Lock dependency and contention instrumentation |
| CIV-DMA-001 | DMA mapping and ownership manager |
| CIV-DMA-002 | IOMMU domain manager |
| CIV-DMA-003 | DMA invalidation and reset coordinator |
| CIV-SEC-001 | Object-capability authority manager |
| CIV-SEC-002 | Capability revocation manager |
| CIV-SEC-003 | CPU and shared-resource isolation policy manager |
| CIV-SEC-004 | Constant-time implementation assurance pipeline |
| CIV-GPU-001 | Low-latency Vulkan submission path |
| CIV-GPU-002 | GPU queue isolation and accounting |
| CIV-DISP-001 | Direct-scanout eligibility and ownership manager |
| CIV-DISP-002 | Low-overhead compositor path |
| CIV-AUDIO-001 | Real-time audio execution engine |
| CIV-INPUT-001 | Low-latency authorized input path |
| CIV-VERIFY-001 | Concurrency and temporal-model registry |
| CIV-VERIFY-002 | Bounded adversarial analysis pipeline |
| CIV-PERF-001 | End-to-end latency and interference registry |

Each component MUST satisfy the completeness rule in CIV-MASTER-001 §0.3 and §23.

---

## 24. IMPLEMENTATION PHASING AND DEPENDENCIES

The expanded architecture MUST be implemented in dependency order. The following sequence is a planning baseline, not permission to skip verification.

### Phase A: Contracts and hardware discovery

- Define supported CPU and chipset profiles.
- Define CPU topology and NUMA interfaces.
- Define atomic and memory-ordering contracts.
- Define device identity and IOMMU capabilities.
- Define capability object and handle semantics.
- Define scheduler state machine and workload classes.
- Define measurement and tracing interfaces.

**Exit condition:** Interfaces, assumptions, and threat boundaries are reviewed and versioned.

### Phase B: Core concurrency and authority

- Implement per-CPU scheduling queues.
- Implement class dispatch and accounting.
- Implement admission control for the first supported real-time model.
- Implement bounded queue primitives.
- Implement futex wait/wake.
- Implement object lifetime and reclamation.
- Implement capability validation and derivation.
- Implement DMA mapping and IOMMU domains.

**Exit condition:** Core safety properties pass model-based tests and required proof obligations for the implemented subset are discharged.

### Phase C: Isolation and resource policy

- Implement CPU shielding.
- Implement interrupt affinity policy.
- Implement SMT policy.
- Implement supported cache partitioning.
- Implement performance-counter restrictions.
- Implement GPU address-space and queue ownership.
- Implement DMA revocation and reset handling.

**Exit condition:** Isolation controls are observable, testable, and fail closed when enforcement is unavailable.

### Phase D: Interactive pipelines

- Implement low-latency Vulkan submission.
- Implement direct-scanout eligibility and fallback.
- Implement bounded audio callback paths.
- Implement low-latency input routing.
- Integrate authorized game/interactive workload profiles.

**Exit condition:** End-to-end latency, resource ownership, overload behavior, and device-loss recovery are measured and tested.

### Phase E: Assurance and optimization

- Complete concurrency models.
- Complete bounded adversarial models.
- Verify source-to-binary claims within the selected scope.
- Perform microarchitectural testing.
- Perform physical leakage testing where required.
- Optimize using reproducible measurements.

**Exit condition:** Release evidence matches the exact hardware profile, source revision, compiler, configuration, and declared guarantees.

---

## 25. OPEN DESIGN DECISIONS

The following decisions MUST remain explicitly open until supported by implementation evidence and hardware analysis:

1. Global, partitioned, or clustered EDF for each supported real-time domain.
2. Exact MLFQ or fair-share algorithm and class interaction.
3. Per-CPU queue design and work-stealing algorithm.
4. RCU implementation versus epoch-based reclamation, or a combination by use case.
5. Futex ABI details and priority-inheritance scope.
6. Capability representation and revocation data structure.
7. Intel and AMD cache partitioning support by hardware profile.
8. Default SMT policy for each security profile.
9. Which CPUs may be reserved for latency-critical workloads.
10. Vulkan submission mechanism for each supported GPU driver.
11. Direct-scanout eligibility rules per display controller.
12. Audio scheduling budgets and supported latency profiles.
13. Input timestamp source and precision per device class.
14. Formal toolchain versions and proof artifact formats.
15. Which guarantees are hard real-time, firm real-time, soft real-time, or best-effort.

An open decision MUST NOT be silently converted into a universal implementation requirement. It MUST have an owner, decision criteria, and a recorded resolution.

---
# answers to open questions (up for edits by designer)

# **CIV design decision 001: Global EDF**

Selected direction

**Global Earliest Deadline First (G-EDF) is primary schedeler**

## **1. Global EDF is not automatically hard-real-time safe**

On \\(M\\) processors, Global EDF selects the \\(M\\) eligible jobs with the earliest absolute deadlines.

\\[ Priority(J_i)=-D_i^{absolute} \\]

It is elegant, globally consistent, and allows jobs to migrate between CPUs.

But multiprocessor G-EDF has a known problem called **Dhall's effect**.

Even when total utilization is barely greater than 1, a task set can miss deadlines on a machine with multiple processors. Therefore:

\\[ \sum_i U_i \leq M \\]

is not a sufficient hard-real-time admission test.

The Linux scheduling documentation discusses this exact limitation and gives a stronger sufficient test for the special case of implicit deadlines:

\\[ \sum_i \frac{C_i}{T_i} \leq M-(M-1)U\_{\max} \\]

where:

\\[ U\_{\max}=\max_i\left(\frac{C_i}{T_i}\right) \\]

This is one sufficient condition, not a universal solution for arbitrary deadlines, blocking, heterogeneous processors, or interference.&#x20;

The Linux Kernel documentation+1



**My recommendation:** CIV uses G-EDF, but its admission controller uses a collection of formally specified schedulability tests.

We should build a schedulability-analysis subsystem rather than hard-code one utilization equation into the scheduler.

### **1.1 The actual G-EDF architecture**

**Global EDF scheduler**

Absolute deadlines · Admission · Budgets · Reservations

**Global ready-job ordering**

Earliest absolute deadline first

**CPU 0**

Local dispatch

**CPU 1**

Local dispatch

**CPU 2**

Local dispatch

**CPU N**

Local dispatch

Conceptual global scheduling policy with per-CPU dispatch. The global ordering must be maintained without forcing every scheduling event through one contended lock.

One important implementation detail: we do not necessarily need a literal globally locked priority queue.

We can investigate:

- A concurrent global deadline structure.
- Per-CPU candidate heaps with coordinated push/pull scheduling.
- Hierarchical deadline queues with provably correct global selection.
- Bounded batching and cached scheduling decisions.
- Lock-free or carefully synchronized queue operations where justified.

But whatever data structure we choose, the dispatcher must preserve the actual G-EDF selection semantics. An approximation is a different scheduling algorithm and needs its own analysis.

## **2. What about Wi-Fi and Bluetooth?**

This is where CIV gets considerably more interesting.

A wireless subsystem has multiple independent scheduling domains:

1. CPU scheduling.
2. Interrupt and DMA completion.
3. Kernel networking.
4. Wireless MAC scheduling.
5. Radio transmission opportunities.
6. Bluetooth connection events.
7. Audio encoding, decoding, and playback.
8. Application-level buffering.

Global EDF controls CPU execution. It does not control when the radio spectrum becomes available.

That distinction is essential.

### **2.1 Wi-Fi**

Wi-Fi has several sources of unpredictable delay:

- Other devices transmitting on the same channel.
- Channel contention.
- Retransmissions.
- Interference.
- Rate adaptation.
- Power-saving behavior.
- Access-point scheduling.
- Driver and firmware queues.

The 802.11 MAC uses contention and access-category mechanisms. The CPU cannot guarantee that a packet gets transmitted at a particular instant simply because its kernel processing thread has an early deadline.

We should distinguish two guarantees:

| Operation                    | Guarantee                                                        |
| ---------------------------- | ---------------------------------------------------------------- |
| CPU packet processing        | Can have a bounded execution contract under suitable assumptions |
| DMA completion processing    | Can have bounded software handling, subject to device behavior   |
| Packet queue admission       | Can enforce memory and queue limits                              |
| Actual wireless transmission | Best effort or probabilistic, depending on link and hardware     |
| Remote packet delivery       | Cannot be universally guaranteed by the local OS                 |

CIV should support Wi-Fi Quality of Service, including traffic classification and hardware queue mapping.

For example:

- Voice and interactive traffic.
- Video.
- Best-effort application traffic.
- Background transfers.

The wireless driver should map these into supported hardware access categories and queues. The Linux mac80211 architecture illustrates why driver queues, traffic identifiers, and hardware queue capabilities must be treated as distinct parts of the wireless subsystem.


### **2.2 Bluetooth**

Bluetooth needs its own proper architecture.

It is not just another network interface.

The host stack and controller divide responsibility. The controller handles radio-level timing and link procedures, while the host handles higher-level protocol state, security, and data delivery.

The Bluetooth stack includes HCI, L2CAP, security management, and different transport and profile layers. Bluetooth also has isochronous transports specifically relevant to synchronized audio



We should explicitly support:

| Bluetooth functionality       | CIV support |
| ----------------------------- | ----------- |
| Classic Bluetooth             | Required    |
| A2DP audio                    | Required    |
| HFP/HSP headset functionality | Required    |
| AVRCP media controls          | Required    |
| BLE                           | Required    |
| GATT                          | Required    |
| LE Audio                      | Required    |
| CIS                           | Required    |
| BIS                           | Required    |
| HID devices                   | Required    |
| Bluetooth input peripherals   | Required    |

**LE Audio is especially important.** Bluetooth isochronous channels support synchronized audio streams, with Connected Isochronous Streams (CIS) for connected devices and Broadcast Isochronous Streams (BIS) for broadcast audio.



We should not treat A2DP and LE Audio as the same transport with different names.

They need different timing, buffering, and profile-management logic.

# **3. CIV wireless architecture**

I propose introducing a dedicated subsystem:

# **CIV Wireless and Radio Coordination Architecture**

**CIV Wireless Manager**

Device discovery · Radio policy · Power · Coexistence · Resource ownership

**Wi-Fi subsystem**

802.11 MAC · Authentication · Association · QoS · TX/RX queues

**Bluetooth subsystem**

HCI · L2CAP · SMP · Profiles · LE Audio · HID

**Radio Coexistence Manager**

Shared antenna · RF arbitration · Channel conflicts · Airtime constraints

**Hardware and firmware interfaces**

PCIe · USB · SDIO · HCI transport · DMA · Interrupts · Device firmware

There is a subtle hardware issue here.

Many Wi-Fi/Bluetooth cards share an RF frontend, antenna resources, or coexistence mechanisms. Some have separate logical controllers but still coordinate their radio access.

CIV needs a coexistence manager that understands this.

Otherwise, your Bluetooth headset might start crackling whenever Wi-Fi traffic becomes heavy. The user will blame the operating system, and technically they will be right.

## **3.1 Wi-Fi architecture**

Proposed components:

| Component      | Responsibility                    |
| -------------- | --------------------------------- |
| `CIV-WIFI-001` | Wi-Fi device management           |
| `CIV-WIFI-002` | 802.11 MAC subsystem              |
| `CIV-WIFI-003` | Authentication and association    |
| `CIV-WIFI-004` | Security and key management       |
| `CIV-WIFI-005` | Traffic classification and QoS    |
| `CIV-WIFI-006` | TX/RX queue management            |
| `CIV-WIFI-007` | Firmware interface                |
| `CIV-WIFI-008` | Roaming and connection management |
| `CIV-WIFI-009` | Power management                  |
| `CIV-WIFI-010` | Wireless diagnostics              |

We should also implement an interrupt-to-processing mechanism similar in concept to NAPI.

The principle:

1. Device raises an interrupt.
2. Minimal interrupt handler acknowledges and records the event.
3. A bounded processing job is scheduled.
4. The driver processes a limited batch of RX/TX completions.
5. If more work remains, processing is rescheduled.
6. Otherwise, interrupts are re-enabled.

Linux NAPI uses this general interrupt-plus-polling approach and supports separate kernel-thread processing.

For CIV, the processing job should be integrated with G-EDF where it has an explicit service deadline and admitted budget.

It must also have a maximum batch size. Otherwise, a busy network card can consume the CPU indefinitely.

## **3.2 Bluetooth architecture**

Proposed components:

| Component    | Responsibility                          |
| ------------ | --------------------------------------- |
| `CIV-BT-001` | Bluetooth core                          |
| `CIV-BT-002` | HCI transport and controller management |
| `CIV-BT-003` | L2CAP                                   |
| `CIV-BT-004` | Security Manager Protocol               |
| `CIV-BT-005` | Device discovery and pairing            |
| `CIV-BT-006` | Classic Bluetooth profiles              |
| `CIV-BT-007` | BLE and GATT                            |
| `CIV-BT-008` | LE Audio                                |
| `CIV-BT-009` | Isochronous stream management           |
| `CIV-BT-010` | HID and input devices                   |
| `CIV-BT-011` | Bluetooth power management              |
| `CIV-BT-012` | Controller coexistence interface        |

Bluetooth pairing, authentication, encryption, and key storage must integrate with CIV's capability and security systems.

A Bluetooth device must not gain broad system access merely because it paired successfully.

Pairing establishes a device relationship. It does not automatically authorize every possible operation.

# **4. The headphone problem: audio must be end-to-end**

This is where I want to go further than a conventional kernel design.

A wireless headset has an entire pipeline:

**Application audio**

**Audio engine and mixing**

**Codec and packetization**

SBC / AAC / aptX where licensed and supported / LC3

**Bluetooth transport**

A2DP or LE Audio transport

**Radio controller and headset**

Every stage has different timing requirements.

The audio engine should have a periodic execution contract. For example, a hypothetical 48 kHz audio stream using a 5 ms processing period has:

\\[ 48,000 \times 0.005=240 \\]

That is 240 samples per channel per processing period.

The actual buffer size and period must be negotiated with the device and audio pipeline. We shouldn't assume every Bluetooth codec or headset supports the same latency.

For each audio period, CIV needs to track:

- Release time.
- Processing deadline.
- Execution budget.
- Buffer availability.
- Codec completion.
- Transport availability.
- Playback timestamp.
- Clock drift.
- Underrun/overrun state.

The audio engine should submit encoded frames early enough for the Bluetooth controller to transmit them at the appropriate connection event.

Crucially, the controller's radio schedule is not the CPU scheduler's schedule. G-EDF must meet the host-side processing deadline; the controller and RF environment determine whether the wireless transmission actually succeeds.

## **4.1 Audio clock synchronization**

This deserves its own design.

The audio hardware clock and Bluetooth controller clock are independent.

Over time, they drift.

If CIV assumes that both clocks run at exactly 48,000 samples per second, eventually the buffer will underflow or overflow.

We need:

- Clock-domain tracking.
- Timestamp correlation.
- Drift estimation.
- Adaptive resampling.
- Buffer-level feedback.
- Recovery after lost packets.
- Stream synchronization.

This should be part of the audio engine, not patched into individual Bluetooth drivers.

## **4.2 Headset modes**

A Bluetooth headset can operate in different functional modes:

- High-quality playback.
- Bidirectional voice communication.
- Low-latency game audio.
- LE Audio playback.
- Multiple synchronized audio streams.

These modes can have different codecs, buffering, bandwidth, and quality trade-offs.

CIV should expose the effective mode to the audio service and applications.

A game should be able to detect that its headset entered a bidirectional voice mode with a different audio path. The system should not silently pretend that the playback characteristics stayed the same.

# **5. How G-EDF interacts with wireless devices**

I propose treating wireless and audio processing as deadline-bearing service workloads, but not assigning a separate real-time thread to every received packet.

That would create unnecessary scheduling overhead and a rather impressive collection of tiny threads doing almost nothing.

Instead:

| Workload                         | Scheduling model                                            |
| -------------------------------- | ----------------------------------------------------------- |
| Audio processing periods         | Periodic G-EDF jobs                                         |
| Bluetooth ISO packet preparation | Deadline-bearing jobs                                       |
| HCI event processing             | Bounded event-processing jobs                               |
| Wi-Fi RX processing              | Bounded batch jobs                                          |
| Wi-Fi TX completion              | Bounded completion jobs                                     |
| TCP/IP processing                | Budgeted service jobs                                       |
| Background scanning              | Best effort                                                 |
| Device discovery                 | Best effort                                                 |
| Roaming                          | Best effort, with bounded control operations where required |

The scheduler should support **sporadic servers** or equivalent budgeted execution for asynchronous event processing.

That gives us a useful distinction:

- Periodic jobs have predictable release intervals.
- Sporadic jobs arrive asynchronously but have a declared minimum inter-arrival time and execution budget.
- Background jobs have no hard deadline.

We can then analyze the combined CPU workload without pretending wireless events arrive at perfectly regular intervals.

# **6. New architectural decisions**

I would add these to the open-decision registry.

| ID  | Decision                 | Proposed direction                                |
| --- | ------------------------ | ------------------------------------------------- |
| 001 | Real-time scheduler      | Global EDF                                        |
| 002 | Multiprocessor admission | Multiple formal G-EDF tests                       |
| 003 | Async event scheduling   | Sporadic-server model                             |
| 004 | Network processing       | Bounded batch execution                           |
| 005 | Wi-Fi QoS                | Hardware queue mapping and traffic classification |
| 006 | Bluetooth stack          | Native Classic + BLE + LE Audio                   |
| 007 | Wireless coexistence     | Central radio coexistence manager                 |
| 008 | Audio architecture       | Clock-aware, deadline-driven audio engine         |
| 009 | Audio transport          | Separate A2DP and LE Audio implementations        |
| 010 | Input                    | Capability-authorized low-latency HID pipeline    |

**The important architectural boundary:** Global EDF owns CPU execution decisions. The Wi-Fi MAC, Bluetooth controller, and audio clock domains retain their own timing and resource-management logic. CIV coordinates them through explicit contracts rather than trying to force everything into one scheduler.



## **CIV-SCHED-002: Non-real-time scheduling and class interaction**

**Decision: use hierarchical EEVDF for the fair class. Do not use MLFQ as the primary scheduler.**

CIV will have three task scheduling classes:

| Priority | Class        | Scheduling rule                                                  |
| -------- | ------------ | ---------------------------------------------------------------- |
| 1        | **Deadline** | Global EDF (G-EDF), with admission control and execution budgets |
| 2        | **Fair**     | Hierarchical EEVDF, with weighted proportional CPU shares        |
| 3        | **Idle**     | Runs only when no eligible Deadline or Fair work can run         |

Interrupt and NMI entry paths are not ordinary scheduling classes. They execute under separately bounded kernel-entry rules. Deferred interrupt work, network processing, audio work, and device workers become schedulable jobs in Deadline or Fair, depending on whether they have an admitted timing contract.

This gives CIV a clean separation:

- **G-EDF answers:** which admitted real-time job has the earliest absolute deadline?
- **EEVDF answers:** which ordinary runnable entity is currently owed service, and should receive its next CPU interval?
- **Idle answers:** what can execute when neither of the above has work?

The Fair class receives whatever capacity remains after higher-class work. Its fairness calculation is based on CPU service actually available to that class, not wall-clock time consumed by real-time jobs.

EEVDF is a good foundation because it combines proportional virtual-time accounting with eligibility and virtual deadlines. The Linux kernel documentation describes the same central rule: choose the earliest virtual deadline among entities that are owed service, with lag management to prevent short sleeps from repeatedly resetting a task's advantage.

### **1. The Fair class: hierarchical EEVDF**

Each fair scheduling entity has:

| Field          | Meaning                                               |
| -------------- | ----------------------------------------------------- |
| `weight`       | Its proportional share relative to its siblings       |
| `vruntime`     | Accumulated virtual CPU service                       |
| `deadline`     | Its next virtual scheduling deadline                  |
| `slice`        | Requested physical execution interval                 |
| `lag`          | Difference between ideal service and received service |
| `state`        | Runnable, running, blocked, or inactive               |
| `reservations` | CPU service reserved by dispatches not yet reconciled |

Use a reference weight \\(W_0=1024\\). A default fair task gets weight 1024. Higher weights receive more CPU service; lower weights receive less.

#### **Virtual runtime**

When an entity receives \\(\Delta t\\) of CPU service:

\\[ v_i \leftarrow v_i + \frac{\Delta t \cdot W_0}{w_i} \\]

Where:

- \\(v_i\\) is its virtual runtime.
- \\(w_i\\) is its weight.
- \\(\Delta t\\) is the actual CPU service charged to it.

A higher-weight entity accumulates virtual runtime more slowly. That is how the scheduler accounts for the fact that it is entitled to more CPU time.

For each run queue, define its virtual time:

\\[ V = \frac{\sum_i w_i v_i}{\sum_i w_i} \\]

The summation includes all active runnable entities, including entities currently executing on another CPU. The implementation should maintain the weighted sum incrementally rather than recomputing it from every entity.

#### **Eligibility**

An entity is eligible when:

\\[ v_i \leq V \\]

Equivalently, its lag is nonnegative:

\\[ lag_i = V-v_i \\]

Positive lag means the entity is owed service. Negative lag means it has received more than its proportional allocation.

#### **Virtual deadline**

Each scheduling round gets a physical slice \\(s_i\\). Its virtual deadline is:

\\[ d_i = v_i + \frac{s_i W_0}{w_i} \\]

The selection rule is:

\\[ \boxed{ \operatorname{pick} = \underset{i:\\,v_i\leq V}{\arg\min}\\;d_i } \\]

Ties are resolved deterministically using enqueue sequence, then entity ID.

This gives us two separate controls:

- **Weight controls long-term CPU share.**
- **Slice controls scheduling frequency and responsiveness.**

A task asking for short slices can receive more frequent, shorter turns without receiving a larger long-term CPU share. That is a much cleaner design than handing interactive processes increasingly large priority bonuses because they happened to sleep.

### **2. Hierarchy and process groups**

Fair scheduling must be hierarchical. Otherwise, an application could multiply its CPU share simply by creating more processes.

The hierarchy is:

**Global Fair Run Queue**

One fair scheduling domain across its participating CPUs

**Group A**

Weight 2048

Task A1

Weight 1024

Task A2

Weight 3072

**Group B**

Weight 1024

Task B1

Weight 1024

Task B2

Weight 1024

Each group is an entity in its parent's run queue. Its tasks compete in its own child run queue.

Each group is scheduled as one entity by its parent. Inside the group, its tasks share the group's allocation according to their own weights.

For continuously runnable entities, the long-term share is:

\\[ Share(t)= \frac{w_g}{\sum\_{h\in G}w_h} \cdot \frac{w_t}{\sum\_{j\in g}w_j} \\]

For the example above:

- Group A receives \\(2/3\\) of Fair-class CPU service.
- Group B receives \\(1/3\\).
- A1 receives \\(1/4\\) of Group A's allocation.
- A2 receives \\(3/4\\) of Group A's allocation.

Therefore:

| Entity | Share of total Fair-class service |
| ------ | --------------------------------- |
| A1     | 16.67%                            |
| A2     | 50.00%                            |
| B1     | 16.67%                            |
| B2     | 16.67%                            |

The important property is that adding another process to Group A does not give Group A another share of the root run queue.

**Group assignment policy:**

- A new process inherits its parent's scheduling group.
- A user session or service group can have an independently configured weight.
- Child processes do not automatically create new root-level groups.
- System-owned services use separately controlled groups.
- Only authorized management interfaces can change group weights or move tasks across protected groups.

Nested groups are supported, but hierarchy depth should be bounded by a kernel configuration limit. Otherwise, some developer will eventually create a scheduling tree that looks like a family genealogy.

### **3. Exact handling of wakeups and sleeping tasks**

This is one of the places where a fair scheduler can become exploitable.

A naïve implementation lets a process consume CPU, sleep briefly, wake up, and repeatedly obtain a fresh priority advantage. CIV should not permit that.

On blocking, preserve the entity's lag relative to the run queue:

\\[ L\_{\text{sleep}}=V\_{\text{sleep}}-v_i \\]

When it wakes, calculate the virtual-time progress made by its former peers:

\\[ \Delta V=\max(0,V\_{\text{now}}-V\_{\text{sleep}}) \\]

Decay the saved lag toward zero:

\\[ L\_{\text{wake}}= \begin{cases} \max(0,L\_{\text{sleep}}-\Delta V), & L\_{\text{sleep}}\geq 0\\\ \min(0,L\_{\text{sleep}}+\Delta V), & L\_{\text{sleep}}<0 \end{cases} \\]

Then place the entity at:

\\[ v_i=V\_{\text{now}}-L\_{\text{wake}} \\]

Also clamp retained service credit so that a sleeping task cannot accumulate unlimited entitlement:

\\[ |L\_{\text{wake}}| \leq \frac{S\_{\max}W_0}{w_i} \\]

Here \\(S\_{\max}\\) is the maximum permitted physical slice.

This gives us three useful behaviors:

1. A short sleep preserves some legitimate scheduling history.
2. A long sleep gradually removes stale priority advantage.
3. Repeated short sleeps cannot continuously manufacture new CPU credit.

A task that merely yields without blocking retains its accounting state. Yielding is not a priority-reset mechanism.

This is consistent with the central EEVDF problem of preserving lag across sleeping and preventing wakeup-based gaming. Linux's implementation uses deferred dequeue and virtual-runtime-based lag decay for this reason.【turn983831view0】

### **4. Slice policy and interactive behavior**

CIV will not implement the traditional MLFQ promotion/demotion ladder.

Instead, every Fair entity receives a requested slice:

\\[ s_i=\operatorname{clamp}(s\_{\text{request}},S\_{\min},S\_{\max}) \\]

The slice request is selected through a restricted scheduler interface. It cannot be arbitrarily small, arbitrarily large, or changed without limits.

Suggested slice profiles:

| Profile    | Purpose                                     | Weight effect           |
| ---------- | ------------------------------------------- | ----------------------- |
| Latency    | Desktop input, UI, interactive applications | None                    |
| Normal     | General-purpose applications and services   | None                    |
| Throughput | Compilers, compression, large computations  | None                    |
| Background | Low-priority maintenance and batch work     | Lower group/task weight |

The profiles alter the requested slice, not the fair-share weight.

The exact nanosecond limits should be finalized against measured CIV context-switch costs, timer behavior, and workload latency. I would not hard-code them before benchmarking the scheduler on its target hardware.

**Interactive responsiveness therefore comes from earlier virtual deadlines and bounded slices, not from a separate priority ladder.**

### **5. Multicore accounting**

This part matters because CIV is using global G-EDF and is intended to run across multiple CPUs.

A Fair entity can have multiple descendants executing simultaneously. A group must therefore be charged for aggregate CPU service across all of its running descendants.

For every execution interval \\(\Delta t\\), charge the task and every group entity on its scheduling path:

\\[ \Delta v_e=\frac{\Delta t W_0}{w_e} \\]

For example, when four threads in one group execute for 1 ms simultaneously, the group consumes 4 ms of CPU service, not 1 ms.

There is also a dispatch race to prevent:

- CPU 0 selects Group A.
- CPU 1 selects Group A before CPU 0's execution is reflected in its accounting.
- Both CPUs make decisions using stale virtual runtime.
- Group A receives more service than its fair allocation intended.

CIV will use **dispatch reservations**.

When an entity is selected, reserve the expected slice immediately:

\\[ v\_{\text{effective}} = v\_{\text{committed}} + v\_{\text{reserved}} \\]

The reservation is included in eligibility and deadline calculations. When execution ends, replace the reservation with actual measured service:

\\[ v\_{\text{committed,new}} = v\_{\text{committed,old}}+v\_{\text{actual}} \\]

Unused reserved service is returned. Execution beyond the reservation is charged immediately and triggers the appropriate scheduling and budget checks.

A task entity can only execute on one CPU at a time. A group entity can have multiple outstanding reservations, provided there are multiple runnable descendants available.

This gives the scheduler a consistent accounting view across CPUs without pretending that a task's execution has already happened.

#### **Data structure**

For the reference implementation, use a balanced search tree per fair run queue:

- Key: `(effective_vruntime, entity_id)`.
- Augmented field: entity with minimum virtual deadline in the subtree.
- Separately maintained: `sum_weights` and `weighted_vruntime_sum`.

The tree is ordered by effective virtual runtime. To select the next entity:

1. Calculate \\(V\\).
2. Query the prefix with `effective_vruntime <= V`.
3. Return the entity with the smallest deadline in that prefix.

Because each subtree stores its minimum deadline, this prefix query can be performed in \\(O(\log n)\\) time. Insertions and removals are also \\(O(\log n)\\), assuming a balanced tree with correct augmentation.

For a hierarchy of depth \\(H\\), a dispatch traverses at most \\(H\\) run queues:

\\[ T\_{\text{pick}}=O(H\log n\_{\max}) \\]

The initial global reference implementation should serialize selection, reservation, and accounting updates under a short-lived scheduler lock. It must **not** hold that lock while a task executes.

Once this reference implementation is proven and benchmarked, we can investigate sharded run queues and NUMA-aware placement. Those optimizations must preserve the global accounting semantics or explicitly define a bounded fairness approximation. A faster algorithm that quietly changes the scheduling policy is not an optimization.

### **6. Class interaction: exact rules**

This is the arbitration contract.

| Event                               | Required behavior                                                        |
| ----------------------------------- | ------------------------------------------------------------------------ |
| A G-EDF job becomes ready           | It takes precedence over Fair and Idle work on an eligible CPU           |
| A Fair task becomes ready           | It competes under EEVDF when no eligible Deadline job takes that CPU     |
| A Fair task blocks                  | Remove it from active service accounting and preserve bounded lag state  |
| A Fair task wakes                   | Restore its decayed lag and calculate its next virtual deadline          |
| A group gains another runnable task | Recalculate its dispatch availability; do not increase its parent weight |
| A Deadline job completes            | Re-evaluate the global Deadline queue before selecting Fair work         |
| Fair work becomes empty             | Idle work may execute                                                    |
| All runnable work disappears        | CPU enters its configured idle state                                     |

The class ordering is strict:

\\[ \boxed{\text{Deadline} > \text{Fair} > \text{Idle}} \\]

There is no automatic Fair-class boost that can preempt an admitted G-EDF job.

#### **The starvation question**

Strict priority means Fair work can starve if Deadline work consumes all available CPU capacity. That is not a bug in EEVDF. It is a failure to define a system-wide capacity policy.

CIV should therefore require two independent conditions for admitting a hard-real-time workload:

1. The accepted G-EDF task set must pass the chosen multiprocessor schedulability analysis for the qualified hardware profile.
2. The accepted real-time workload must preserve the system's configured minimum non-real-time service guarantee, when one is required.

The second condition needs a supply-bound analysis, not merely a simple utilization subtraction. The admission controller must account for interrupt interference, scheduler overhead, kernel execution, and the actual G-EDF guarantees.

In other words, do not claim that \\(U\_{\text{RT}}\leq M-F\\) alone proves that Fair work will receive \\(F\\) units of service in every relevant interval.

CIV should expose a platform policy for the minimum Fair-class service envelope. If no such envelope is configured, Fair work is best-effort relative to Deadline work.

### **7. Kernel workers and wireless workloads**

This decision also gives the Wi-Fi, Bluetooth, and audio subsystems a clear way to interact with the scheduler.

| Workload                                  | Class            | Accounting                               |
| ----------------------------------------- | ---------------- | ---------------------------------------- |
| Admitted audio processing period          | Deadline         | G-EDF execution budget and deadline      |
| Admitted Bluetooth ISO packet preparation | Deadline         | G-EDF job or bounded server              |
| Bluetooth HCI event processing            | Fair by default  | Bounded work batches                     |
| Wi-Fi RX/TX completion processing         | Fair by default  | Bounded work batches                     |
| TCP/IP processing                         | Fair             | Group and task weights                   |
| Wi-Fi scanning and background discovery   | Fair, low weight | Proportional share                       |
| Filesystem maintenance                    | Fair, low weight | Proportional share                       |
| Idle device cleanup                       | Idle or Fair     | Depends on urgency and required progress |

A driver must not be able to declare arbitrary hard-real-time work merely because it handles a device. Deadline-class membership requires an admitted contract and the appropriate kernel authority.

For event-driven networking, CIV should use bounded batches and budgeted workers rather than spawning one high-priority real-time job for every packet. The CPU scheduler can guarantee execution of an admitted software job under its model. It cannot guarantee that a Wi-Fi packet arrives, survives RF interference, or reaches a remote endpoint by a deadline.

## **8. Formal invariants and verification obligations**

These should become part of the scheduler's proof registry.

| ID       | Invariant / obligation                                                                     |
| -------- | ------------------------------------------------------------------------------------------ |
| FAIR-001 | Only entities with nonnegative lag are eligible                                            |
| FAIR-002 | The selected entity has the earliest virtual deadline among eligible dispatchable entities |
| FAIR-003 | Every execution interval is charged to the leaf task and all scheduling ancestors          |
| FAIR-004 | A task cannot execute concurrently on two CPUs                                             |
| FAIR-005 | Aggregate group service includes all concurrently executing descendants                    |
| FAIR-006 | Reservations are reconciled with actual execution exactly once                             |
| FAIR-007 | Sleeping tasks cannot obtain unbounded service credit                                      |
| FAIR-008 | Creating additional processes does not increase the parent's group allocation              |
| FAIR-009 | A task's slice request cannot change its configured proportional weight                    |
| FAIR-010 | Deadline work cannot be preempted by Fair or Idle work                                     |
| FAIR-011 | Fair service guarantees are conditional on the configured non-real-time supply envelope    |
| FAIR-012 | Idle work executes only when no higher-class work is eligible for that CPU                 |

The core safety properties are suitable for Lean 4 models. The concurrent reservation/accounting transitions are particularly important to verify, because that is where multicore races can invalidate otherwise correct virtual-time mathematics.

The performance side needs separate benchmarks:

- Dispatch and preemption overhead.
- Fair-share error over fixed windows.
- Wakeup-to-first-run latency.
- Context-switch count under mixed slice requests.
- Reservation error with multiple CPUs dispatching simultaneously.
- Group fairness under process creation and exit churn.
- NUMA migration cost.
- Fair-class service while G-EDF workloads execute.

The EEVDF model itself is not a proof that CIV's implementation is correct. CIV needs its own executable scheduler model, invariant checks, and refinement argument from the model to the Rust implementation.



# CIV-MASTER-001
# PERFORMANCE, PLATFORM TRUST, SECURITY, AND SYSTEM INTEGRITY EXPANSION

**Proposed revision:** 1.3  
**Document status:** Architectural expansion; implementation, detailed proofs, and hardware qualification remain open.  
**Architecture:** x86-64 monolithic kernel; Rust primary implementation; x86-64 assembly for narrowly defined low-level paths.  
**Scheduling:** Global EDF for Deadline class; hierarchical EEVDF for Fair class; Idle class when neither can execute.  
**Graphics:** Vulkan.  
**Formal foundation:** Lean 4, supplemented by TLA+, SMT, SAT, TQBF, structural modeling, machine-code analysis, and hardware testing.

---

# 26. ARCHITECTURAL SCOPE AND SYSTEM-WIDE DESIGN PRINCIPLES

## 26.1 Purpose

This expansion introduces additional architectural requirements for performance optimization, platform trust, security enforcement, information protection, memory integrity, asynchronous execution, storage reliability, and recovery.

The objective is to make CIV a high-performance operating system whose security and reliability properties are enforced throughout its architecture.

This expansion extends the existing CIV-MASTER-001 design.

It MUST NOT silently replace:

- The monolithic-kernel architecture.
- The existing memory manager.
- The Real-Time and Isolation Framework (RTIF).
- Global EDF for the Deadline class.
- Hierarchical EEVDF for the Fair class.
- The existing capability authority model.
- The IOMMU/DMA ownership model.
- The Vulkan graphics architecture.
- The Lean-based formal verification strategy.

Existing subsystem ownership MUST remain intact.

The purpose of this expansion is to add the missing contracts and establish stronger relationships between existing subsystems.

## 26.2 Architectural design principles

CIV MUST follow these system-wide principles.

**1. Authority precedes access.**

Every protected operation MUST have a defined authorization path.

**2. Resource ownership precedes execution.**

An asynchronous operation MUST NOT execute against resources whose lifetime or ownership is undefined.

**3. Security boundaries MUST be enforceable.**

A logical module boundary MUST NOT be represented as hardware-enforced isolation unless an actual enforcement mechanism exists.

**4. Locality is the default performance strategy.**

CPU-local, NUMA-local, device-local, and queue-local operations SHOULD be preferred when doing so does not violate stronger scheduling, consistency, or security requirements.

**5. Global coordination MUST remain exceptional.**

Global locks, centralized allocators, and globally serialized completion paths SHOULD NOT be placed on ordinary high-frequency operations without justification.

**6. Failure MUST have a defined outcome.**

Every subsystem MUST specify whether a failure causes rejection, retry, cancellation, containment, degradation, or recovery.

**7. Security MUST survive optimization.**

No performance optimization MAY bypass capability validation, memory ownership, DMA authorization, or another mandatory security property.

**8. Verification MUST match the implementation.**

A proof MUST identify the exact abstraction boundary and assumptions. Abstract correctness MUST NOT be presented as machine-level or hardware-level correctness.

**9. Hardware support MUST be discovered.**

Optional CPU, chipset, IOMMU, GPU, and device features MUST be discovered at runtime and validated against their supported hardware profile.

**10. Unsupported guarantees MUST be visible.**

CIV MUST expose unavailable security and performance mechanisms rather than silently claiming that they are active.

## 26.3 Normative language

- MUST: mandatory requirement.
- MUST NOT: prohibited behavior.
- SHOULD: recommended behavior unless a documented reason justifies an alternative.
- SHOULD NOT: discouraged behavior.
- MAY: permitted optional behavior.

---

# 27. UNIFIED EXECUTION, AUTHORITY, RESOURCE, AND LIFETIME MODEL

**Component:** `CIV-CORE-001`  
**Priority:** Critical  
**Dependencies:** RTIF, scheduler, capability authority, memory manager, DMA manager, IOMMU manager, GPU manager, process manager.

## 27.1 Purpose

CIV SHALL introduce a unified conceptual model for describing protected operations throughout the operating system.

The objective is to ensure that scheduling, authority, resource accounting, ownership, isolation, and recovery follow compatible semantics.

This model does not create a centralized execution manager.

Each subsystem retains its own implementation and responsibility.

The unified model defines the contracts connecting them.

## 27.2 Managed entities

The system model MUST identify the following entity classes:

| Entity | Responsibility |
|---|---|
| Process | Execution and security identity |
| Thread | Independently schedulable execution |
| Security domain | Authority and information-flow boundary |
| Kernel subsystem | Privileged system functionality |
| Driver | Hardware-specific functionality |
| Device | Physical or virtual hardware resource |
| Memory object | Backing storage and mapping ownership |
| I/O operation | Asynchronous or synchronous operation |
| Execution queue | Ordered submission and completion |
| Scheduling group | CPU-service allocation |
| Resource reservation | Authorized resource consumption |
| Capability | Explicit operation authority |

Every entity MUST have a defined identity, ownership model, lifetime, and destruction protocol.

## 27.3 Operation contract

Every protected system operation SHOULD be representable through the following conceptual structure:

```text
OperationContract {
    requester_identity
    security_domain
    object_identity
    capability_requirements
    mandatory_policy
    resource_requirements
    execution_requirements
    lifetime_requirements
    isolation_requirements
    completion_semantics
    cancellation_semantics
    recovery_policy
    audit_requirements
}
```

The structure is a conceptual contract. Its physical representation MUST be specialized for each subsystem.

A general-purpose dynamic object MUST NOT be allocated for every kernel operation merely to satisfy this model.

## 27.4 Operation lifecycle

Every operation involving externally visible state or asynchronously accessed resources MUST define its lifecycle.

The reference lifecycle is:

1. Requested.
2. Identified.
3. Authorized.
4. Resources reserved.
5. References acquired.
6. Submitted or executed.
7. Completed, rejected, or cancellation requested.
8. Completion reconciled.
9. Resources released.
10. Audit and accounting finalized.

A subsystem MAY combine implementation stages when the equivalent safety properties are preserved.

An operation MUST NOT release memory, device ownership, or resource references while an authorized asynchronous consumer can still access them.

## 27.5 Authority and resource separation

Authority and resource availability MUST be treated as separate concerns.

A capability may authorize access to a GPU queue, but it does not automatically grant unlimited GPU time.

Similarly:

- A process may possess a memory-object capability but still be subject to memory quotas.
- A thread may possess a real-time scheduling capability but still require admission.
- A driver may possess DMA authority but remain constrained by its authorized mapping ranges.
- An application may possess network authority but remain subject to queue and bandwidth limits.

The system MUST distinguish:

`Authorized(x)` from `Admitted(x)` and `ResourcesAvailable(x)`.

All three conditions MUST be satisfied where applicable.

## 27.6 Resource vector

CIV SHOULD represent resource requirements as a collection of independently accounted dimensions.

| Resource | Accounting unit |
|---|---|
| CPU | Execution time |
| CPU reservation | Capacity and eligibility |
| Physical memory | Bytes or pages |
| Virtual memory | Address-space range |
| Pinned memory | Bytes or pages and pin duration |
| DMA access | Authorized mapping range |
| GPU execution | Device-specific execution budget |
| GPU memory | Bytes or allocations |
| Storage | Queue slots and I/O volume |
| Network | Queue capacity and traffic budget |
| Interrupt processing | Execution budget |
| IPC | Message and queue capacity |

Resource units MUST be meaningful for the resource being controlled.

CIV MUST NOT combine incomparable resources into one scalar utilization number and present it as a complete resource-feasibility analysis.

## 27.7 System-wide invariants

The following invariants are mandatory:

**CORE-001:** No operation can access an object without the required authority.

**CORE-002:** No resource can be allocated beyond its enforced ownership and accounting rules.

**CORE-003:** An object cannot be destroyed while permitted references remain active.

**CORE-004:** A revoked capability cannot authorize a new operation.

**CORE-005:** An in-flight operation follows its documented revocation and cancellation semantics.

**CORE-006:** Resource consumption is attributed to the correct security and scheduling domain.

**CORE-007:** Resource release occurs exactly once logically, even when physical completion is delayed or duplicated by a device.

**CORE-008:** A subsystem cannot silently elevate its own resource priority.

**CORE-009:** Recovery invalidates obsolete ownership and generation references.

**CORE-010:** Every guarantee has explicit assumptions and a verifiable boundary.

---

# 28. HARDWARE TRUST, SECURE BOOT, AND PLATFORM INTEGRITY

**Component:** `CIV-TRUST-001`  
**Priority:** Critical  
**Dependencies:** Bootloader, platform discovery, cryptography, key management, kernel loader, update manager.

## 28.1 Purpose

CIV SHALL establish a verifiable chain of trust from the platform boot environment to the running operating system.

The objective is to prevent unauthorized boot components, kernel images, privileged modules, and system configurations from being accepted.

The architecture MUST distinguish authorization from measurement.

Secure boot determines whether an image is authorized under the active signing policy.

Measured boot records measurements of the boot sequence for subsequent inspection and attestation.

Neither mechanism alone proves that the running system remains uncompromised.

## 28.2 Trust chain

The reference boot chain is:

```text
Platform Root of Trust
        |
        v
Firmware Verification
        |
        v
Boot Manager Verification
        |
        v
Bootloader Verification
        |
        v
Kernel Image Verification
        |
        v
Initial System Image Verification
        |
        v
Privileged Module Verification
        |
        v
Runtime Policy Initialization
        |
        v
CIV Operational State
```

Each stage MUST identify:

- The component being verified.
- The authority responsible for verification.
- The cryptographic algorithm.
- The verification result.
- The next authorized component.
- The measurement recorded, where applicable.
- The failure policy.

The chain MUST NOT accept an unsigned privileged component merely because an earlier stage was verified.

## 28.3 Secure boot requirements

CIV MUST support authenticated loading of:

- Kernel images.
- Initial system images.
- Privileged drivers.
- Privileged kernel modules, if supported.
- Security-critical configuration.
- Recovery images.
- Update metadata.

Verification MUST include the relevant image metadata, identity, version, and signing policy.

The signing format MUST support unambiguous parsing and reject malformed or ambiguous encodings.

## 28.4 Measured boot

Where a TPM or equivalent platform trust mechanism is available, CIV SHOULD measure relevant boot stages.

Measurements SHOULD include:

- Firmware configuration.
- Boot manager.
- Bootloader.
- Kernel image.
- Initial system image.
- Privileged modules.
- Security policy.
- Relevant boot configuration.

The system SHOULD support remote attestation where an authorized platform trust mechanism is available.

Attestation MUST identify what was measured and the policy under which the measurements are interpreted.

An attestation result MUST NOT claim that an entire machine is secure merely because its boot measurements match an approved list.

## 28.5 Trust key hierarchy

CIV MUST define separated signing authorities.

The architecture SHOULD distinguish:

- Root signing authority.
- Boot component signing authority.
- Kernel and module signing authority.
- System update signing authority.
- Recovery image signing authority.
- Device-local identity keys.
- Runtime application signing authority.

Compromise of an application signing key MUST NOT grant kernel signing authority.

Compromise of a runtime service MUST NOT allow modification of the trusted boot root.

Key rotation and revocation MUST be specified.

## 28.6 Rollback prevention

CIV MUST support anti-rollback policies for security-critical boot and update components.

Version validation MUST use an authenticated monotonic state mechanism where available.

The design MUST distinguish:

- Software version.
- Security epoch.
- Signing key generation.
- Compatibility version.

A legitimate recovery image MUST be permitted through a separately authorized recovery policy rather than unrestricted acceptance of older images.

## 28.7 Boot failure behavior

Boot verification failures MUST follow an explicit security policy.

The high-assurance profile MUST fail closed for unauthorized executable components.

Recovery MUST be possible only through an independently authorized recovery path.

CIV MUST expose:

- Failed component identity.
- Verification stage.
- Failure reason.
- Relevant signature metadata.
- Recovery action.
- Measurement and audit records.

---

# 29. FIRMWARE TRUST AND HARDWARE ATTACK SURFACE

**Component:** `CIV-TRUST-002`  
**Priority:** Critical  
**Dependencies:** Platform discovery, device manager, ACPI, PCIe, IOMMU, secure boot, cryptography.

## 29.1 Purpose

CIV MUST explicitly define its relationship with firmware and platform-controlled execution environments.

Firmware MUST be treated as a security dependency, not an invisible implementation detail.

The operating system MUST identify which platform components it trusts and which components it can independently validate.

## 29.2 Firmware inventory

CIV SHOULD maintain an inventory of:

- UEFI firmware.
- ACPI tables.
- System Management Mode configuration.
- CPU microcode.
- PCIe option ROMs.
- Storage controller firmware.
- GPU firmware.
- Wireless controller firmware.
- Bluetooth controller firmware.
- Embedded controller firmware.
- Management-engine or equivalent platform components.
- Device-specific configuration.

Each discovered component SHOULD have:

```text
FirmwareIdentity {
    hardware_identity
    vendor
    version
    revision
    firmware_type
    trust_class
    measurement_status
    signature_status
    update_capability
    known_limitations
}
```

## 29.3 Firmware parsing

ACPI tables and other firmware-provided structures MUST be treated as untrusted external input.

Parsers MUST enforce:

- Length validation.
- Alignment validation.
- Address-range validation.
- Structure-version validation.
- Checksum validation where applicable.
- Integer-overflow protection.
- Recursion and nesting limits.
- Bounds on allocated memory.
- Bounds on table counts.
- Safe rejection of malformed structures.

Firmware MUST NOT be permitted to cause arbitrary kernel memory access through an unchecked table field.

## 29.4 Firmware execution boundaries

CIV MUST document execution environments that may operate outside normal kernel control.

System Management Mode is a particularly important example.

CIV MUST NOT claim complete runtime control over execution that remains outside the operating system's visibility and enforcement.

The platform security profile MUST record:

- Known firmware-controlled execution environments.
- Available attestation.
- Known isolation mechanisms.
- Relevant configuration.
- Residual trust assumptions.

## 29.5 Device firmware trust

Devices MUST NOT be trusted merely because they are enumerated successfully.

Device initialization SHOULD require:

1. Device identity discovery.
2. Hardware capability validation.
3. Driver compatibility validation.
4. DMA authorization.
5. Interrupt configuration.
6. Device-specific security checks.
7. Firmware verification where supported.
8. Successful reset and initialization.
9. Registration under an authorized device object.

If device firmware cannot be authenticated, CIV MUST record that limitation.

It MUST NOT invent or imply device attestation where the hardware provides none.

## 29.6 Device trust levels

CIV SHOULD distinguish:

- Hardware-verified device.
- Authenticated firmware device.
- Identified but unauthenticated device.
- Restricted device.
- Quarantined device.
- Failed device.

The device manager MUST NOT allow a quarantined device to acquire unrestricted DMA access.

---

# 30. KERNEL PROTECTION DOMAINS AND TRUSTED COMPUTING BASE

**Component:** `CIV-SEC-005`  
**Priority:** Critical  
**Dependencies:** Kernel memory manager, CPU protection mechanisms, driver manager, capability authority, RTIF.

## 30.1 Purpose

CIV SHALL minimize the amount of code and state that must be trusted for the system to remain secure.

The design MUST preserve the monolithic kernel while defining stronger boundaries between kernel subsystems and device drivers where technically enforceable.

The goal is not to transform CIV into a microkernel.

The goal is to prevent every kernel component from automatically inheriting unrestricted authority over every other component.

## 30.2 Trust classification

CIV MUST classify privileged components into trust categories.

| Category | Description |
|---|---|
| K0 | Trusted kernel core |
| K1 | Trusted privileged subsystem |
| K2 | Restricted or isolated subsystem |
| K3 | Untrusted or externally supplied component |

The classification MUST describe actual enforcement, not just source-code organization.

## 30.3 Kernel core

K0 SHOULD contain only the minimum necessary foundational functionality:

- Interrupt entry and exit.
- Core memory-management mechanisms.
- Scheduler enforcement.
- Address-space management.
- Capability validation.
- Essential synchronization primitives.
- Privilege transition handling.
- Critical exception handling.
- Platform protection configuration.

The exact membership MUST be justified by the security architecture.

## 30.4 Internal subsystem isolation

CIV SHOULD investigate the following isolation mechanisms:

- Protected address-space boundaries.
- Restricted supervisor memory mappings.
- Hardware-supported supervisor access controls.
- Software fault isolation.
- Verified entry and exit interfaces.
- Restricted system-call exposure.
- Explicit memory ownership.
- Restricted register and device access.

Available mechanisms MUST be discovered and tested for each supported CPU profile.

A component MUST NOT be described as isolated from malicious kernel-mode code when that code retains unrestricted CPL0 access to the same privilege controls and physical resources.

For stronger separation, potentially unsafe driver execution SHOULD occur in a lower-privilege driver host or another genuinely enforced domain.

## 30.5 Driver isolation profiles

CIV SHOULD support multiple driver trust profiles.

**Profile A: Trusted in-kernel driver**

Used for carefully reviewed drivers where direct execution is justified.

Requirements:

- Rust memory-safety review.
- Restricted unsafe regions.
- DMA mediation.
- Interrupt ownership.
- Device lifecycle contracts.
- Formal or model-based testing where appropriate.

**Profile B: Restricted driver**

Used where the platform can enforce meaningful memory and operation restrictions.

Requirements:

- Explicit resource authority.
- Restricted device access.
- Defined call interface.
- Memory ownership validation.
- Bounded execution.
- Fault reporting.

**Profile C: Isolated driver host**

Used for untrusted, experimental, or especially complex drivers.

Requirements:

- Separate execution domain.
- Restricted IPC interface.
- Capability-limited device access.
- Per-driver quotas.
- Explicit DMA mappings.
- Crash detection.
- Restart or quarantine behavior.
- Stale-handle invalidation after restart.

The default driver profile MUST be based on actual enforcement capability and a documented threat assessment.

## 30.6 Trusted computing base registry

CIV MUST maintain a TCB registry.

Each entry MUST record:

- Component identity.
- Source repository location.
- Privilege level.
- Memory access scope.
- Device access scope.
- Authority requirements.
- Dependencies.
- Compiler and build configuration.
- Verification status.
- Known unsafe boundaries.
- Known vulnerabilities.
- Residual assumptions.

The registry MUST be updated when privileged functionality changes.

## 30.7 Failure containment

Where a component has a genuine isolation boundary, failure SHOULD be contained to that boundary.

For an in-kernel privileged component without an enforceable isolation boundary, CIV MUST NOT claim that it can safely restart the component while assuming its previous memory modifications are harmless.

Such failures MAY require broader kernel recovery or system reboot.

---

# 31. INFORMATION FLOW CONTROL AND DATA PROVENANCE

**Component:** `CIV-SEC-006`  
**Priority:** Critical  
**Dependencies:** Capability authority, IPC, filesystem, networking, application sandbox, cryptography.

## 31.1 Purpose

CIV SHALL implement an information-flow policy capable of restricting how sensitive and untrusted information moves through the system.

Traditional permissions determine whether an entity may access an object.

Information-flow control additionally governs what may happen to the information after access.

## 31.2 Security labels

Each protected information object MAY carry a security label.

The label SHOULD distinguish at least:

- Confidentiality.
- Integrity.
- Compartments.
- Origin or provenance.
- Applicable retention restrictions.

Confidentiality and integrity MUST be treated as separate policy dimensions.

A single numerical sensitivity value MUST NOT be assumed to capture every information-flow policy.

## 31.3 Confidentiality rules

CIV MUST define permitted information flows through a confidentiality lattice or equivalent formally specified policy.

The baseline security objective is:

Sensitive information MUST NOT flow into a destination that is not authorized to receive it.

Exceptions MUST require explicit declassification authority.

## 31.4 Integrity rules

CIV MUST define how untrusted inputs influence trusted objects and decisions.

The baseline integrity objective is:

Untrusted input MUST NOT silently acquire trusted status merely because it passed through an authorized service.

Endorsement MUST be explicit.

## 31.5 Propagation

Information-flow metadata MUST propagate through:

- Process memory.
- Shared memory.
- IPC messages.
- Filesystem objects.
- Network buffers.
- Device input.
- GPU resources where applicable.
- Asynchronous I/O.
- Logs and diagnostic records.

The implementation MAY use static labels, dynamic taint tracking, provenance metadata, or combinations of these.

The selected model MUST define propagation semantics for copying, mapping, transformation, aggregation, and serialization.

## 31.6 Declassification

Declassification MUST be an explicit authorized operation.

It MUST identify:

- Source information.
- Destination.
- Responsible authority.
- Permitted transformation.
- Applicable policy.
- Audit requirement.
- Resulting label.

A general-purpose application MUST NOT be allowed to silently remove security labels.

## 31.7 Controlled performance overhead

Information-flow enforcement MUST avoid unnecessary global tracking.

CIV SHOULD use:

- Immutable policy metadata.
- Efficient label representations.
- Per-domain policy caches.
- Bounded provenance records.
- Fast-path policy checks.
- Batch propagation where semantics permit.

Any cached decision MUST be invalidated when relevant authority, object generation, or policy state changes.

## 31.8 Required invariant

`Flow(s, d) -> PolicyAllowsFlow(Label(s), Label(d), Operation)`

Every permitted exception MUST have a recorded declassification or endorsement operation.

---

# 32. MEMORY SAFETY AND UNSAFE-CODE ASSURANCE

**Component:** `CIV-MEM-003`  
**Priority:** Critical  
**Dependencies:** Rust compiler, memory manager, DMA manager, driver framework, assembly interfaces, FFI.

## 32.1 Purpose

CIV MUST treat memory safety as a system-wide engineering requirement.

Rust ownership and borrowing are important foundations, but they do not automatically verify every hardware, concurrency, assembly, and FFI boundary.

CIV MUST maintain an explicit assurance system for unsafe implementation regions.

## 32.2 Unsafe-code registry

Every unsafe region MUST be registered or covered by a documented registry mechanism.

Each entry MUST contain:

```text
UnsafeContract {
    component
    source_location
    purpose
    preconditions
    postconditions
    ownership_invariants
    aliasing_assumptions
    lifetime_assumptions
    memory_ordering
    concurrency_assumptions
    hardware_assumptions
    failure_behavior
    verification_evidence
}
```

The documentation MUST be kept synchronized with the implementation.

## 32.3 Unsafe categories

The registry MUST distinguish:

- Raw-pointer manipulation.
- Manual allocation and deallocation.
- Inline assembly.
- Interrupt entry and exit.
- Context switching.
- MMIO.
- DMA buffers.
- FFI.
- Page-table manipulation.
- Atomic implementation primitives.
- Device register access.
- Memory mapping.
- Compiler and ABI boundaries.

Different categories require different verification techniques.

## 32.4 Safe wrapper architecture

Unsafe functionality SHOULD be encapsulated behind safe APIs.

A safe wrapper MUST establish all invariants needed for its callers.

It MUST NOT claim safety while exposing unvalidated raw pointers or allowing callers to violate internal lifetime requirements.

## 32.5 DMA-specific memory safety

CPU ownership and device ownership MUST be tracked independently.

A buffer MUST NOT be modified by a CPU while a device has exclusive write access to it unless the DMA contract explicitly permits that concurrency.

The system MUST define:

- Device ownership transfer.
- CPU ownership restoration.
- Cache coherency.
- Buffer pinning.
- DMA completion.
- Mapping revocation.
- Object destruction.

## 32.6 Memory defense mechanisms

CIV SHOULD support:

- Guard pages.
- Stack protection.
- Heap integrity checks.
- Use-after-free detection.
- Double-free detection.
- Bounds checking.
- Hardened allocator metadata.
- Address-space randomization.
- Kernel address disclosure controls.
- W^X enforcement.
- NX.
- SMEP and SMAP where supported.
- Control-flow protection where supported.
- Shadow-stack protection where supported.

Hardware-specific protections MUST be discovered at runtime.

No single mitigation MUST be treated as sufficient by itself.

## 32.7 Development and verification tooling

CIV SHOULD use appropriate combinations of:

- Static analysis.
- Rust compiler diagnostics.
- Model checking.
- Miri where the applicable code model supports it.
- Concurrency testing.
- Sanitizer instrumentation where supported.
- Fuzzing.
- Property-based testing.
- Machine-code inspection.
- Hardware testing.

The toolchain MUST document unsupported operations and blind spots.

## 32.8 Required invariant

Every memory access MUST satisfy the applicable:

- Address validity.
- Allocation lifetime.
- Ownership.
- Bounds.
- Alignment.
- Permission.
- Aliasing.
- Concurrency.
- Device ownership.

---

# 33. APPLICATION SANDBOXING AND PROCESS SECURITY

**Component:** `CIV-SEC-007`  
**Priority:** Critical  
**Dependencies:** Process manager, capability authority, IPC, information-flow control, resource accounting.

## 33.1 Purpose

CIV SHALL provide application isolation through capability-controlled resource access and restricted process authority.

Applications MUST NOT receive unrestricted system authority merely because they are installed or launched.

## 33.2 Application security manifest

Each application SHOULD have an authenticated security manifest.

The manifest MUST identify:

- Application identity.
- Signing identity.
- Required capabilities.
- Optional capabilities.
- Device requirements.
- Filesystem access.
- Network access.
- IPC endpoints.
- GPU access.
- Audio and input access.
- Memory quota.
- CPU policy.
- Process limits.
- Child-process policy.

The runtime MUST validate the manifest against system policy before granting requested authority.

## 33.3 Default-deny policy

Application authority MUST default to the minimum necessary set.

The application SHOULD request additional capabilities when needed.

The authorization system MUST distinguish:

- Granted.
- Denied.
- Temporarily granted.
- Revoked.
- Restricted.
- Unsupported.

User consent MUST NOT override mandatory security policy.

## 33.4 Filesystem isolation

CIV SHOULD support filesystem namespaces or equivalent scoped views.

An application MUST NOT gain access to unrelated files merely because its process belongs to the same user account.

Access MUST be mediated by capabilities and applicable mandatory policy.

## 33.5 Device isolation

Device capabilities SHOULD be scoped to:

- Device identity.
- Supported operations.
- Specific interfaces.
- Time period, where applicable.
- Permitted data direction.
- Associated security policy.

Pairing a Bluetooth device MUST NOT automatically authorize arbitrary system access.

Likewise, opening an input device MUST NOT grant permission to inspect unrelated application input.

## 33.6 Network isolation

CIV SHOULD support:

- Network endpoint capabilities.
- Per-application traffic policies.
- Port and protocol restrictions.
- Traffic quotas.
- Network namespace separation.
- Connection ownership.
- Revocation.
- Auditable network-policy decisions.

## 33.7 Application resource limits

Each application MUST be subject to configurable limits for:

- CPU service.
- Memory consumption.
- Pinned memory.
- Process count.
- Thread count.
- IPC queue capacity.
- File descriptors or handles.
- GPU allocations.
- GPU execution.
- Network buffers.
- Storage requests.

Resource exhaustion MUST NOT allow one application to indefinitely deny essential kernel services.

## 33.8 Capability brokers

CIV MAY implement system services that provide narrowly scoped capabilities on behalf of applications.

Examples include:

- File selection.
- Device selection.
- Network configuration.
- Audio-device selection.
- Display capture.
- Camera access.
- Notification delivery.

A broker MUST NOT give an application a broader capability than the operation actually requires.

---

# 34. CRYPTOGRAPHIC INFRASTRUCTURE AND KEY MANAGEMENT

**Component:** `CIV-CRYPTO-001`  
**Priority:** Critical  
**Dependencies:** Hardware entropy, boot integrity, secure storage, application sandbox, network security.

## 34.1 Purpose

CIV SHALL provide a unified cryptographic infrastructure.

Cryptographic implementation, algorithm selection, key lifecycle, and authorization MUST be specified separately.

A cryptographic API MUST NOT automatically imply that every implementation using that API is constant-time or physically leakage-resistant.

Those claims remain subject to the assurance requirements in §9.9.

## 34.2 Cryptographic services

The infrastructure MUST support appropriately selected implementations of:

- Cryptographically secure random generation.
- Hashing.
- Message authentication.
- Authenticated encryption.
- Digital signatures.
- Key derivation.
- Key agreement.
- Certificate validation.
- Secure session establishment.

Supported algorithms and parameter sets MUST be defined through versioned security profiles.

Deprecated or compromised algorithms MUST be rejectable through policy.

## 34.3 Randomness architecture

CIV MUST provide a cryptographically secure random-number generator.

The entropy subsystem MUST define:

- Entropy source discovery.
- Source health assessment.
- Conditioning.
- Generator initialization.
- Reseeding.
- Entropy-source failure behavior.
- Early-boot behavior.
- Per-domain access.
- Randomness quality reporting.

Hardware random instructions MAY contribute entropy.

They MUST NOT be blindly treated as infallible or used as the only security foundation without an explicit trust analysis.

## 34.4 Key lifecycle

The key-management subsystem MUST define:

1. Key generation.
2. Key identification.
3. Key storage.
4. Key access.
5. Key use.
6. Key rotation.
7. Key revocation.
8. Key destruction.
9. Backup and recovery, where applicable.

Sensitive private key material SHOULD remain inside protected key-management boundaries.

Applications SHOULD receive constrained operations over keys rather than unrestricted raw key material.

## 34.5 Separation of authorities

The system MUST distinguish:

- Boot signing keys.
- Update signing keys.
- Application signing keys.
- Filesystem encryption keys.
- Device identity keys.
- Network session keys.
- User credential keys.

Compromise of one authority MUST NOT automatically compromise unrelated authorities.

## 34.6 Constant-time integration

The cryptographic registry MUST reference the constant-time assurance process in §9.9.

It MUST identify the exact implementation, compiler, target architecture, binary, and relevant test evidence.

---

# 35. SECURE UPDATES, RECOVERY, AND SYSTEM ROLLBACK PROTECTION

**Component:** `CIV-UPDATE-001`  
**Priority:** Critical  
**Dependencies:** Secure boot, cryptography, storage, firmware management, system integrity.

## 35.1 Purpose

CIV SHALL provide authenticated, crash-safe, and recoverable system updates.

An update mechanism is part of the security architecture.

A system that cannot safely deploy patches cannot reliably maintain its security guarantees.

## 35.2 Update metadata

Every system update MUST have authenticated metadata containing:

- Update identity.
- Target system.
- Version.
- Security epoch.
- Required predecessor version or compatibility range.
- Component list.
- Component hashes.
- Signature policy.
- Installation requirements.
- Recovery requirements.
- Dependency information.

All metadata MUST be validated before privileged installation.

## 35.3 Update lifecycle

The reference lifecycle is:

```text
Available
    |
    v
Metadata Verified
    |
    v
Payload Verified
    |
    v
Compatibility Checked
    |
    v
Resources Reserved
    |
    v
Installation Staged
    |
    v
Consistency Verified
    |
    v
Activation Authorized
    |
    v
Boot Verification
    |
    v
Health Evaluation
    |
    v
Committed
```

Any stage MUST have a defined failure transition.

## 35.4 Atomicity

System activation MUST be transactional.

CIV SHOULD use A/B system slots or an equivalent mechanism.

The previous known-good image MUST remain available until the new image has successfully completed the required verification and health checks.

Updates MUST NOT leave the system in an ambiguous state where both images are partially installed or neither image is recoverable.

## 35.5 Anti-rollback

CIV MUST distinguish ordinary rollback from security downgrade.

A failed new update MAY require returning to an older known-good image.

However, rollback MUST NOT silently restore vulnerable security policy or bypass an enforced security epoch.

The rollback mechanism MUST define authorized recovery exceptions.

## 35.6 Signing authority

Runtime applications MUST NOT possess authority to authorize kernel updates.

Update signing keys MUST be separated from ordinary process authority.

System updates MUST be rejected when:

- Signatures are invalid.
- Component hashes mismatch.
- Metadata is malformed.
- The target system does not match.
- Required security policy is violated.
- The update attempts an unauthorized downgrade.

## 35.7 Recovery environment

CIV MUST provide an independently verified recovery environment.

The recovery environment SHOULD support:

- Boot repair.
- Filesystem inspection.
- Update repair.
- Security metadata inspection.
- Authorized rollback.
- Key rotation.
- Device firmware repair where supported.
- Configuration recovery.
- System image restoration.

Recovery tools MUST operate with narrowly scoped authority.

The recovery environment MUST NOT automatically inherit unrestricted authority from a compromised normal runtime.

## 35.8 Compromise recovery

CIV MUST define procedures for suspected compromise of:

- Application signing keys.
- Update signing keys.
- Device credentials.
- User credentials.
- Filesystem keys.
- Boot policy.
- Privileged drivers.

Revocation MUST propagate to relevant trust decisions.

A compromised component MUST NOT be permitted to authorize its own replacement.

---

# 36. STORAGE INTEGRITY AND CRASH CONSISTENCY

**Component:** `CIV-STORAGE-001`  
**Priority:** High  
**Dependencies:** Block I/O, DMA, memory manager, cryptography, recovery, capability authority.

## 36.1 Purpose

CIV SHALL provide a storage architecture with explicit guarantees for consistency, integrity, ownership, and recovery.

Storage operations MUST distinguish:

- Operation acceptance.
- Data transfer.
- Device completion.
- Durable persistence.
- Metadata commitment.
- Recovery visibility.

A successful write submission MUST NOT automatically be reported as durable storage.

## 36.2 Storage architecture

The reference storage pipeline is:

```text
Application
    |
    v
Filesystem Interface
    |
    v
Filesystem Transaction Manager
    |
    v
Block I/O Scheduler
    |
    v
NVMe / Storage Driver
    |
    v
DMA and IOMMU
    |
    v
Storage Device
```

Each stage MUST define ownership and completion semantics.

## 36.3 Crash consistency

The filesystem MUST specify its crash-consistency model.

Candidate mechanisms include:

- Journaling.
- Copy-on-write.
- Transactional metadata updates.
- Write-ahead logging.
- Atomic metadata replacement.

The final design MAY use different mechanisms for different storage implementations.

The specification MUST define which operations are atomic from the filesystem's perspective.

It MUST also identify the ordering and flush requirements needed to make those claims valid on the storage hardware.

## 36.4 Data and metadata integrity

CIV SHOULD support:

- Metadata checksums.
- Data checksums where appropriate.
- Filesystem consistency verification.
- Background integrity scanning.
- Detection of incomplete writes.
- Corruption reporting.
- Recovery from interrupted transactions.

A checksum detects accidental corruption with an appropriate probability model. It does not independently authenticate data against an attacker who can rewrite both data and checksum.

Cryptographic authentication MUST be used where adversarial tampering is in scope.

## 36.5 Snapshot and rollback

CIV SHOULD support snapshots through a copy-on-write or equivalent mechanism.

Snapshot semantics MUST define:

- Snapshot consistency point.
- Object lifetime.
- Reference management.
- Storage reclamation.
- Cross-volume consistency, if supported.
- Authorization.
- Recovery behavior.

Rollback MUST NOT bypass secure update anti-rollback policy.

## 36.6 NVMe and queue architecture

CIV SHOULD exploit NVMe queue-pair parallelism.

The implementation SHOULD provide:

- Per-CPU or per-domain submission queues.
- Completion polling or interrupt processing according to workload.
- Bounded batching.
- NUMA-aware queue placement.
- DMA-safe buffers.
- Explicit queue ownership.
- I/O priority classes.
- Cancellation semantics.
- Device reset containment.

Queue depth MUST be constrained by resource policy.

An application MUST NOT gain unlimited storage submission capacity.

## 36.7 Storage invariants

**STORAGE-001:** A completed write has a documented completion meaning.

**STORAGE-002:** Durable writes satisfy the declared persistence ordering.

**STORAGE-003:** Metadata recovery produces a valid filesystem state or an explicit failure.

**STORAGE-004:** A failed transaction does not expose an undefined partial state.

**STORAGE-005:** Storage buffers remain valid for the full DMA lifetime.

**STORAGE-006:** Unauthorized processes cannot modify protected storage objects.

---

# 37. ADVANCED MEMORY MANAGEMENT AND TLB ARCHITECTURE

**Component:** `CIV-MEM-004`  
**Priority:** High  
**Dependencies:** Existing memory manager, CPU topology, NUMA manager, scheduler, IOMMU, process manager.

## 37.1 Purpose

CIV MUST optimize the complete memory lifecycle, not merely allocation speed.

The design MUST account for:

- Physical memory placement.
- Virtual address management.
- Allocation and deallocation.
- Translation caching.
- Page faults.
- Memory reclamation.
- Device mappings.
- DMA pinning.
- Memory pressure.
- Security boundaries.

## 37.2 Physical allocator hierarchy

The physical memory architecture SHOULD use:

- NUMA-aware physical memory regions.
- A buddy allocator or equivalent page-frame allocator.
- Per-CPU allocation caches.
- Per-node free-page accounting.
- Specialized DMA-capable memory pools where required.
- Memory-type-specific allocation policies.

The allocator MUST distinguish:

- Normal RAM.
- Reserved firmware memory.
- Device memory.
- DMA-constrained memory.
- Persistent memory, where supported.
- Memory reserved for critical kernel operation.

A normal allocation MUST NOT accidentally include reserved or inaccessible physical memory.

## 37.3 Kernel object allocation

Small kernel objects SHOULD use slab-style allocators.

The implementation SHOULD provide:

- Per-CPU caches.
- Per-node backing slabs.
- Size-class specialization.
- Object lifetime validation.
- Freed-object poisoning in development configurations.
- Metadata integrity.
- Allocation statistics.
- Quarantine for selected sensitive objects.

The allocator MUST NOT introduce an unbounded global lock into common allocation and deallocation paths.

## 37.4 NUMA locality

The memory manager MUST expose locality information to the scheduler and resource manager.

Placement SHOULD prioritize:

1. Security and accessibility constraints.
2. Required device or DMA compatibility.
3. Node-local memory.
4. Cache locality.
5. Capacity and pressure.
6. Remote allocation where required.

Memory locality MUST NOT override an isolation boundary.

A process MUST NOT receive a page from a memory domain that its address space is not authorized to access.

## 37.5 Huge pages

CIV SHOULD support huge pages where hardware and workload behavior justify them.

The system MUST define:

- Supported page sizes.
- Promotion conditions.
- Demotion conditions.
- Fragmentation behavior.
- NUMA placement.
- Permission changes.
- COW interactions.
- DMA interactions.
- TLB effects.

Huge-page allocation MUST NOT create unacceptable memory fragmentation or defeat fine-grained security isolation.

## 37.6 Page-fault architecture

The fault handler MUST distinguish:

- Valid demand allocation.
- Copy-on-write.
- Stack growth.
- Memory-mapped file faults.
- Device-memory faults.
- Protection violations.
- Invalid addresses.
- Resource exhaustion.
- Hardware memory errors.

Fault handling MUST be bounded where required by admitted real-time contracts.

Operations that may block or allocate extensively MUST be deferred to an appropriate context.

## 37.7 TLB management

TLB invalidation is a critical performance and correctness boundary.

CIV MUST define:

- Per-address invalidation.
- Address-space invalidation.
- Global invalidation.
- Cross-CPU shootdown.
- Process-context switching.
- Address-space identifier allocation.
- Generation tracking.
- Invalidation completion.
- CPU hotplug interaction.

PCID and INVPCID MAY be used where supported.

The implementation MUST discover and validate hardware support.

## 37.8 TLB shootdown optimization

CIV SHOULD support:

- Batched invalidation.
- Targeted CPU invalidation.
- Address-space-specific invalidation.
- Avoidance of unnecessary broadcast invalidations.
- Safe lazy invalidation for operations where delayed invalidation is proven harmless.

Permission revocation and page reuse MUST NOT proceed while a stale translation can still authorize an otherwise forbidden access.

A memory page MUST NOT be recycled until every required translation invalidation has completed.

## 37.9 Memory reclamation

Memory reclamation SHOULD be separated into:

- Background reclamation.
- Demand reclamation.
- Emergency reclamation.
- Per-domain reclaim.
- NUMA-local reclaim.
- Kernel reserve protection.

The reclaim system MUST define how it handles pinned pages, active DMA, huge pages, file-backed memory, anonymous memory, and critical kernel allocations.

Pinned memory MUST have explicit limits and accounting.

An application MUST NOT exhaust the system's reclaimable memory merely by creating unlimited long-lived pins.

## 37.10 Memory pressure behavior

Memory pressure MUST trigger a documented policy.

The system SHOULD progressively apply:

1. Background reclaim.
2. Cache and buffer reduction.
3. Application allocation throttling.
4. Per-domain memory reclamation.
5. Controlled process termination where policy allows.
6. Emergency reserve use.

The kernel MUST preserve sufficient memory for essential recovery and system operation.

Uncontrolled allocation failure MUST NOT result in silent memory corruption or unbounded reclaim loops.

## 37.11 Required invariants

- No stale TLB translation may authorize a revoked mapping.
- No page may be reused while authorized references remain.
- No CPU may execute using an invalid address-space generation.
- No device may access reclaimed DMA memory.
- Memory accounting remains consistent across migration and COW.
- Resource isolation remains valid during memory pressure.

---

# 38. ASYNCHRONOUS I/O AND COMPLETION ARCHITECTURE

**Component:** `CIV-IO-001`  
**Priority:** High  
**Dependencies:** Memory manager, DMA, capability authority, storage, networking, GPU, RTIF.

## 38.1 Purpose

CIV SHALL provide a unified asynchronous I/O framework.

The framework provides common lifecycle semantics without forcing every device or protocol into identical behavior.

Its primary objective is to reduce unnecessary blocking, context switching, copying, and synchronization.

## 38.2 Submission and completion model

The reference architecture is:

```text
Application or Kernel Service
          |
          v
Capability Validation
          |
          v
I/O Submission Interface
          |
          v
Resource and Buffer Validation
          |
          v
Device or Service Queue
          |
          v
Hardware / Subsystem Execution
          |
          v
Completion Processing
          |
          v
Completion Queue
          |
          v
Authorized Consumer
```

Each submission MUST identify:

- Operation type.
- Requester.
- Capability.
- Target object.
- Buffer ownership.
- Buffer lifetime.
- Resource budget.
- Completion destination.
- Cancellation semantics.
- Timeout semantics.

## 38.3 Queue types

CIV SHOULD support:

- Submission queues.
- Completion queues.
- Event queues.
- Notification queues.
- Device-specific completion rings.

Queue topology MUST be explicit.

Where suitable, specialized SPSC or MPSC structures SHOULD be preferred over general MPMC structures.

Queue capacity MUST be bounded or governed by an explicit resource quota.

## 38.4 Request lifecycle

An I/O operation SHOULD follow:

```text
CREATED
   |
   v
VALIDATED
   |
   v
QUEUED
   |
   v
SUBMITTED
   |
   +------> CANCEL REQUESTED
   |                 |
   v                 v
COMPLETED <------ CANCELLED
   |
   v
REAPED
```

The actual state machine MUST distinguish cancellation requested from cancellation completed.

A cancellation request MUST NOT imply that the device has stopped accessing the buffer.

The buffer MUST remain valid until the device operation is known to be complete or safely contained.

## 38.5 Registered buffers

CIV MAY support registered buffers for repeated high-frequency I/O.

A registered buffer MUST record:

- Owner.
- Memory object identity.
- Mapping.
- Permissions.
- Pinning state.
- DMA eligibility.
- Active operations.
- Generation.
- Revocation state.

Registration MUST require appropriate authority.

Long-lived pinned memory MUST be limited and accounted.

## 38.6 Zero-copy requirements

Zero-copy MAY be used when it reduces memory traffic.

It MUST NOT bypass:

- Memory ownership.
- Capability validation.
- DMA authorization.
- Cache coherency.
- Buffer lifetime.
- Queue synchronization.
- Cancellation semantics.

Zero-copy MUST NOT be treated as unrestricted access to application memory.

## 38.7 Backpressure

Every queue MUST define what occurs when capacity is exhausted.

Possible behaviors include:

- Submission rejection.
- Producer blocking.
- Producer throttling.
- Deferred retry.
- Drop according to explicit loss policy.
- Lower-priority queue servicing.

Critical traffic MUST NOT be allowed to exhaust resources reserved for other admitted domains.

## 38.8 Completion semantics

The completion framework MUST define:

- Completion identity.
- Sequence numbers.
- Error reporting.
- Partial completion.
- Timeout behavior.
- Duplicate hardware notification handling.
- Cancellation races.
- Late completion handling.
- Device reset behavior.
- Object generation validation.

Completion notification MUST NOT expose stale object references or authorize access after revocation.

## 38.9 Scheduling integration

CIV MUST distinguish periodic work from asynchronous event processing.

- Periodic processing SHOULD use explicit periodic contracts.
- Sporadic event workloads SHOULD use admitted sporadic servers or an equivalent budgeted model.
- General asynchronous I/O SHOULD use Fair scheduling when no deadline contract exists.
- Background work SHOULD remain subject to normal resource limits.

G-EDF MUST schedule admitted CPU work, not pretend to control external device execution time.

---

# 39. KERNEL FAST-PATH AND SYSTEM-CALL ARCHITECTURE

**Component:** `CIV-PERF-002`  
**Priority:** High  
**Dependencies:** Syscall ABI, capability authority, scheduler, memory manager, IPC, asynchronous I/O.

## 39.1 Purpose

CIV MUST define and optimize its high-frequency kernel execution paths.

Every important fast path MUST have a correctness contract, authorization contract, expected complexity, measurement methodology, and fallback path.

## 39.2 System-call entry

The syscall architecture SHOULD minimize unnecessary work during entry and exit.

The specification MUST define:

- Entry instructions.
- Register preservation.
- User/kernel state transitions.
- Stack selection.
- Per-thread kernel state.
- Interrupt interaction.
- Validation.
- Error handling.
- Return-state validation.

Assembly SHOULD be used only where it is required for correctness or performance.

All assembly MUST have documented ABI and register invariants.

## 39.3 Syscall dispatch

CIV SHOULD provide:

- Stable syscall identifiers.
- Versioned interfaces.
- Explicit argument validation.
- Capability requirements.
- Bounded dispatch overhead.
- Efficient error reporting.
- Per-call accounting.

High-frequency syscalls SHOULD avoid unnecessary dynamic allocation and global locking.

## 39.4 Capability-validation fast path

The authority system MAY use cached validation metadata.

A valid cache key SHOULD include:

- Capability slot identity.
- Capability generation.
- Object generation.
- Policy generation.
- Relevant domain identity.

Cached authorization MUST be invalidated when relevant authority or policy changes.

A stale cached authorization MUST NOT permit access after revocation.

The cache design MUST define generation wraparound and reuse behavior.

## 39.5 Batching

CIV SHOULD support batching when multiple operations can share validation, dispatch, or completion overhead.

Candidate uses include:

- I/O submission.
- I/O completion.
- IPC.
- Network packet processing.
- Timer delivery.
- Device completion handling.

Batches MUST be bounded.

Batch processing MUST yield or be rescheduled when its execution budget or maximum work limit is reached.

## 39.6 IPC fast paths

CIV SHOULD optimize common IPC patterns through:

- Shared memory.
- Fixed-size message formats.
- SPSC or MPSC queues.
- Direct notification.
- Capability handles.
- Avoidance of unnecessary copies.

Shared-memory operations MUST retain authorization and lifetime checks.

## 39.7 Fast-path classification

CIV SHOULD classify critical paths:

| Class | Description |
|---|---|
| F0 | Constant-time or tightly bounded architectural operation |
| F1 | Bounded ordinary kernel operation |
| F2 | Potentially blocking or resource-dependent operation |
| F3 | Background or deferred operation |

The classification MUST be based on the actual algorithm and assumptions.

A fast-path label MUST NOT be used as a substitute for a complexity or timing analysis.

## 39.8 Fast-path registry

Every optimized path MUST record:

- Operation.
- Expected complexity.
- Allocation behavior.
- Locking behavior.
- Authorization steps.
- Memory access pattern.
- Expected cache behavior.
- Failure fallback.
- Benchmark.
- Correctness evidence.
- Security assumptions.

## 39.9 Mandatory constraint

A fast path MUST produce the same authorized observable result as the full reference path under equivalent inputs and state.

Security validation MUST NOT be removed merely because it is expensive.

---

# 40. GPU SCHEDULING, RESOURCE ISOLATION, AND DEVICE RECOVERY

**Component:** `CIV-GPU-003`  
**Priority:** High  
**Dependencies:** Vulkan, existing GPU manager, DMA, IOMMU, capability authority, display manager, RTIF.

## 40.1 Purpose

CIV SHALL provide GPU scheduling and resource management that minimize avoidable CPU overhead while preserving per-domain resource isolation.

The existing Vulkan submission and direct-scanout architecture remains authoritative.

This section expands GPU execution scheduling, resource accounting, and fault containment.

## 40.2 GPU entities

The GPU manager MUST identify:

- Physical GPU.
- GPU address space.
- Process or security domain.
- Queue.
- Command buffer.
- Resource object.
- Memory allocation.
- Synchronization object.
- In-flight execution.
- Completion record.

Each entity MUST have an ownership and lifetime contract.

## 40.3 Queue scheduling

The GPU manager SHOULD support workload classes appropriate to the device.

Candidate classes include:

- Latency-sensitive graphics.
- General graphics.
- Compute.
- Background compute.
- Transfer and copy operations.
- System display operations.

Actual queue scheduling MUST respect hardware queue capabilities.

CIV MUST NOT claim GPU preemption if the hardware cannot provide the required preemption behavior.

## 40.4 GPU resource accounting

Each authorized GPU domain SHOULD have configurable limits for:

- GPU memory.
- Active allocations.
- Submission queue depth.
- In-flight commands.
- Queue count.
- GPU execution budget where measurable.
- Resource residency.
- Command-buffer size.

The system MUST distinguish allocated GPU memory from resident GPU memory where those concepts differ.

## 40.5 GPU command validation

User-space command construction MAY be used for performance.

However, submission MUST remain inside an authenticated and authorized device interface.

The kernel or trusted driver MUST validate all metadata and resource references that cross the security boundary.

A command buffer MUST NOT gain access to another process's resources through unchecked GPU virtual addresses.

## 40.6 GPU resource lifetime

GPU resources MUST remain valid while any in-flight command may reference them.

Destruction MUST:

- Wait for completion.
- Request cancellation where supported.
- Retire the relevant queue work.
- Or contain/reset the device when required.

The selected behavior MUST be explicit.

## 40.7 GPU reset and device loss

The GPU manager MUST define recovery behavior for:

- Command timeout.
- GPU hang.
- Device loss.
- Firmware failure.
- PCIe reset.
- Hot removal.
- IOMMU fault.
- Invalid command submission.

Reset MUST invalidate obsolete queue and resource generations.

An application MUST NOT retain authority through a stale queue handle after GPU recovery.

## 40.8 Display security

Display buffers MUST remain subject to ownership and authorization.

Direct scanout MUST NOT bypass surface access policy.

Protected content MUST follow the applicable display-path restrictions.

If direct scanout becomes unsafe or unsupported after a display configuration change, CIV MUST transition to the correct fallback path.

---

# 41. ADAPTIVE RESOURCE MANAGEMENT AND SYSTEM-WIDE CONTROL

**Component:** `CIV-RTIF-002`  
**Priority:** High  
**Dependencies:** RTIF, scheduler, memory manager, topology manager, GPU manager, device manager, telemetry.

## 41.1 Purpose

CIV SHALL provide adaptive resource management that responds to actual system conditions.

The objective is to improve performance, fairness, stability, and resource utilization without violating admission contracts or isolation boundaries.

## 41.2 Observed resource dimensions

CIV SHOULD observe:

- CPU utilization.
- CPU capacity and frequency.
- Cache pressure.
- TLB pressure.
- Memory bandwidth.
- Memory occupancy.
- NUMA-remote traffic.
- Interrupt load.
- Scheduling delay.
- Storage queue depth.
- Network queue depth.
- GPU utilization.
- GPU memory pressure.
- Thermal conditions.
- Power consumption.
- Device latency.

Measurement availability MUST be recorded per hardware profile.

## 41.3 Adaptive actions

The resource manager MAY adjust:

- CPU placement preferences.
- Background work distribution.
- NUMA allocation preferences.
- Memory reclaim activity.
- Batch sizes.
- I/O queue allocation.
- Network queue limits.
- GPU queue priorities where supported.
- Background process throttling.
- CPU idle and power policies.

It MUST NOT independently redefine G-EDF deadlines or invalidate admitted execution guarantees.

It MUST respect the strict Deadline, Fair, Idle class model.

## 41.4 Control-loop architecture

Adaptive behavior SHOULD follow:

1. Sample metrics.
2. Validate measurements.
3. Estimate current system state.
4. Identify resource contention.
5. Determine policy-allowed actions.
6. Calculate expected effects.
7. Apply bounded changes.
8. Measure resulting behavior.
9. Revert or adjust when necessary.

Every control loop MUST define its sampling period, actuation delay, maximum adjustment, and stability requirements.

## 41.5 Stability

The system MUST guard against oscillation.

Candidate mechanisms include:

- Hysteresis.
- Rate-limited adjustments.
- Minimum hold times.
- Smoothing.
- Bounded control gains.
- Explicit cooldown periods.
- Policy priorities.

An adaptation MUST NOT repeatedly move work between NUMA nodes simply because two measurements fluctuate around the same threshold.

## 41.6 Security constraints

Adaptive policies MUST NOT weaken:

- Capability restrictions.
- DMA isolation.
- Memory permissions.
- Process quotas.
- Security-domain isolation.
- Mandatory scheduling contracts.

Applications MUST NOT be able to manipulate telemetry to obtain unauthorized resource priority.

Measurements originating from untrusted devices MUST be treated accordingly.

---

# 42. SYSTEM-WIDE OBSERVABILITY AND PERFORMANCE ATTRIBUTION

**Component:** `CIV-PERF-003`  
**Priority:** High  
**Dependencies:** Scheduler, RTIF, memory manager, device manager, GPU manager, security audit subsystem.

## 42.1 Purpose

CIV SHALL provide unified observability for performance, resource consumption, failures, and security-relevant events.

The purpose is to identify the actual subsystem responsible for latency, resource exhaustion, interference, or failure.

## 42.2 Event model

Performance and diagnostic records SHOULD identify:

- Timestamp.
- Clock source.
- CPU.
- NUMA node.
- Process.
- Thread.
- Security domain.
- Component.
- Operation.
- Resource.
- Result.
- Duration.
- Queue identity.
- Relevant generation identifiers.

The event format MUST be versioned.

## 42.3 Per-CPU telemetry

High-frequency telemetry SHOULD use per-CPU buffers.

The implementation MUST minimize contention and avoid global serialization.

Telemetry buffer overflow MUST have defined behavior.

The system MUST distinguish:

- No events occurred.
- Events were dropped.
- Events could not be recorded.
- Telemetry was disabled.
- Measurement was unavailable.

Missing telemetry MUST NOT be interpreted as evidence that an event did not happen.

## 42.4 Performance attribution

For every major critical path, CIV SHOULD identify where time was spent.

Examples:

- Syscall entry.
- Capability validation.
- Scheduler wait.
- Lock contention.
- Memory allocation.
- TLB invalidation.
- DMA submission.
- Device processing.
- Queue wait.
- GPU execution.
- Presentation.
- Audio processing.
- Network processing.

Latency measurements SHOULD identify the responsible subsystem whenever the available instrumentation permits.

## 42.5 Clock model

CIV MUST specify the clock sources used for performance and event ordering.

The system SHOULD distinguish:

- Wall-clock time.
- Monotonic time.
- High-resolution measurement time.
- CPU-local counter time.
- Device clock time.

Cross-CPU and cross-device timestamp comparisons MUST account for clock synchronization and known uncertainty.

## 42.6 Audit separation

Performance telemetry and security audit records MUST be separate logical categories.

Performance telemetry SHOULD be lightweight and high-volume.

Security auditing MAY require stronger integrity and retention guarantees.

A process authorized to inspect its own performance data MUST NOT automatically receive information about unrelated security domains.

## 42.7 Telemetry integrity

Security audit records SHOULD use protected storage or authenticated integrity mechanisms appropriate to their threat model.

The design MUST identify whether audit records are:

- Volatile.
- Persistent.
- Authenticated.
- Tamper-evident.
- Remotely exported.

CIV MUST NOT describe ordinary kernel logs as tamper-proof.

## 42.8 Performance regression system

Every significant kernel change SHOULD be associated with benchmark results.

CIV SHOULD maintain benchmark categories for:

- Syscalls.
- Context switching.
- Scheduling.
- Memory allocation.
- Page faults.
- TLB operations.
- IPC.
- Filesystem.
- Block I/O.
- Networking.
- GPU submission.
- Graphics presentation.
- Audio.
- Input.
- Power consumption.
- Security overhead.

Regression thresholds MUST be workload-specific.

---

# 43. ADDITIONAL FORMAL VERIFICATION OBLIGATIONS

The existing verification framework remains authoritative.

This section adds properties for the new architectural regions.

## 43.1 Unified operation model

Lean 4 SHOULD specify:

- Operation identity.
- Capability requirements.
- Resource requirements.
- Lifetime transitions.
- Completion semantics.
- Revocation semantics.
- Recovery transitions.

Required properties:

- Unauthorized operations cannot reach protected execution.
- Resource reservation cannot exceed policy.
- Resource release occurs exactly once logically.
- Object destruction requires the absence of permitted references.
- Completion cannot revive stale authority.

## 43.2 Boot and update verification

Models MUST cover:

- Boot-stage authorization.
- Signature validation.
- Component identity.
- Version policy.
- Rollback protection.
- Update interruption.
- Update activation.
- Recovery authorization.
- Key rotation and revocation.

The model MUST distinguish signature validity from the correctness of the signed program.

## 43.3 Information-flow verification

Models SHOULD verify:

- Label propagation.
- Confidentiality restrictions.
- Integrity restrictions.
- Declassification authority.
- Unauthorized cross-domain flow rejection.
- Information-flow behavior through IPC.
- Information-flow behavior through persistent storage.

## 43.4 Memory and lifetime verification

Models MUST cover:

- Allocation.
- Mapping.
- Permission changes.
- COW.
- DMA pinning.
- TLB invalidation.
- Object destruction.
- Concurrent references.
- Memory reclamation.
- Generation reuse.

## 43.5 Asynchronous I/O verification

Models MUST cover:

- Submission.
- Authorization.
- Queue ownership.
- Completion.
- Cancellation.
- Late completion.
- Device reset.
- Object destruction.
- Buffer ownership transfer.

## 43.6 Secure recovery verification

Models SHOULD demonstrate that:

- A failed update cannot activate an unverified image.
- A stale system slot cannot bypass anti-rollback policy.
- A compromised application cannot authorize kernel replacement.
- Recovery cannot inherit unauthorized runtime capabilities.
- Old device and queue generations are invalidated following reset.

## 43.7 Evidence boundaries

Every verification result MUST be labeled as one of:

- Mathematical proof.
- Formal model result.
- Bounded model result.
- Static analysis result.
- Machine-code analysis result.
- Dynamic test result.
- Hardware measurement.
- Physical security experiment.

The system MUST NOT present these categories as interchangeable.

---

# 44. COMPONENT REGISTRY ADDITIONS

The following component identifiers are proposed.

| Component ID | Component |
|---|---|
| CIV-CORE-001 | Unified Execution, Authority, Resource, and Lifetime Model |
| CIV-TRUST-001 | Hardware Trust and Secure Boot |
| CIV-TRUST-002 | Firmware and Device Trust Manager |
| CIV-SEC-005 | Kernel Protection Domains and TCB Registry |
| CIV-SEC-006 | Information Flow and Data Provenance |
| CIV-SEC-007 | Application Sandboxing |
| CIV-MEM-003 | Unsafe-Code Assurance Registry |
| CIV-MEM-004 | Advanced Memory and TLB Management |
| CIV-CRYPTO-001 | Cryptographic Infrastructure and Key Management |
| CIV-UPDATE-001 | Secure Updates and Recovery |
| CIV-STORAGE-001 | Storage Integrity and Crash Consistency |
| CIV-IO-001 | Asynchronous I/O and Completion Framework |
| CIV-PERF-002 | Kernel Fast-Path Architecture |
| CIV-GPU-003 | GPU Scheduling and Resource Isolation |
| CIV-RTIF-002 | Adaptive Resource Management |
| CIV-PERF-003 | System-Wide Observability and Performance Attribution |

Each component MUST satisfy the existing CIV component-completeness rule.

A component is not complete merely because an implementation exists.

Its specification, ownership, interfaces, invariants, failure behavior, complexity analysis, tests, and verification evidence MUST be documented.

---

# 45. IMPLEMENTATION DEPENDENCIES AND PHASING

The following sequence is a planning baseline.

Parallel development is permitted when dependencies and interfaces are stable.

## Phase F: Platform trust and threat boundaries

- Define the TCB.
- Define secure boot policy.
- Define measured boot.
- Define firmware trust profiles.
- Define device identity.
- Define privileged component trust classifications.
- Define secure recovery architecture.

**Exit condition:** The platform trust chain, residual trust assumptions, and privileged execution boundaries are documented and testable.

## Phase G: Unified authority and isolation

- Define unified operation contracts.
- Extend capability semantics to new object classes.
- Define information-flow labels.
- Define application security manifests.
- Implement the initial application sandbox.
- Define kernel protection profiles.
- Extend the security audit model.

**Exit condition:** Unauthorized resource and information access are rejected under the implemented policy and the relevant security properties have model-based evidence.

## Phase H: Memory and asynchronous execution

- Implement the unsafe-code registry.
- Extend allocator locality.
- Implement TLB optimization.
- Implement safe asynchronous operation lifetimes.
- Implement submission and completion queues.
- Integrate DMA and IOMMU ownership.
- Add cancellation and reset handling.

**Exit condition:** Memory lifetime, completion, cancellation, and revocation tests pass. Required invariants are verified for the implemented subset.

## Phase I: Storage and update integrity

- Define filesystem crash-consistency semantics.
- Implement authenticated update metadata.
- Implement staged installation.
- Implement atomic activation.
- Implement rollback protection.
- Implement the recovery environment.
- Add integrity verification and corruption reporting.

**Exit condition:** Power-loss, interrupted-update, rollback, and recovery tests establish the documented behavior.

## Phase J: Performance engineering

- Implement fast-path instrumentation.
- Optimize syscall handling.
- Optimize memory allocation.
- Optimize TLB invalidation.
- Optimize asynchronous queues.
- Implement resource telemetry.
- Implement adaptive resource controls.
- Extend GPU scheduling and accounting.

**Exit condition:** Reproducible benchmarks demonstrate improvement without violating existing security or correctness contracts.

## Phase K: Full assurance and hardware qualification

- Complete formal models.
- Validate implementation refinement where feasible.
- Inspect critical machine code.
- Run adversarial testing.
- Run firmware and device fault testing.
- Test hardware isolation mechanisms.
- Test thermal and contention behavior.
- Establish release-specific evidence.

**Exit condition:** The release manifest accurately identifies the implementation, hardware profile, active security mechanisms, demonstrated guarantees, and residual limitations.

---

# 46. OPEN DESIGN DECISIONS

The following questions MUST remain open until supported by architecture analysis and implementation evidence.

| ID | Decision | Required evaluation |
|---|---|---|
| 016 | Exact boot trust root | Supported firmware and TPM profiles |
| 017 | Secure boot key hierarchy | Signing, rotation, revocation, recovery |
| 018 | Measured boot format | Measurement coverage and attestation |
| 019 | Driver isolation architecture | Hardware-enforced isolation and performance |
| 020 | Internal kernel protection | Supported CPU mechanisms and threat model |
| 021 | Information-flow representation | Label lattice, cost, and propagation |
| 022 | Taint tracking strategy | Static, dynamic, or hybrid |
| 023 | Unsafe-code evidence policy | Required evidence per unsafe category |
| 024 | Application manifest format | Identity, capabilities, versioning |
| 025 | Key-management backend | Hardware-backed and software-backed profiles |
| 026 | Secure update format | Metadata, signatures, activation |
| 027 | Rollback state storage | Monotonic state and recovery compatibility |
| 028 | Filesystem consistency model | Journaling, COW, transactional metadata |
| 029 | Data integrity mechanisms | Checksums, authentication, background checking |
| 030 | Registered I/O buffers | Pinning limits and revocation |
| 031 | Completion queue architecture | SPSC, MPSC, or specialized alternatives |
| 032 | TLB invalidation architecture | Per-CPU, batched, generation-based |
| 033 | Memory reclaim policy | NUMA, pressure, pinned memory |
| 034 | Capability-validation caching | Generation and policy invalidation |
| 035 | GPU preemption policy | Hardware-specific capabilities |
| 036 | GPU resource accounting | Fairness and execution measurement |
| 037 | Adaptive control algorithms | Stability, overhead, safety |
| 038 | Telemetry architecture | Per-CPU buffering and persistence |
| 039 | Performance attribution | Clock and tracing precision |
| 040 | Release assurance format | Source, compiler, binary, hardware evidence |

An open decision MUST have an owner, decision criteria, dependencies, and a recorded resolution.

A proposed implementation MUST NOT be described as a universal requirement while its architectural decision remains open.

---

# 47. SYSTEM-WIDE ACCEPTANCE REQUIREMENTS

A CIV release claiming support for this expansion MUST demonstrate:

1. Verified boot policy for the supported platform profile.
2. Documented measured-boot coverage where supported.
3. Documented firmware and device trust assumptions.
4. A current TCB registry.
5. Accurate classification of kernel and driver isolation boundaries.
6. An operational capability-based application sandbox.
7. Information-flow enforcement for the supported information classes.
8. An unsafe-code inventory with documented safety contracts.
9. Defined cryptographic key lifecycle.
10. Authenticated and recoverable system updates.
11. Defined anti-rollback semantics.
12. A verified recovery environment.
13. Filesystem crash-consistency evidence.
14. DMA-safe asynchronous I/O lifetimes.
15. Correct TLB invalidation and memory reclamation.
16. Reproducible syscall and kernel fast-path benchmarks.
17. GPU queue and resource isolation.
18. Resource accounting across CPU, memory, storage, and GPU.
19. System-wide performance attribution.
20. Explicit reporting of unsupported hardware features.
21. Regression tests for every resolved security-critical design decision.
22. Release evidence bound to the exact source revision, compiler, binary, configuration, and hardware profile.

A release MAY implement only a subset.

The release MUST explicitly identify which capabilities are implemented, which are unavailable, and which remain experimental.

---

# 48. FINAL ARCHITECTURAL REQUIREMENT

CIV SHALL be designed around the principle that performance, security, correctness, resource ownership, and recovery are mutually dependent properties.

No subsystem SHOULD be optimized in isolation when its behavior affects another subsystem's guarantees.

In particular:

- Scheduling MUST understand execution budgets and resource interference.
- Memory management MUST understand authority and asynchronous ownership.
- DMA MUST understand device identity and memory lifetime.
- GPU scheduling MUST understand security domains and resource accounting.
- Storage MUST understand crash consistency and authenticated updates.
- Networking MUST understand application authority and bounded resource consumption.
- Information-flow control MUST understand IPC, storage, and device transfers.
- Cryptography MUST understand key ownership and lifecycle.
- Recovery MUST understand object generations, revocation, and trust state.
- Formal verification MUST connect specifications to the implementation and its assumptions.
- Performance engineering MUST preserve all required security and correctness invariants.

The unified architecture MUST preserve specialized subsystem ownership while ensuring that their contracts compose correctly.

**CIV's central engineering objective is to achieve high useful-work throughput, low end-to-end latency, predictable scheduling, strong isolation, verifiable authority, controlled failure, and recoverability without relying on undocumented assumptions or bypassing mandatory security boundaries.**
