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

# END OF EXPANSION

**Proposed document integration:** CIV-MASTER-001 Revision 1.2  
**Status:** Architecture expanded; component-level specifications, implementation, hardware qualification, proofs, and measurements remain to be completed.
