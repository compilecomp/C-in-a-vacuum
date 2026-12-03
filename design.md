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

# CIV-MASTER-001
# SYSTEM LIFECYCLE, NETWORKING, POWER, USER-SPACE, BUILD INTEGRITY, AND COMPOSITIONAL ASSURANCE EXPANSION

**Proposed revision:** 1.4  
**Document status:** Architectural expansion; implementation mapping, detailed specifications, verification, and hardware qualification remain required.  
**Architecture:** Existing x86-64 monolithic kernel; Rust primary implementation; x86-64 assembly only for narrowly defined low-level paths.  
**Scheduling:** Global EDF for the Deadline class; hierarchical EEVDF for the Fair class; Idle when neither can execute.  
**Graphics:** Existing Vulkan architecture.  
**Formal foundation:** Existing Lean 4, TLA+, SMT, SAT, TQBF, structural modeling, machine-code analysis, dynamic testing, and hardware testing strategy.

---

## 49. EXPANSION SCOPE, COMPATIBILITY, AND IMPLEMENTATION PRESERVATION

### 49.1 Purpose

This expansion completes several system-level areas that are not yet specified to the same depth as CIV's scheduling, memory, authority, DMA, GPU, storage-integrity, and verification architecture.

It introduces requirements for:

- Whole-system lifecycle and state transitions.
- Service supervision and restart semantics.
- Failure escalation and containment.
- A complete general-purpose network architecture.
- Power, thermal, suspend, and resume behavior.
- User-space platform and ABI governance.
- Trusted build and software supply-chain integrity.
- Runtime exploit-resistance policy.
- Operating profiles and policy composition.
- Cross-subsystem correctness and integration assurance.

This expansion extends CIV-MASTER-001 §§1-48. It MUST NOT silently replace or weaken existing architectural decisions.

### 49.2 Preservation of existing implementation

CIV has an existing implementation and substantial engineering investment. This expansion is additive and MUST be integrated against the implementation rather than treated as a demand to restart development.

The following rules are mandatory:

1. Existing working implementations MUST be inventoried before replacement or redesign is proposed.
2. A new requirement MUST identify whether it is already implemented, partially implemented, planned, unverified, deferred, or unsupported.
3. A requirement that can be satisfied by the current implementation MUST NOT require a rewrite merely to adopt a different internal structure.
4. Existing subsystem ownership MUST be preserved unless a documented architectural decision changes it.
5. Existing G-EDF and hierarchical EEVDF decisions remain authoritative. This expansion does not introduce another scheduler or scheduling-class hierarchy.
6. Existing capability, memory, DMA/IOMMU, asynchronous-I/O, storage, GPU, and verification interfaces MUST be reused or extended where suitable.
7. Any incompatible interface change MUST include a migration plan, compatibility boundary, and regression criteria.
8. New proof obligations MUST be prioritized by security impact, failure severity, concurrency risk, and affected implementation surface. They MUST NOT imply that every existing component must be rewritten before useful work can continue.
9. A specification discrepancy MUST first be resolved by comparing the current implementation, existing requirements, and intended guarantees. The document MUST NOT assume that undocumented implementation behavior is necessarily absent.
10. Existing implementation evidence MAY satisfy a new requirement when its scope, assumptions, and test results are documented and current.

### 49.3 Implementation status vocabulary

Every component and requirement MUST use one of the following statuses:

| Status | Meaning |
|---|---|
| Implemented | The required behavior exists in the current implementation. |
| Implemented - unverified | The behavior exists, but required evidence is incomplete. |
| Partially implemented | Only a documented subset exists. |
| Designed | The architecture is specified, but implementation is not complete. |
| Planned | Implementation is accepted for a future phase. |
| Deferred | Deliberately postponed with an owner and reason. |
| Unsupported | Not provided by the current release or hardware profile. |
| Retired | Replaced through an approved migration or deprecation decision. |

A status MUST identify the implementation revision and evidence reference where applicable. "Implemented" MUST NOT be inferred merely from a component directory, interface declaration, or passing compilation.

### 49.4 Scope boundary

This expansion does not prescribe a replacement filesystem, network stack implementation, service-manager programming language, or new kernel architecture. It specifies required behavior, contracts, ownership, invariants, and decision criteria. Concrete algorithms remain subject to the existing CIV component-completeness and performance-evidence rules.

---

# 50. WHOLE-SYSTEM LIFECYCLE AND STATE MANAGEMENT

**Component:** `CIV-LIFE-001`  
**Priority:** Critical  
**Dependencies:** Boot chain, platform discovery, process manager, device manager, service supervisor, memory manager, scheduler, storage, DMA/IOMMU, cryptography, update and recovery infrastructure.

## 50.1 Purpose

CIV SHALL define the lifecycle of the operating system as a coordinated set of explicit state machines.

The lifecycle architecture MUST cover more than initial boot. It MUST define initialization, operational transitions, service and device changes, shutdown, suspend, resume, hibernation, recovery, and fatal failure.

The lifecycle coordinator provides state-transition contracts and dependency ordering. It MUST NOT become a centralized execution manager or a high-frequency path for ordinary system operations. Subsystems retain ownership of their own objects and state.

## 50.2 System states

The system lifecycle model MUST include at least:

- `POWERED_OFF`
- `FIRMWARE_HANDOFF`
- `BOOT_VERIFICATION`
- `KERNEL_INITIALIZATION`
- `PLATFORM_DISCOVERY`
- `DEVICE_INITIALIZATION`
- `CORE_SERVICES_INITIALIZATION`
- `SYSTEM_READY`
- `QUIESCING`
- `SUSPENDING`
- `SUSPENDED`
- `RESUMING`
- `POST_RESUME_VALIDATION`
- `DEGRADED`
- `RECOVERY`
- `SHUTTING_DOWN`
- `HALTED`
- `FATAL_FAILURE`

Implementations MAY represent some states as substates or milestones, provided the externally relevant transition semantics remain explicit.

A state name MUST NOT imply that every optional device or service is operational. Readiness is profile- and dependency-specific.

## 50.3 Transition contracts

Every lifecycle transition MUST define:

- Source state and permitted destination states.
- Initiating authority or hardware event.
- Preconditions.
- Required subsystem participants.
- Resource and object ownership rules.
- Operations that must be quiesced.
- Operations allowed to continue.
- Timeout and cancellation behavior.
- Failure and rollback behavior.
- Generation changes and stale-reference invalidation.
- Audit and telemetry requirements.
- Formal model and acceptance tests.

A transition MUST NOT be considered complete until all required participants have acknowledged completion or the declared failure policy has been invoked.

A subsystem MUST NOT acknowledge quiescence while it still permits new work to enter the state being closed.

## 50.4 Boot dependency graph

System initialization MUST use a dependency graph rather than relying on incidental source-file order or a long sequence of undocumented initialization calls.

Each initialization node MUST identify:

- Component identity and version.
- Required predecessor components.
- Hardware and firmware prerequisites.
- Required memory and resource reservations.
- Required capabilities.
- Initialization timeout.
- Readiness condition.
- Rollback or cleanup procedure.
- Failure severity and recovery action.

The dependency graph MUST reject cycles before runtime initialization where they can be detected statically. Runtime-discovered dependencies MUST be validated before activation.

Independent initialization tasks MAY execute concurrently. Parallel initialization MUST preserve deterministic dependency, ownership, and failure semantics.

A component MUST NOT publish itself as ready before its externally visible invariants hold.

## 50.5 Readiness levels

CIV SHOULD distinguish at least:

- **Kernel ready:** core exception, memory, scheduling, and authority mechanisms are operational.
- **Platform ready:** required platform services and mandatory devices are validated.
- **System ready:** required core services and policy managers are operational.
- **Session ready:** the requested user session and its required facilities are operational.
- **Profile ready:** the active operating profile's mandatory guarantees have been admitted and verified as available.

A release MUST define which readiness level is required for normal use and recovery access.

A missing optional device MUST NOT automatically prevent boot. A missing dependency required by the active security or operational profile MUST prevent that profile from being reported as ready.

## 50.6 Shutdown protocol

Shutdown MUST be an ordered protocol, not an immediate process termination followed by device power-off.

The reference protocol is:

1. Authorize shutdown and record the requested mode.
2. Stop accepting new user sessions and new work that cannot complete safely.
3. Notify services and applications according to their shutdown contracts.
4. Stop new I/O submissions for objects being drained.
5. Drain, cancel, or safely contain outstanding asynchronous operations.
6. Preserve DMA and GPU buffer lifetimes until device ownership has ended.
7. Revoke session and service capabilities according to the defined order.
8. Commit or explicitly report outstanding storage transactions.
9. Stop services in reverse dependency order.
10. Quiesce devices and interrupt sources.
11. Complete required persistence and platform handoff operations.
12. Enter the selected final power state.

The protocol MUST define bounded waits and failure policy. A non-responsive service MUST NOT be allowed to block shutdown forever. Forced termination MUST NOT be mistaken for successful cancellation of a device operation.

The system MUST distinguish ordinary shutdown, restart, emergency shutdown, and power-failure behavior.

## 50.7 Fatal failure and recovery entry

CIV MUST define which failures permit local recovery and which require system-wide recovery or restart.

The system MUST preserve enough trusted state to identify the failure where feasible, without allowing diagnostic collection to worsen memory corruption or violate security boundaries.

A fatal path MUST avoid depending on services, allocators, locks, or devices that may be implicated in the failure.

Crash records MUST identify their completeness and integrity status. A partial crash record MUST NOT be presented as a complete forensic record.

## 50.8 Required lifecycle invariants

- `LIFE-001`: A transition is authorized by the applicable system policy.
- `LIFE-002`: A subsystem cannot report quiescence while it can still admit new affected operations.
- `LIFE-003`: Dependencies are initialized before dependent services become ready.
- `LIFE-004`: A failed initialization follows its declared rollback or containment path.
- `LIFE-005`: Shutdown does not release an object while a permitted asynchronous reference remains active.
- `LIFE-006`: A completed transition has a single, unambiguous resulting state.
- `LIFE-007`: A stale generation from a prior lifecycle epoch cannot authorize a new operation.
- `LIFE-008`: Recovery does not restore authority that was revoked before the failure.
- `LIFE-009`: Optional-component failure does not silently invalidate mandatory guarantees of the active profile.
- `LIFE-010`: A lifecycle timeout produces a documented failure or degradation result, not an indefinite hidden wait.

---

# 51. SERVICE SUPERVISION, PROCESS LIFECYCLE, AND FAILURE CONTAINMENT

**Components:** `CIV-SVC-001` Service Supervisor; `CIV-FAULT-001` Failure Containment Coordinator.  
**Priority:** Critical  
**Dependencies:** Process manager, capability authority, lifecycle coordinator, resource accounting, IPC, asynchronous I/O, driver manager, audit subsystem.

## 51.1 Purpose and ownership

CIV SHALL provide service supervision for user-space system services and any other process class explicitly enrolled in supervision.

The supervisor owns service policy, dependency orchestration, restart decisions, and health state. The process manager remains authoritative for process and thread creation and destruction. The capability manager remains authoritative for capability issuance and revocation. The scheduler remains authoritative for CPU dispatch.

The supervisor MUST NOT duplicate those subsystem responsibilities.

Kernel subsystems and in-kernel drivers MUST NOT be described as safely restartable merely because a user-space service supervisor exists. Restartability requires an enforceable isolation boundary and a defined resource-recovery protocol.

## 51.2 Service manifest

A supervised service MUST have an authenticated manifest containing:

- Stable service identity.
- Executable identity and version.
- Signing identity and trust classification.
- Startup dependencies.
- Required and optional capabilities.
- Resource limits and scheduling policy.
- IPC endpoints and protocol versions.
- Device or object dependencies.
- Readiness condition.
- Health and progress contract.
- Restart policy and restart limit.
- State persistence or checkpoint policy.
- Shutdown and cancellation behavior.
- Failure escalation policy.
- Audit requirements.

A service MUST receive only the capabilities required for its declared role. Parent-child process inheritance MUST NOT silently expand service authority.

## 51.3 Service state machine

The service state machine MUST include equivalent states to:

`REGISTERED -> VERIFIED -> STARTING -> READY -> STOPPING -> STOPPED`

Failure branches MUST include:

`STARTING/READY -> DEGRADED -> RESTARTING -> STARTING`

and, when recovery is unsafe or repeatedly unsuccessful:

`FAILED -> QUARANTINED`

The implementation MUST define the exact conditions for every transition.

A readiness check MUST verify service behavior, not merely that the process exists or has emitted a startup message.

## 51.4 Restart semantics

Before restarting a service, CIV MUST:

1. Prevent new operations from entering the failed service instance.
2. Mark the instance generation as retiring.
3. Revoke capabilities that must not survive instance failure.
4. Cancel or reconcile outstanding IPC and asynchronous operations.
5. Invalidate stale endpoints and handles.
6. Preserve or discard service state according to the declared consistency contract.
7. Confirm that device and memory ownership is released or safely contained.
8. Create a new service generation.
9. Issue a new, minimal capability set.
10. Publish the new endpoints only after readiness succeeds.

The restart protocol MUST prevent a late completion from an old service generation from being accepted as a completion by the new instance.

A restart MUST NOT duplicate a non-idempotent external operation whose completion is unknown. Such operations require transaction identifiers, idempotency semantics, reconciliation, or an explicit uncertain-outcome result.

## 51.5 Restart policy

Restart behavior MUST be service-specific and bounded. Supported policy dimensions SHOULD include:

- Never restart automatically.
- Restart once after a known transient failure.
- Bounded retry count.
- Exponential or otherwise bounded backoff.
- Restart-rate limiting.
- Dependency-aware restart.
- Manual or administrator-authorized restart.
- Quarantine after repeated failure.

A restart loop MUST NOT exhaust CPU, memory, logs, entropy, device queues, or persistent storage.

Critical services SHOULD have explicit degraded-mode behavior when safe. A service MUST NOT claim degraded operation if its required invariants no longer hold.

## 51.6 Health and watchdog contracts

A watchdog MUST evaluate a declared progress condition, not merely the presence or absence of a periodic heartbeat.

Health contracts SHOULD include:

- Maximum expected response interval.
- Progress counter or completed-work evidence.
- Queue-stall thresholds.
- Dependency availability.
- Resource exhaustion state.
- Recovery action.

False-positive recovery can be as damaging as missed recovery. Watchdog thresholds MUST account for scheduling, hardware, and power-state assumptions. A watchdog MUST NOT repeatedly restart a healthy service that is temporarily blocked by a known dependency failure.

## 51.7 Failure containment levels

CIV SHALL define a failure-escalation model:

| Level | Scope | Example response |
|---|---|---|
| F0 | Operation | Reject, retry, or return a defined error |
| F1 | Thread/task | Cancel or terminate the affected execution context |
| F2 | Process/service | Revoke instance capabilities and restart or quarantine |
| F3 | Device | Quiesce, reset, or quarantine the device; invalidate generations |
| F4 | Isolated subsystem | Restart only when a real isolation and state-recovery boundary exists |
| F5 | Kernel | Enter emergency handling, crash capture, or controlled reboot |
| F6 | Platform | Enter firmware or hardware recovery where independently supported |

The lowest safe containment level SHOULD be selected. CIV MUST NOT attempt local recovery when the failure may have corrupted shared state outside the containment boundary.

## 51.8 Driver and kernel failure constraints

This section extends §30; it does not replace the driver trust profiles defined there.

An isolated driver host MAY be restarted only after:

- Its execution has been stopped or fenced.
- Interrupt delivery has been contained.
- DMA access has been revoked and invalidation completion established.
- Outstanding device operations have completed or the device has been reset/quarantined.
- Old object generations have been invalidated.
- Device state has been reinitialized and validated.

A driver executing with unrestricted kernel privilege MUST be treated as part of the kernel trusted computing base. If it may have corrupted kernel memory, a clean driver restart MUST NOT be claimed without a mechanism that establishes the integrity of affected state.

## 51.9 Required invariants

- `SVC-001`: A service starts only from an authorized executable and manifest.
- `SVC-002`: Service capabilities are restricted to the declared authority set.
- `SVC-003`: A retired service generation cannot authorize new operations.
- `SVC-004`: Late completions cannot be misattributed to a replacement service instance.
- `SVC-005`: Restart does not duplicate an operation with an uncertain external outcome.
- `SVC-006`: Restart attempts and resource consumption are bounded.
- `SVC-007`: A service is published as ready only after readiness conditions pass.
- `FAULT-001`: Recovery is attempted only within an established containment boundary.
- `FAULT-002`: An isolated driver restart cannot occur before DMA and interrupt containment.
- `FAULT-003`: Failure escalation does not convert an unknown state into a false success state.

---

# 52. COMPLETE NETWORK ARCHITECTURE

**Components:** `CIV-NET-001` Network Core; `CIV-NET-002` Protocol Stack; `CIV-NET-003` Network Authority and Policy; `CIV-NET-004` Traffic and Queue Management; `CIV-NET-005` Network Configuration and Diagnostics.  
**Priority:** High  
**Dependencies:** Device manager, DMA/IOMMU, asynchronous I/O, capability authority, information-flow control, scheduler, cryptography, service supervisor, resource accounting.

## 52.1 Purpose and scope

CIV SHALL provide a complete network architecture for wired, wireless, local, and virtual network interfaces.

The existing Wi-Fi and Bluetooth architecture remains authoritative for radio control, wireless device management, Bluetooth transports and profiles, and coexistence. This section specifies the general network layer above and alongside those subsystems.

The network architecture MUST support a layered design with explicit ownership boundaries between device drivers, link processing, network protocols, transport protocols, endpoint APIs, policy, and applications.

## 52.2 Required protocol domains

The supported protocol profiles MUST explicitly state versions and feature coverage. The initial architecture SHOULD define support for:

- Ethernet link operation.
- IPv4 and IPv6.
- Address resolution and neighbor discovery.
- ICMP and ICMPv6 behavior appropriate to the supported network profile.
- UDP.
- TCP.
- DHCPv4 and DHCPv6 where applicable.
- IPv6 stateless address autoconfiguration where applicable.
- DNS resolution.
- Static and dynamic routing.
- Multicast behavior where supported.
- Loopback interfaces.
- Virtual interfaces and tunnels.
- Firewall and packet-filter integration.

Protocol support MUST be versioned. A component MUST NOT claim complete protocol support merely because it can parse a basic packet or establish a simple connection.

## 52.3 Protocol layering and ownership

The reference architecture is:

```text
Applications and System Services
              |
      Capability-Scoped Endpoints
              |
      Socket / Transport Interface
              |
       TCP / UDP / Other Approved
              |
          IPv4 / IPv6
              |
       Routing and Policy
              |
       Link-Layer Processing
              |
       NIC / Wi-Fi / Virtual Device
              |
        DMA / IOMMU / Hardware
```

Each layer MUST define:

- Accepted input and output formats.
- Ownership transfer.
- Buffer lifetime.
- Validation and parsing rules.
- Error propagation.
- Queue and memory limits.
- Scheduling class and execution budget.
- Security and information-flow behavior.
- Statistics and diagnostic events.

The network stack MUST NOT bypass the asynchronous-I/O and DMA ownership rules.

## 52.4 Endpoint authority

Network endpoints MUST be represented by capability-controlled objects or an equivalent formally specified authority mechanism.

Endpoint capabilities MUST support appropriate scope, including:

- Protocol family.
- Transport protocol.
- Local and remote address constraints.
- Port constraints.
- Interface constraints.
- Bind, listen, connect, send, receive, and configuration operations.
- Inheritance and transfer policy.
- Revocation and object-generation semantics.

Possession of a general network capability MUST NOT automatically grant unrestricted network configuration, packet capture, interface administration, or raw-packet access.

Raw packet and privileged networking operations MUST require separate authority.

## 52.5 Network isolation and policy

CIV SHOULD support network namespaces or equivalent isolated network views.

The policy system MUST define:

- Per-process and per-service network access.
- Inbound and outbound policy.
- Interface and namespace scope.
- Address and protocol restrictions.
- Connection ownership.
- Packet-filter attachment and removal.
- Policy update atomicity.
- Existing-connection behavior after revocation.
- Logging and audit rules.

A policy update MUST have a defined linearization or activation point. A partially installed policy MUST NOT expose an undocumented permissive interval.

Network packet contents and protocol metadata MUST be treated as untrusted input. Parsers MUST enforce length, bounds, integer-overflow, nesting, fragmentation, and resource-consumption limits appropriate to each protocol.

## 52.6 Queueing, QoS, and CPU scheduling

Network processing MUST integrate with RTIF without pretending that CPU scheduling controls remote network timing.

The architecture MUST distinguish:

- CPU execution budget.
- NIC queue capacity.
- Link bandwidth.
- Queueing delay.
- Radio airtime.
- Remote endpoint behavior.

CIV SHOULD support multiqueue NICs, receive-side scaling, transmit queue selection, hardware timestamping, and checksum/segmentation offloads where supported and validated.

Traffic classification MUST NOT grant an application hard real-time status merely because it marks a packet as high priority.

Queue management MUST specify:

- Per-domain and per-interface capacity.
- Backpressure.
- Drop policy.
- Fairness policy.
- Priority policy.
- Burst limits.
- Congestion response.
- Resource accounting.
- Behavior under queue exhaustion.

One application MUST NOT exhaust shared receive buffers, transmit descriptors, connection tables, or control-plane resources needed by other domains.

## 52.7 Congestion, routing, and configuration

The network architecture MUST define the responsibilities and policy boundaries for:

- Congestion control.
- Route selection and route updates.
- Interface selection.
- Address assignment.
- DNS configuration and resolver policy.
- Link-state changes.
- Roaming and reconnection.
- MTU and path-MTU behavior.
- Firewall state.
- Multicast membership.
- VPN and tunnel interfaces, where supported.

External network state MUST NOT be represented as a guaranteed local execution deadline.

Configuration changes MUST be transactional where partial application could leave the network in an unsafe or incoherent state.

## 52.8 Cryptographic integration

The network stack MUST use the existing cryptographic infrastructure for approved secure-channel services.

Key ownership, session lifetime, certificate validation policy, algorithm policy, and revocation MUST remain explicit. A transport API MUST NOT silently imply that an application connection is authenticated or confidential unless the relevant security protocol completed successfully and the result is exposed to the application.

## 52.9 Required invariants

- `NET-001`: Every endpoint operation has the required authority.
- `NET-002`: Raw packet access is separately authorized.
- `NET-003`: A revoked endpoint cannot authorize a new operation.
- `NET-004`: Network buffers remain valid for every permitted asynchronous reference.
- `NET-005`: Packet parsing cannot access memory outside the validated input range.
- `NET-006`: Queue and connection resources remain within enforced limits.
- `NET-007`: Policy activation has an unambiguous effective point.
- `NET-008`: Per-domain accounting attributes network resource use to the correct owner.
- `NET-009`: Network processing is bounded or deferred according to its declared execution contract.
- `NET-010`: Hardware offloads preserve the authorized observable semantics of the reference path.

---

# 53. POWER, THERMAL, AND SUSPEND/RESUME ARCHITECTURE

**Components:** `CIV-PWR-001` Power Manager; `CIV-PWR-002` Thermal and Performance Policy; `CIV-PWR-003` Suspend, Resume, and Hibernation Coordinator.  
**Priority:** High  
**Dependencies:** ACPI/platform discovery, scheduler, CPU topology, memory manager, device manager, storage, lifecycle coordinator, DMA/IOMMU, GPU, audio, wireless, cryptography.

## 53.1 Purpose

CIV SHALL manage platform power and thermal behavior while preserving declared scheduling, security, device-ownership, and data-integrity guarantees.

Power management MUST be treated as a cross-subsystem policy, not as an independent CPU-frequency utility.

## 53.2 Power-state model

CIV MUST define supported power states for each qualified hardware profile, including where applicable:

- Active execution.
- Idle state.
- CPU performance and efficiency states.
- Device active and low-power states.
- System suspend.
- Hibernation.
- Resume and device reinitialization.
- Emergency thermal or power protection.

The implementation MUST distinguish platform-defined states from CIV policy abstractions. It MUST discover hardware support rather than assuming every platform implements identical ACPI or device power behavior.

## 53.3 Power policy inputs

The power manager SHOULD consider:

- Active operating profile.
- CPU workload and scheduler contracts.
- Deadline slack and admitted execution budgets.
- CPU frequency and capacity.
- Thermal sensors and thermal limits.
- GPU and device utilization.
- Battery state and external power.
- Memory and storage activity.
- Network and wireless activity.
- User/system power policy.
- Platform firmware constraints.

Sensor input MUST be validated and associated with source, freshness, units, and confidence. A failed or implausible sensor MUST NOT be interpreted as proof that the platform is cool or has available power headroom.

## 53.4 Scheduling integration

Power policy MUST NOT silently invalidate an admitted real-time contract.

Where execution capacity depends on frequency, core type, thermal state, or power limit, admission and runtime enforcement MUST use a compatible capacity model.

The system MUST define behavior when thermal throttling, power capping, or hardware degradation reduces available execution capacity below the admitted model.

Possible responses include:

- Rejecting new admissions.
- Recomputing admission under a supported model.
- Applying a declared degraded mode.
- Invoking workload-specific overrun policy.
- Reporting that a guarantee can no longer be maintained.

CIV MUST NOT continue reporting a hard guarantee after its assumptions are known to be false.

## 53.5 Thermal protection

Thermal management MUST define:

- Sensor discovery and validation.
- Thermal zones and trip points.
- Hardware-controlled versus OS-controlled throttling.
- Cooling-device policy where available.
- Emergency protection behavior.
- Hysteresis and anti-oscillation behavior.
- Sensor-failure behavior.
- Thermal event reporting.
- Interaction with CPU, GPU, and device power controls.

Hardware thermal protection MUST remain enabled where required for platform safety. CIV policy MUST NOT disable required hardware protection merely to improve benchmark results.

## 53.6 Suspend protocol

Suspend MUST use a coordinated quiescence protocol.

The reference sequence is:

1. Authorize the requested suspend state.
2. Stop admission of new work incompatible with suspend.
3. Notify applications and services according to their contracts.
4. Quiesce timers, interrupt sources, and device queues as required.
5. Stop or reconcile asynchronous I/O.
6. Ensure DMA operations are completed, safely terminated, or contained.
7. Retire or preserve GPU work according to the supported device contract.
8. Flush storage according to durability requirements.
9. Save required device and platform state.
10. Validate wake sources and resume prerequisites.
11. Enter the platform suspend state.

The system MUST define a timeout and rollback procedure for every participant that can block suspend.

An outstanding DMA operation MUST NOT be assumed complete merely because the CPU is entering a low-power state.

## 53.7 Resume protocol

Resume MUST be treated as a revalidation process, not merely the continuation of execution at the next instruction.

The system MUST:

- Revalidate platform and CPU state required by the architecture.
- Reinitialize devices whose state was lost.
- Reestablish interrupt routing.
- Revalidate IOMMU domains and mappings.
- Reconcile device and asynchronous-I/O generations.
- Revalidate GPU and display resources.
- Reestablish wireless and network state.
- Reconcile clocks and timer sources.
- Restore scheduling and power policy.
- Revalidate capabilities whose backing objects or generations changed.
- Report failed or unavailable devices.

A device MUST NOT be exposed as ready before its ownership, DMA, interrupt, and operational state have been reestablished.

## 53.8 Hibernation

Hibernation MUST define:

- Snapshot consistency point.
- Memory-image integrity.
- Confidentiality requirements for sensitive memory contents.
- Image authentication.
- Freshness and replay policy.
- Key handling.
- Storage failure behavior.
- Resume compatibility checks.
- Behavior after firmware, kernel, or security-policy updates.
- Recovery from an invalid or incompatible image.

Sensitive key material MUST NOT be persisted in plaintext merely because it was present in RAM. The hibernation threat model MUST identify secrets that must be excluded, sealed, rederived, or invalidated.

A hibernation image MUST NOT restore stale device authority, stale DMA mappings, or revoked capabilities.

## 53.9 Required invariants

- `PWR-001`: Power transitions preserve memory and object-lifetime invariants.
- `PWR-002`: Suspend cannot complete while an uncontained device can still access a buffer that is being reclaimed.
- `PWR-003`: Resume invalidates or revalidates device and queue generations as required.
- `PWR-004`: A missing or invalid sensor does not produce a false-safe thermal decision.
- `PWR-005`: Power policy does not silently falsify real-time admission assumptions.
- `PWR-006`: Hibernation does not restore revoked authority.
- `PWR-007`: Storage durability requirements are met before the system reports a successful suspend or hibernation transition.
- `PWR-008`: A failed resume results in explicit degradation or recovery, not false device readiness.

---

# 54. USER-SPACE PLATFORM, ABI GOVERNANCE, AND APPLICATION LIFECYCLE

**Components:** `CIV-USER-001` User-Space Runtime and Service Platform; `CIV-ABI-001` ABI and Compatibility Registry; `CIV-PKG-001` Application and Package Lifecycle.  
**Priority:** High  
**Dependencies:** Process manager, syscall layer, capability authority, IPC, memory manager, service supervisor, cryptography, storage, update manager, application sandbox.

## 54.1 Purpose

CIV SHALL define a stable and documented user-space platform above the kernel ABI.

The objective is to provide a coherent environment for system services, applications, runtime libraries, developer tools, and compatibility layers without allowing application convenience APIs to weaken kernel authorization.

## 54.2 Interface layers

CIV MUST distinguish at least:

1. Kernel syscall ABI.
2. Core object and IPC interfaces.
3. Runtime and standard-library interfaces.
4. System-service APIs.
5. Application-framework APIs.
6. Compatibility interfaces.
7. Developer and diagnostic interfaces.

Each layer MUST identify its stability promise, versioning policy, error semantics, ownership rules, and supported platform profiles.

A stable high-level API MUST NOT require applications to depend on undocumented kernel structures or internal object layouts.

## 54.3 ABI governance

The ABI registry MUST record:

- Interface identity and version.
- Calling convention and data layout.
- Register and stack rules where relevant.
- Structure size and alignment.
- Error and cancellation semantics.
- Capability requirements.
- Memory ownership and lifetime.
- Compatibility guarantees.
- Deprecation policy.
- Security review status.

Kernel-internal Rust types MUST NOT become a stable ABI merely because they are convenient to expose.

Incompatible changes MUST use explicit version negotiation or a documented transition mechanism. The kernel MUST reject malformed, ambiguous, or unsupported ABI requests safely.

## 54.4 Process and application model

The application model MUST define:

- Executable identity and format.
- Process creation and termination.
- Thread creation and synchronization interfaces.
- Address-space construction.
- Dynamic linking policy, if supported.
- Environment and argument passing.
- Standard input/output and handle inheritance.
- Signals or equivalent asynchronous process notifications.
- Child-process policy.
- Sandboxing and capability acquisition.
- Resource limits.
- Crash reporting.
- Application updates and removal.

Specific executable formats and compatibility targets MUST be recorded as explicit design decisions. Support for a format MUST include validation, loader security, relocation policy, and failure semantics.

## 54.5 Runtime and standard services

The platform SHOULD provide coherent runtime facilities for:

- Memory allocation.
- Threading and synchronization.
- Timers and clocks.
- File and directory access.
- IPC and event delivery.
- Asynchronous I/O.
- Networking.
- Cryptographic service access.
- Device and media discovery.
- Logging and diagnostics.
- Localization and text handling.

A runtime MUST NOT promise stronger blocking, cancellation, timing, or synchronization semantics than the underlying kernel or service actually provides.

## 54.6 Package and application lifecycle

The package system MUST define:

- Authenticated package metadata.
- Publisher identity.
- Package identity and version.
- Dependency and conflict resolution.
- Installation permissions.
- Capability manifest.
- File ownership and replacement rules.
- Atomic activation or recoverable installation.
- Upgrade and downgrade policy.
- Uninstallation and residual-data policy.
- Signature and revocation handling.
- Recovery from interrupted operations.

Package installation MUST NOT execute arbitrary privileged installer logic without a separately specified authority and isolation model.

An update MUST NOT silently broaden an application's capabilities. Newly requested authority requires policy evaluation and, where appropriate, renewed user or administrator approval.

Application removal MUST define what happens to running instances, open handles, persistent data, scheduled tasks, and delegated capabilities.

## 54.7 Compatibility strategy

CIV SHOULD provide compatibility layers where they materially improve software availability. Compatibility MUST be implemented at a documented boundary and MUST NOT be confused with the native ABI.

The compatibility registry MUST distinguish:

- Fully supported behavior.
- Supported subset.
- Emulated behavior.
- Known semantic differences.
- Unsupported behavior.
- Security-sensitive behavior requiring additional policy.

A compatibility layer MUST NOT bypass application sandboxing or capability enforcement. Unsupported behavior MUST fail predictably rather than silently producing a different security or data-integrity result.

## 54.8 Developer platform

CIV SHOULD provide a stable developer platform containing:

- SDK and headers.
- Compiler and linker integration.
- Debugging interfaces.
- Profiling and tracing interfaces.
- Crash-symbol and diagnostic support.
- API documentation.
- ABI compatibility testing.
- Package and signing tools.
- Application sandbox testing.
- Virtualized or emulated test profiles where available.

Developer diagnostics MUST be capability-scoped. Debug privileges MUST NOT be granted to production applications by default.

## 54.9 Required invariants

- `USER-001`: User-space APIs cannot grant authority beyond the kernel's capability and policy model.
- `USER-002`: ABI changes follow the declared version and compatibility policy.
- `USER-003`: Malformed executable and package metadata cannot cause unchecked privileged memory access.
- `USER-004`: Application updates cannot silently expand granted authority.
- `USER-005`: Package installation and activation are recoverable after interruption.
- `USER-006`: Application removal has defined behavior for active processes and persistent objects.
- `USER-007`: Compatibility layers preserve mandatory security boundaries.

---

# 55. TRUSTED BUILD, TOOLCHAIN, AND SOFTWARE SUPPLY-CHAIN ASSURANCE

**Component:** `CIV-BUILD-001`  
**Priority:** Critical  
**Dependencies:** Source control, compiler and linker toolchain, dependency management, cryptography, secure boot, update infrastructure, release assurance registry.

## 55.1 Purpose

CIV SHALL treat the build and release pipeline as part of its trusted computing base and security architecture.

A runtime security guarantee is insufficient if untrusted source, dependencies, build scripts, compilers, or release artifacts can silently alter the delivered system.

## 55.2 Build provenance

Every release artifact MUST be traceable to:

- Source repository and exact revision.
- Source-tree state and dirty/untracked-file status.
- Dependency identities and versions.
- Compiler, linker, assembler, and relevant tool versions.
- Build configuration and target profile.
- Build environment identity.
- Build scripts and generated inputs.
- Artifact hashes.
- Signing identity and signature.
- Verification and test evidence.

The provenance record MUST distinguish source identity from binary identity.

## 55.3 Reproducible builds

CIV SHOULD provide reproducible builds for the kernel, boot components, privileged services, and release images where technically feasible.

A reproducibility claim MUST identify:

- The artifact covered.
- The build environment constraints.
- The number and independence of builds compared.
- Expected deterministic inputs.
- Any known nondeterministic fields.
- The comparison method and result.

A build MUST NOT be labeled reproducible merely because it was rebuilt once or because the source revision matches.

Where bit-for-bit reproducibility is not currently feasible, the release MUST document the nondeterministic inputs and provide an alternative artifact-verification procedure.

## 55.4 Dependency and source integrity

The build system MUST record direct and transitive dependencies.

Dependencies SHOULD be pinned and verified against authenticated source identities or immutable content hashes.

Build scripts, code generators, procedural macros, linker plugins, and other executable build inputs MUST be treated as code execution with supply-chain risk.

Dependency updates MUST have a review and test record. A package name or version string alone MUST NOT be treated as proof of source authenticity.

## 55.5 Build isolation

High-assurance build profiles SHOULD use isolated and reproducible build environments.

The build system SHOULD prevent one build job from modifying unrelated source, credentials, signing keys, or release artifacts.

Signing keys MUST be separated from ordinary compilation where practical. A compromised compilation process MUST NOT automatically gain unrestricted release-signing authority.

## 55.6 Compiler and toolchain trust

The toolchain registry MUST identify:

- Compiler and linker revisions.
- Target features and ABI configuration.
- Enabled optimization and hardening flags.
- Known compiler limitations affecting verified properties.
- Relevant machine-code inspection results.
- Toolchain update and rollback policy.

For selected critical components, CIV MAY use independent rebuilds, diverse compilation, or other techniques to reduce dependence on a single toolchain execution. Such techniques MUST state their actual threat model and MUST NOT be presented as eliminating all compiler trust.

## 55.7 Artifact signing and release authorization

Release artifacts MUST be signed under a defined authority hierarchy.

The release system MUST separate:

- Source approval.
- Build execution.
- Test and verification approval.
- Release signing.
- Deployment authorization.

A single compromised application or runtime-service identity MUST NOT gain authority to sign kernel or boot artifacts.

Revocation of a compromised build or signing identity MUST propagate to the relevant release and update policies.

## 55.8 Software bill of materials and vulnerability response

Each release SHOULD include a machine-readable software bill of materials identifying first-party and third-party components to the extent possible.

The component inventory SHOULD record license, origin, version, known vulnerabilities, and whether the component is privileged or included in the TCB.

The vulnerability-response process MUST define disclosure intake, triage, affected-release identification, patch verification, emergency release, revocation, and user notification.

## 55.9 Required invariants

- `BUILD-001`: Every released artifact has authenticated provenance.
- `BUILD-002`: Artifact identity is bound to the exact binary hash.
- `BUILD-003`: Release signing authority is separated from ordinary application and build execution authority.
- `BUILD-004`: Unapproved dependencies or toolchain inputs cannot silently enter a release.
- `BUILD-005`: Verification results identify the exact source, binary, compiler, configuration, and hardware profile they cover.
- `BUILD-006`: Revoked signing identities cannot authorize new releases under the active policy.
- `BUILD-007`: A reproducibility claim is supported by independent comparison evidence.

---

# 56. RUNTIME EXPLOIT RESISTANCE AND MEMORY-PROTECTION POLICY

**Component:** `CIV-HARDEN-001`  
**Priority:** Critical  
**Dependencies:** Memory manager, process manager, Rust unsafe-code registry, CPU feature discovery, kernel protection domains, secure boot, compiler and linker toolchain.

## 56.1 Purpose

This section complements §32, which addresses memory safety and unsafe-code assurance, and §§9-10, which address authority and microarchitectural security.

CIV SHALL define a hardware-profile-driven runtime hardening policy intended to make exploitation of memory-safety failures and control-flow corruption more difficult and more observable.

Mitigations MUST be treated as defense in depth. No individual mitigation proves that memory corruption or arbitrary code execution is impossible.

## 56.2 Memory permission policy

CIV MUST define and enforce write/execute separation for user and kernel memory.

The policy MUST account for:

- Writable and executable mapping permissions.
- Aliased mappings of the same physical memory.
- Kernel text and read-only data.
- Module and driver text, if modules are supported.
- User executable mappings.
- Shared-memory mappings.
- Device and firmware memory.
- JIT-generated code, if supported.
- Permission transitions and TLB invalidation.

A mapping MUST NOT become writable and executable through a secondary alias when the policy forbids that combination.

JIT operation MUST use an explicit, authorized write-to-execute transition or another documented mechanism. The transition MUST invalidate writable aliases as required and MUST have defined synchronization with executing threads.

## 56.3 Address-space randomization

CIV SHOULD support address-space randomization for user processes and the kernel where the platform and boot model permit it.

The design MUST specify:

- Randomized regions.
- Entropy source and initialization state.
- Alignment and layout constraints.
- Collision handling.
- Shared-library and executable interactions.
- Kernel mapping constraints.
- Fork or process-clone behavior.
- Information disclosure considerations.

CIV MUST NOT claim a fixed level of effective entropy without measuring and documenting the supported address-space layout and hardware profile.

Randomization MUST NOT substitute for memory safety, control-flow protection, or access control.

## 56.4 Control-flow and return protection

CIV SHOULD use supported hardware or compiler mechanisms for control-flow and return-address protection, including applicable x86-64 control-flow enforcement features.

The policy MUST define feature discovery, enablement, exception behavior, context-switch handling, signal/exception interaction, and fallback behavior.

A protection MUST NOT be reported active unless the relevant hardware, compiler output, and runtime configuration actually enforce it.

## 56.5 Kernel/user memory access boundaries

CIV MUST define protection against unintended access across privilege boundaries.

Where supported, the hardware-profile policy SHOULD consider supervisor execution and access prevention mechanisms, user/supervisor page permissions, privileged page-table isolation requirements, and safe user-memory access routines.

Every user-memory copy or access path MUST specify validation, fault behavior, and partial-copy semantics. Kernel code MUST NOT rely on a prior user-pointer check as a permanent guarantee that the mapping remains unchanged.

## 56.6 Allocator hardening

The memory allocator SHOULD support development and high-assurance options such as:

- Guard regions and guard pages.
- Freed-object poisoning.
- Quarantine for selected object classes.
- Allocation randomization where beneficial.
- Metadata integrity checks.
- Double-free and invalid-free detection.
- Zeroing of sensitive memory on release.
- Separation of selected sensitive allocation classes.
- Per-domain allocation accounting.

The production profile MAY select a lower-overhead subset based on measurements. The selected policy MUST be visible in the active hardware and operating profile.

## 56.7 Executable memory and dynamic code

Executable-memory creation and modification MUST be capability-controlled and policy-mediated.

The design MUST specify whether applications may use JIT compilation, runtime code generation, executable shared memory, or dynamically loaded modules.

Every supported mechanism MUST define:

- Who may request it.
- Memory permission transitions.
- Code provenance requirements where applicable.
- Thread synchronization.
- Cache coherency requirements.
- Debugging and audit behavior.
- Revocation and destruction semantics.

## 56.8 Mitigation profiles

CIV MUST expose the mitigations active for the current hardware and operating profile.

For each mitigation, the registry MUST record:

- Threat addressed.
- Hardware/compiler requirements.
- Activation state.
- Enforcement point.
- Performance cost.
- Verification method.
- Known bypasses and residual risk.
- Fallback behavior.

An unavailable required mitigation MUST cause profile rejection, explicit downgrade, or a documented risk acceptance. It MUST NOT silently report success.

## 56.9 Required invariants

- `HARDEN-001`: A forbidden writable-executable alias cannot be created.
- `HARDEN-002`: Executable-memory transitions follow the declared authorization and synchronization protocol.
- `HARDEN-003`: User pointers cannot be used as trusted kernel pointers without controlled access semantics.
- `HARDEN-004`: Mitigation status reflects actual hardware and runtime enforcement.
- `HARDEN-005`: Sensitive memory follows the declared zeroing or destruction policy.
- `HARDEN-006`: A mitigation claim identifies its threat model and residual risk.

---

# 57. OPERATING PROFILES AND POLICY COMPOSITION

**Component:** `CIV-PROFILE-001`  
**Priority:** High  
**Dependencies:** Scheduler, RTIF, power manager, capability authority, memory manager, network manager, GPU manager, security policy, telemetry, hardware discovery.

## 57.1 Purpose

CIV SHALL support explicit operating profiles that select coherent policy bundles for different classes of use.

Profiles MUST NOT create independent operating-system architectures. They select policies and supported guarantees over the same kernel and subsystem interfaces.

## 57.2 Initial profile families

The initial profile set SHOULD include:

| Profile | Intended policy emphasis |
|---|---|
| General-purpose | Balanced responsiveness, throughput, security, and compatibility |
| High-assurance | Conservative isolation, restricted authority, stronger auditing, and reduced attack surface |
| Low-latency | Admitted deadline workloads, CPU shielding, controlled interrupt placement, and measured interference |
| High-throughput | Parallel execution, NUMA locality, batching, and measured resource utilization |
| Mobile/energy-aware | Battery and thermal management, efficient idle states, and reliable suspend/resume |

A profile MAY be unavailable on a hardware platform that cannot satisfy its required controls.

## 57.3 Profile manifest

Each profile MUST define:

- Profile identity and version.
- Intended workload class.
- Required hardware features.
- Required and optional security mitigations.
- Scheduling and fairness policy parameters.
- CPU and memory placement policy.
- Device and GPU policy.
- Power and thermal policy.
- Network and storage policy.
- Audit and telemetry configuration.
- Resource quotas and admission policy.
- Unsupported guarantees.
- Transition rules.
- Acceptance tests.

A profile MUST be represented as a versioned, validated policy bundle. Independent subsystem settings MUST NOT be assembled into an apparently valid profile without cross-policy consistency checking.

## 57.4 Profile activation and transitions

Profile activation MUST be transactional or have an explicit staged transition model.

The transition MUST identify:

- Required authorization.
- Preconditions.
- Active reservations and deadlines.
- CPU affinity and shielding changes.
- Memory and device-policy changes.
- Security mitigation changes.
- Power-policy changes.
- In-flight operation behavior.
- Rollback behavior.

A profile transition MUST NOT silently reduce an active security guarantee or invalidate an admitted real-time contract.

Where a transition cannot preserve an active guarantee, CIV MUST reject it or require the affected workload to complete, cancel, or explicitly accept a documented downgrade before the transition.

## 57.5 Policy precedence

CIV MUST define a consistent precedence order among:

1. Hardware and architectural safety constraints.
2. Mandatory security policy.
3. Object and capability authority.
4. Admitted real-time contracts.
5. System profile policy.
6. Per-service and per-application policy.
7. Best-effort optimization preferences.

Lower-precedence policy MUST NOT override higher-precedence requirements.

A profile MUST NOT grant authority merely by changing performance policy.

## 57.6 Required invariants

- `PROFILE-001`: A profile is activated only when its mandatory hardware and policy requirements are satisfied.
- `PROFILE-002`: Profile transitions preserve or explicitly terminate affected reservations and operations.
- `PROFILE-003`: A performance profile cannot weaken mandatory security policy.
- `PROFILE-004`: An application cannot select a system-wide profile without the required authority.
- `PROFILE-005`: Reported profile state matches the policies actually enforced.
- `PROFILE-006`: Unsupported guarantees are visible to applications and administrators where relevant.

---

# 58. COMPOSITIONAL SYSTEM CORRECTNESS AND CROSS-SUBSYSTEM CONTRACTS

**Component:** `CIV-COMPOSE-001`  
**Priority:** Critical  
**Dependencies:** Unified operation model, all component registries, proof registry, lifecycle coordinator, resource accounting, capability authority.

## 58.1 Purpose

CIV SHALL establish compositional correctness across subsystem boundaries.

A collection of individually correct components is not sufficient if their interactions violate ownership, authority, progress, timing, data integrity, or recovery guarantees.

This section extends §27 and the existing system-wide proof obligations. It does not introduce a centralized runtime manager. It establishes a shared contract and verification layer for subsystem interactions.

## 58.2 Contract composition

Every cross-subsystem operation MUST identify:

- Initiating component.
- Participating components.
- Required preconditions from each participant.
- State and ownership transferred between participants.
- Authority checks and policy decisions.
- Resource reservations and accounting owner.
- Ordering and synchronization requirements.
- Completion and cancellation semantics.
- Failure propagation and containment behavior.
- Recovery and generation rules.
- Observable events and evidence references.

A participant MUST NOT assume another component has completed an operation unless the completion contract establishes that fact.

## 58.3 Cross-subsystem invariant registry

The initial registry MUST include at least:

**Memory, DMA, and asynchronous I/O**

- `COMP-001`: Memory cannot be reclaimed while CPU, device, GPU, or asynchronous-I/O references remain valid.
- `COMP-002`: DMA revocation is complete only after in-flight access is ended or the device is safely contained and required invalidations are complete.
- `COMP-003`: A late completion cannot revive a destroyed object or revoked capability.

**Capabilities and lifecycle**

- `COMP-004`: Service restart, device reset, process exit, and recovery invalidate the relevant stale object generations.
- `COMP-005`: Revocation prevents new operations while preserving explicitly defined semantics for already-started operations.
- `COMP-006`: Recovery cannot restore authority from an obsolete or compromised generation.

**Scheduling, resources, and power**

- `COMP-007`: Resource admission accounts for the actual CPU and hardware capacity assumptions of the active profile.
- `COMP-008`: Power and thermal transitions cannot silently invalidate admitted deadline assumptions.
- `COMP-009`: Fair-class service guarantees are evaluated against the declared Deadline-class supply envelope.
- `COMP-010`: Device and interrupt work remains within its declared bounded or budgeted execution model.

**Storage, update, and recovery**

- `COMP-011`: A durable completion is reported only after the specified persistence ordering has been satisfied.
- `COMP-012`: An interrupted update cannot expose an unverified partially activated system image.
- `COMP-013`: Recovery preserves the security epoch and anti-rollback policy, except through an explicitly authorized recovery procedure.

**Networking, information flow, and applications**

- `COMP-014`: Network traffic cannot bypass endpoint authority, namespace policy, or resource accounting.
- `COMP-015`: Information-flow labels and provenance remain governed through IPC, storage, networking, device transfers, and GPU transfers.
- `COMP-016`: Application restart or package update cannot silently expand authority.

**GPU, display, audio, and input**

- `COMP-017`: GPU commands cannot access resources after their authorized lifetime ends.
- `COMP-018`: Display ownership and protected-content policy remain valid across scanout and compositor transitions.
- `COMP-019`: Audio buffer ownership and clock-domain semantics remain valid across device reset and power transitions.
- `COMP-020`: Input focus and device revocation take effect according to a defined ordering rule.

**Build, verification, and release**

- `COMP-021`: Release evidence refers to the exact source, compiler, binary, configuration, and hardware profile.
- `COMP-022`: A change to a component invalidates only the proof and test evidence whose assumptions or dependency graph are affected, but every affected item MUST be identified and rerun or reapproved.

## 58.4 Cross-subsystem operation graph

CIV MUST maintain a machine-readable dependency graph for cross-subsystem contracts.

The graph SHOULD record:

- Component nodes.
- Requirement nodes.
- Contract edges.
- State-machine transitions.
- Shared invariants.
- Proof artifacts.
- Test cases.
- Performance benchmarks.
- Hardware assumptions.

The graph MUST support impact analysis. A change to DMA reclamation, for example, must identify affected GPU, network, storage, driver, memory, and asynchronous-I/O contracts where they share the same lifetime semantics.

The graph is an assurance and engineering tool. It MUST NOT become a mandatory runtime traversal on ordinary kernel fast paths.

## 58.5 Inconsistent contract handling

If two subsystem contracts conflict, CIV MUST NOT resolve the conflict through undocumented priority or incidental execution order.

The conflict MUST be recorded with:

- Conflicting requirements.
- Affected implementations.
- Security and correctness impact.
- Performance and compatibility impact.
- Proposed resolution.
- Required design approval.
- Migration and regression plan.

Until resolved, the system MUST select the safest supported behavior for the affected operation or declare the feature unavailable.

## 58.6 Required invariants

- `COMPOSE-001`: Every protected cross-subsystem operation has an explicit contract.
- `COMPOSE-002`: No participant assumes unproven completion or ownership transfer.
- `COMPOSE-003`: Cross-subsystem revocation and teardown preserve object lifetime.
- `COMPOSE-004`: Conflicting subsystem policies are detected before release.
- `COMPOSE-005`: Changes propagate to affected proof, test, benchmark, and hardware-qualification records.
- `COMPOSE-006`: Runtime fast paths do not require traversal of the assurance dependency graph.

---

# 59. INTEGRATION VERIFICATION, FAULT INJECTION, AND RELEASE EVIDENCE

**Component:** `CIV-VERIFY-003`  
**Priority:** Critical  
**Dependencies:** Existing verification infrastructure, component registry, compositional contract registry, CI/build pipeline, hardware test infrastructure.

## 59.1 Purpose

CIV SHALL verify not only individual components but also representative system configurations and cross-subsystem failure scenarios.

The verification framework MUST preserve the evidence categories established in §43. A model result, source-level proof, machine-code analysis, dynamic test, and physical hardware measurement MUST remain distinct.

## 59.2 Integration model inventory

The initial integration model inventory MUST include:

- Boot with missing or failed optional devices.
- Boot with a required device unavailable.
- Concurrent service initialization and dependency failure.
- Process exit with pending IPC and asynchronous I/O.
- Service crash with late completions.
- Device reset during active DMA.
- Device reset during GPU execution.
- Capability revocation during an in-flight operation.
- Memory pressure during DMA and GPU activity.
- Storage interruption during durable writes.
- Update interruption at every activation stage.
- Suspend while services and devices have pending work.
- Resume after partial device-state loss.
- Thermal throttling during admitted deadline workloads.
- Network queue exhaustion and control-plane pressure.
- Profile transition with active reservations.
- Restart loops and dependency cycles.
- Kernel fatal failure during telemetry or crash capture.

## 59.3 Fault injection

CIV SHOULD provide deterministic fault-injection controls in development and test profiles.

Fault injection MAY simulate:

- Allocation failure.
- Mapping failure.
- Delayed or duplicated completion.
- Lost interrupt.
- Device timeout.
- IOMMU invalidation failure.
- Corrupt or malformed firmware/device input.
- Storage write and flush failure.
- Power interruption.
- Service crash.
- Queue saturation.
- Clock drift or unavailable clock source.
- Thermal and power-limit events.
- Partial initialization failure.

Fault injection MUST be unavailable to untrusted production applications and MUST NOT create a production attack surface.

## 59.4 Reference and differential testing

Where a simple reference model is feasible, optimized implementations SHOULD be tested against it.

This applies to:

- Protocol parsing.
- Scheduler accounting.
- Capability validation.
- Memory-range validation.
- Filesystem metadata transitions.
- Queue state machines.
- Power-state transition logic.

A differential mismatch MUST produce a minimized test case where possible and a recorded disposition.

## 59.5 Hardware qualification

Each supported hardware profile MUST identify tested combinations of:

- CPU family and required features.
- Firmware and relevant settings.
- Memory and NUMA topology.
- IOMMU configuration.
- Storage devices and controllers.
- Network devices.
- GPU and display controller.
- Audio and input devices.
- Power and thermal interfaces.

A feature MAY be supported on one hardware profile and unavailable on another. The release manifest MUST represent that distinction precisely.

## 59.6 Evidence freshness

Evidence MUST be bound to the component revision and assumptions it covers.

A change MUST trigger impact analysis. Evidence MUST be rerun when the implementation, compiler, configuration, hardware, or dependency assumptions invalidate its scope.

The system SHOULD support risk-based evidence tiers:

- Tier 0: compile and static checks.
- Tier 1: unit and property tests.
- Tier 2: component model and stress tests.
- Tier 3: cross-subsystem integration and fault injection.
- Tier 4: hardware qualification and adversarial testing.
- Tier 5: independent review and high-assurance release evidence.

The tiers are evidence groupings, not substitutes for the specific obligations of a component.

## 59.7 Required invariants

- `VERIFY-001`: Every release requirement maps to current implementation evidence or a documented unsupported status.
- `VERIFY-002`: Cross-subsystem scenarios are represented in the integration test inventory.
- `VERIFY-003`: Fault injection cannot silently alter production security policy.
- `VERIFY-004`: Evidence is invalidated when its assumptions or covered implementation change.
- `VERIFY-005`: Hardware support claims match the tested hardware profile.
- `VERIFY-006`: A passing bounded model is never presented as proof beyond its declared bounds.

---

# 60. COMPONENT REGISTRY ADDITIONS

The following identifiers are introduced by this expansion. They do not replace existing components.

| Component ID | Component |
|---|---|
| `CIV-LIFE-001` | Whole-System Lifecycle and State Management |
| `CIV-SVC-001` | Service Supervisor and Process Lifecycle Policy |
| `CIV-FAULT-001` | Failure Escalation and Containment Coordinator |
| `CIV-NET-001` | Network Core and Interface Management |
| `CIV-NET-002` | Network Protocol Stack |
| `CIV-NET-003` | Network Authority, Isolation, and Policy |
| `CIV-NET-004` | Network Traffic, Queue, and QoS Management |
| `CIV-NET-005` | Network Configuration and Diagnostics |
| `CIV-PWR-001` | Platform Power Manager |
| `CIV-PWR-002` | Thermal and Performance Policy |
| `CIV-PWR-003` | Suspend, Resume, and Hibernation Coordinator |
| `CIV-USER-001` | User-Space Runtime and Service Platform |
| `CIV-ABI-001` | ABI and Compatibility Registry |
| `CIV-PKG-001` | Application and Package Lifecycle |
| `CIV-BUILD-001` | Trusted Build and Supply-Chain Assurance |
| `CIV-HARDEN-001` | Runtime Exploit-Resistance Policy |
| `CIV-PROFILE-001` | Operating Profile and Policy Composition Manager |
| `CIV-COMPOSE-001` | Cross-Subsystem Contract and Correctness Registry |
| `CIV-VERIFY-003` | Integration Verification and Fault-Injection Framework |

Every component MUST satisfy the CIV component-completeness rule. Its specification MUST identify owner, interfaces, invariants, resource costs, complexity, failure behavior, verification status, and dependencies.

---

# 61. OPEN DESIGN DECISIONS

The following decisions MUST be resolved through documented criteria and implementation evidence. They MUST NOT be silently converted into universal requirements.

| ID | Decision | Required evaluation |
|---|---|---|
| 041 | Exact lifecycle state model | Required milestones, failure states, transition ownership |
| 042 | Boot dependency representation | Static graph, runtime dependencies, parallel initialization |
| 043 | Shutdown timeout and forced-termination policy | Data integrity, device ownership, worst-case behavior |
| 044 | Service manifest format | Identity, capabilities, resources, dependencies, versioning |
| 045 | Service restart and checkpoint model | Idempotency, durable state, stale completion handling |
| 046 | Driver restart boundary | Enforced isolation, DMA containment, hardware reset support |
| 047 | Supported network protocol profiles | Required versions, feature coverage, conformance tests |
| 048 | Network endpoint ABI | Capability representation, compatibility, performance |
| 049 | Packet-filter architecture | Policy model, attachment points, verification, overhead |
| 050 | Congestion and queue discipline policy | Fairness, latency, buffer limits, multiqueue hardware |
| 051 | Network configuration service | Addressing, DNS, routing, roaming, atomic policy changes |
| 052 | Power abstraction model | ACPI and hardware profiles, device power ownership |
| 053 | Suspend/resume participant protocol | Quiescence, timeout, rollback, device reinitialization |
| 054 | Hibernation image protection | Encryption, integrity, freshness, key handling |
| 055 | Native executable and dynamic-linking model | Format, ABI, relocation, loader security |
| 056 | Compatibility target | Required APIs, semantic differences, support lifecycle |
| 057 | Package format and dependency model | Provenance, atomic installation, rollback, capability changes |
| 058 | Build reproducibility scope | Independent builders, nondeterminism, artifact comparison |
| 059 | Toolchain trust strategy | Compiler provenance, critical binary analysis, diverse builds |
| 060 | Runtime hardening baseline | W^X, ASLR, control-flow, CPU mitigations by profile |
| 061 | Operating profile transition policy | Authorization, active reservations, rollback, downgrade rules |
| 062 | Cross-subsystem proof granularity | Model boundaries, shared invariants, proof invalidation |
| 063 | Integration fault-injection framework | Determinism, hardware coverage, production separation |

Every open decision MUST have an owner, decision criteria, dependencies, status, and recorded resolution.

---

# 62. IMPLEMENTATION INTEGRATION AND PHASING

This sequence is a planning baseline. It is not a requirement to suspend existing implementation work or rewrite working subsystems.

## Phase L: Implementation mapping and lifecycle contracts

- Inventory existing implementations and map them to §§49-61.
- Establish implementation status for each new requirement.
- Define whole-system lifecycle states and transition ownership.
- Define boot dependency metadata using existing initialization mechanisms where possible.
- Define shutdown and emergency-shutdown contracts.
- Identify existing service supervision and process lifecycle facilities.

**Exit condition:** Existing behavior is mapped, gaps are explicit, and lifecycle requirements have owners and testable transitions.

## Phase M: Service and failure semantics

- Define service manifests and readiness checks.
- Define restart generations and capability revocation.
- Define late-completion handling across service restarts.
- Define bounded restart policies.
- Integrate the failure escalation model with existing driver trust profiles.
- Add tests for restart loops, device failure, and service dependency failure.

**Exit condition:** Restart and containment claims correspond to real enforcement boundaries and stale operations cannot affect replacement instances.

## Phase N: Network completion

- Inventory existing network and wireless implementation.
- Record supported protocol versions and gaps.
- Define endpoint capability semantics.
- Define packet parsing and queue resource limits.
- Integrate traffic accounting with RTIF.
- Define network configuration, filtering, and diagnostics interfaces.

**Exit condition:** Supported network profiles have explicit behavior, isolation, resource limits, and conformance tests.

## Phase O: Power and lifecycle integration

- Inventory platform and device power support.
- Define thermal and capacity models.
- Define suspend participant contracts.
- Implement or formalize resume revalidation.
- Define hibernation integrity and confidentiality policy if hibernation is supported.
- Test partial device-state loss and thermal transitions.

**Exit condition:** Power transitions preserve ownership, storage, scheduling, and security invariants on qualified hardware.

## Phase P: User-space and build integrity

- Inventory current ABI and runtime APIs.
- Define stability and compatibility commitments.
- Integrate application/package lifecycle with existing sandbox and update services.
- Establish source-to-binary provenance.
- Separate build, test, signing, and deployment authority.
- Add reproducibility checks for selected artifacts.

**Exit condition:** User-space compatibility claims and release provenance are versioned and testable.

## Phase Q: Hardening and profile qualification

- Inventory existing exploit mitigations.
- Define hardware-profile activation and fallback.
- Define operating profile manifests.
- Implement profile consistency validation.
- Benchmark profile-specific costs.
- Test profile transitions under active workload and failure.

**Exit condition:** Reported mitigations and profile guarantees match actual enforcement.

## Phase R: Compositional assurance

- Populate the cross-subsystem contract graph.
- Prioritize the highest-risk shared invariants.
- Add integration models and deterministic fault injection.
- Establish evidence invalidation and impact analysis.
- Run qualified hardware integration tests.

**Exit condition:** Every release-critical cross-subsystem invariant has current evidence or a documented limitation.

---

# 63. SYSTEM-WIDE ACCEPTANCE REQUIREMENTS

A CIV release claiming support for this expansion MUST demonstrate the applicable requirements below for its declared hardware and operating profiles.

1. Existing implementations have been mapped to the new requirements without assuming that undocumented means unimplemented.
2. Whole-system lifecycle states and transition contracts are documented.
3. Boot dependencies and readiness conditions are explicit.
4. Shutdown and emergency-shutdown behavior have defined timeout and failure semantics.
5. Service supervision uses authenticated manifests and bounded resource policies.
6. Service restart invalidates stale capabilities and operation generations.
7. Driver recovery claims correspond to enforceable isolation and DMA/interrupt containment.
8. Network protocol support is versioned and tested against its declared profile.
9. Network endpoints are capability-controlled and resource-accounted.
10. Packet parsing and queue exhaustion have safe, bounded behavior.
11. Power and thermal policy report unavailable sensors and controls.
12. Suspend and resume preserve memory, device, DMA, storage, and capability invariants.
13. Hibernation, if supported, has defined confidentiality, integrity, freshness, and recovery semantics.
14. User-space ABI and compatibility guarantees are versioned.
15. Package installation and removal have recoverable lifecycle semantics.
16. Application updates cannot silently expand granted authority.
17. Release artifacts have authenticated provenance.
18. Compiler, dependency, configuration, and binary identities are bound to release evidence.
19. Runtime hardening status reflects actual hardware and compiler enforcement.
20. Operating profiles are validated policy bundles with explicit limitations.
21. Cross-subsystem contracts cover the critical resource, authority, lifetime, and recovery interactions.
22. Integration fault-injection tests cover the declared high-risk scenarios.
23. Evidence is bound to the exact implementation revision and invalidated when its assumptions no longer hold.
24. No release claims a guarantee beyond its model, implementation, or qualified hardware boundary.

A release MAY support a subset of this expansion. Its manifest MUST identify implemented, partially implemented, unverified, deferred, and unsupported requirements.

---

# 64. FINAL ARCHITECTURAL REQUIREMENT

CIV SHALL preserve its existing implementation and architectural identity while progressively closing the system-level contracts defined by this expansion.

The purpose of this expansion is not to maximize the number of components, introduce unnecessary abstractions, or force a rewrite of working code. Its purpose is to ensure that the operating system's existing components form a coherent system across initialization, operation, failure, recovery, power transitions, software updates, and release.

CIV's system-wide objective remains:

**High useful-work throughput, low end-to-end latency, predictable scheduling, strong isolation, verifiable authority, controlled failure, data integrity, recoverability, and implementation evidence that matches the guarantees being claimed.**

A requirement is complete when its behavior is defined, its implementation status is known, its failure semantics are explicit, and its required evidence is current. Architectural complexity alone is not evidence of quality.


# CIV-MASTER-001
# RESOURCE INTELLIGENCE, END-TO-END GUARANTEES, DEVELOPER SANDBOX, AND COMPOSITIONAL SYSTEM ASSURANCE EXPANSION

**Proposed revision:** 1.5  
**Document status:** Architectural expansion; implementation mapping, component specifications, verification, and hardware qualification remain required.  
**Applies to:** CIV-MASTER-001 §§1-64 and the existing implementation.  
**Architecture:** Existing x86-64 monolithic kernel; Rust primary implementation; x86-64 assembly restricted to narrowly defined low-level paths.  
**Scheduling:** Global EDF for the Deadline class; hierarchical EEVDF for the Fair class; Idle when neither can execute.  
**Graphics:** Existing Vulkan architecture.  
**Formal foundation:** Existing Lean 4, TLA+, SMT, SAT, TQBF, structural modeling, machine-code analysis, dynamic testing, and hardware testing strategy.

---

## 65. PURPOSE, SCOPE, AND IMPLEMENTATION PRESERVATION

### 65.1 Purpose

This expansion defines additional architectural systems intended to make CIV exceptional in system-wide resource coordination, end-to-end performance, failure containment, developer productivity, hardware qualification, and compositional correctness.

It introduces or expands:

- A built-in developer environment with a capability-controlled code sandbox.
- Unified multi-resource contracts and admission coordination.
- End-to-end execution and latency contracts.
- Cross-subsystem failure containment and recovery.
- Transactional security-policy validation and activation.
- Hardware compatibility and qualification profiles.
- Continuous performance experimentation and regression analysis.
- A complete native developer platform and SDK architecture.
- Bounded adaptive resource control.
- A compositional guarantee and assurance architecture.

The objective is not to maximize the number of abstractions. The objective is to make CIV's existing subsystems coordinate more effectively while preserving their ownership, performance, security, and correctness contracts.

### 65.2 Relationship to prior specifications

This expansion extends CIV-MASTER-001 §§1-64, including the earlier designs for:

- Real-Time and Isolation Framework (RTIF).
- Global EDF and hierarchical EEVDF scheduling.
- Memory management and TLB management.
- Capability authority and information-flow control.
- DMA and IOMMU authorization.
- Asynchronous I/O and completion handling.
- Vulkan, GPU scheduling, and display ownership.
- Storage integrity and crash consistency.
- Secure boot, trusted updates, and recovery.
- System lifecycle and service supervision.
- Networking, power, user-space, and supply-chain assurance.
- Performance telemetry and cross-subsystem verification.

This expansion MUST reuse or extend those contracts. It MUST NOT introduce a competing scheduler, resource allocator, capability system, DMA authority path, or global execution manager.

### 65.3 Preservation of existing implementation

The implementation-preservation requirements in §49 remain authoritative and are repeated here for this expansion:

1. Existing implementations MUST be inventoried before redesign or replacement is proposed.
2. New requirements MUST identify their implementation status and evidence.
3. A working implementation MUST NOT be rewritten solely to match a preferred internal design when it already satisfies the required contract.
4. Existing component ownership MUST be preserved unless an approved decision changes it.
5. Existing interfaces SHOULD be extended compatibly where practical.
6. A new abstraction MUST justify its runtime cost, maintenance burden, and verification value.
7. A design proposal MUST distinguish a missing capability from a missing specification, missing test, or missing proof.
8. Implementation work MUST be prioritized by risk and demonstrated benefit, not by document order alone.

### 65.4 Normative language

The terms MUST, MUST NOT, SHOULD, SHOULD NOT, and MAY retain the meanings defined in §26.3.

### 65.5 Design boundary

This document defines externally visible contracts, component responsibilities, invariants, failure behavior, and verification obligations. It does not mandate one internal data structure or algorithm where multiple designs can satisfy the same contract. Such choices MUST be recorded in the open-design registry and resolved against the current implementation, target hardware, and measured requirements.

---

# 66. BUILT-IN DEVELOPER ENVIRONMENT AND CODE SANDBOX

**Component:** `CIV-DEV-001`  
**Priority:** Critical  
**Dependencies:** Application sandbox, capability authority, process manager, memory manager, filesystem, network policy, package manager, compiler/toolchain, debugger, profiler, RTIF, hardware qualification, audit and recovery services.

### 66.1 Purpose

CIV SHALL provide a built-in developer environment in which developers can create, inspect, compile, test, debug, profile, and execute code inside an explicitly controlled sandbox.

The sandbox is a first-class CIV platform capability, not an unrestricted shell with a different name. It MUST provide developers with a practical code-development environment while limiting the authority and resource consumption of untrusted, experimental, malformed, or potentially malicious code.

The sandbox MUST be integrated with CIV's capability model, application security manifests, resource accounting, filesystem object model, network policy, process lifecycle, and audit infrastructure.

### 66.2 Architectural boundary

This section deliberately establishes the sandbox's required purpose, security boundary, external interfaces, and integration requirements. It does NOT finalize the sandbox's internal execution architecture, user interface, language model, filesystem presentation, or isolation technology.

Those decisions are reserved for a dedicated collaborative design effort. No particular implementation such as namespaces, restricted processes, a virtual machine, a micro-VM, a bytecode runtime, or a hybrid design is selected by this section.

The sandbox implementation MUST eventually provide demonstrable isolation. A directory, working-tree boundary, environment-variable convention, or unprivileged process alone MUST NOT be represented as a complete security sandbox.

### 66.3 Developer workspace model

The developer environment SHOULD expose a workspace abstraction containing explicitly scoped resources:

- Source files and project metadata.
- Build outputs and intermediate artifacts.
- Dependency and package references.
- Compiler and toolchain selections.
- Test inputs and generated test artifacts.
- Debugging and profiling sessions.
- Runtime processes and their descendants.
- Declared network endpoints or policies.
- Optional device and hardware-test access.
- Resource budgets and execution limits.
- Logs, traces, crash reports, and result artifacts.

A workspace MUST have a stable identity and generation. Destruction or recreation MUST invalidate handles associated with the previous workspace generation.

The workspace abstraction MUST NOT imply that every resource is stored in one physical directory or controlled by one kernel object. The implementation MAY compose existing filesystem, process, capability, package, and resource objects.

### 66.4 Default-deny execution authority

Code executed in a developer sandbox MUST receive only the authority needed for its declared task.

The baseline policy MUST deny, unless explicitly granted:

- Access to unrelated user files.
- Access to other processes' memory or handles.
- System-wide configuration changes.
- Kernel memory and privileged device registers.
- Arbitrary raw device access.
- Unrestricted DMA or physical-memory access.
- Access to credentials, key stores, or protected secrets.
- Unrestricted network access.
- Unrestricted package installation outside the workspace.
- Modification of boot, recovery, or update trust policy.
- Creation of privileged services or kernel modules.
- Access to other developer workspaces.

A developer MUST be able to inspect the effective sandbox policy and the capabilities currently granted to the workspace and its processes.

A user confirmation MUST NOT override mandatory system policy, hardware-enforced isolation requirements, or security-domain restrictions.

### 66.5 Resource contracts

Each sandbox MUST be governed by explicit resource limits or reservations appropriate to its execution profile.

At minimum, the policy MUST account for:

- CPU execution and scheduling class eligibility.
- Physical and virtual memory.
- Pinned and registered memory.
- Process and thread count.
- File handles and open objects.
- Filesystem capacity and write rate where supported.
- I/O queue depth and outstanding operations.
- Network bytes, connections, and queue capacity.
- GPU memory, queue submissions, and execution where available.
- IPC endpoints, messages, and queue capacity.
- Execution time, wall-clock timeout, and descendant lifetime.

A sandbox MUST NOT gain Deadline-class scheduling solely because it is a developer workspace. Deadline-class execution requires a separately authorized and admitted timing contract.

Resource exhaustion MUST cause a defined, observable result such as rejection, throttling, cancellation, termination, or controlled degradation. It MUST NOT silently consume resources reserved for the kernel or other admitted workloads.

### 66.6 Filesystem and artifact isolation

The sandbox MUST define which source trees, dependency stores, build outputs, caches, and result artifacts it can access.

The architecture SHOULD support:

- Workspace-scoped writable areas.
- Read-only system toolchains where practical.
- Explicit dependency import and export.
- Separation of source files from generated artifacts.
- Workspace snapshots or equivalent reproducible input identities.
- Cleanup of temporary outputs.
- Explicit promotion of selected artifacts outside the sandbox.
- Protection against path traversal, symlink escape, mount confusion, and stale-handle reuse.

An artifact leaving a sandbox MUST be treated as untrusted output until it passes the receiving subsystem's required validation. A successful build or test MUST NOT automatically grant the artifact installation, signing, boot, or privileged execution authority.

### 66.7 Network and device access

Network access MUST be policy-controlled and revocable. The design SHOULD support explicit modes such as offline, approved endpoints, restricted development network, and explicitly authorized broader access. The exact modes and policy syntax remain open.

Device access MUST be brokered through capabilities. A sandbox MUST NOT obtain raw access to a device merely because a device is connected to the machine.

Hardware testing MAY use dedicated devices, virtual devices, emulators, or qualified test interfaces. Dangerous or stateful hardware operations MUST require an explicit authorization profile and a recovery path.

### 66.8 Toolchain and execution integrity

The developer environment MUST identify the compiler, linker, SDK, libraries, dependency versions, target profile, and build configuration used for an execution or artifact.

The execution record SHOULD include:

- Workspace identity and generation.
- Source revision or content identity.
- Toolchain identity and version.
- Dependency identities.
- Build options.
- Effective capabilities.
- Effective resource limits.
- Hardware target profile.
- Exit status and termination reason.
- Relevant logs, traces, and crash records.

The sandbox MUST distinguish ordinary code execution from privileged installation, code signing, kernel development, and system update operations. Those operations require separate authority and trust workflows.

### 66.9 Debugging and profiling boundary

The sandbox SHOULD provide debugger, profiler, sanitizer, tracing, and test-framework integration appropriate to the supported languages and execution modes.

Debugging authority MUST be scoped to the workspace and its authorized descendants. It MUST NOT grant general process-inspection or memory-reading authority over unrelated security domains.

Debugging facilities MUST identify when instrumentation changes timing, memory layout, scheduling, or security behavior so that instrumented measurements are not misrepresented as production behavior.

### 66.10 Lifecycle and cleanup

The sandbox MUST define:

- Creation and authorization.
- Workspace initialization.
- Execution and descendant tracking.
- Timeout and cancellation.
- Process crash handling.
- Workspace suspension and resumption, if supported.
- Artifact retention.
- Destruction and cleanup.
- Capability revocation.
- Resource reconciliation.
- Audit and provenance retention.

Destroying a sandbox MUST NOT release buffers still owned by an asynchronous device operation. Teardown MUST wait for, cancel, or contain such operations according to the existing asynchronous-I/O and DMA contracts.

### 66.11 Sandbox security invariants

- `DEV-001`: A sandbox receives no authority beyond its effective granted capability set and mandatory policy.
- `DEV-002`: A sandbox cannot modify protected host state without a separately authorized interface.
- `DEV-003`: Sandbox resource consumption remains within enforced limits, subject to explicitly reported kernel and hardware accounting limitations.
- `DEV-004`: One sandbox cannot access another sandbox's protected workspace or process state without authority.
- `DEV-005`: Sandbox destruction invalidates its handles and prevents new operations through stale generations.
- `DEV-006`: In-flight I/O and DMA references remain valid until safely completed or contained.
- `DEV-007`: Artifacts exported from a sandbox do not inherit privilege or trust from the sandbox itself.
- `DEV-008`: The effective security and resource policy is inspectable.
- `DEV-009`: A sandbox failure cannot silently disable host security policy.
- `DEV-010`: Sandbox guarantees identify the actual enforcement mechanism and threat-model boundary.

### 66.12 Explicitly reserved collaborative design decisions

The following are intentionally NOT resolved in this expansion:

1. Whether the primary isolation unit is a restricted process, namespace-like domain, virtual machine, micro-VM, bytecode runtime, or hybrid.
2. Whether a workspace contains one execution environment or multiple isolated build, test, and run environments.
3. Whether the developer interface is shell-first, IDE-integrated, API-first, or a combination.
4. Which programming languages and toolchains are included in the initial release.
5. How deterministic execution and replay should work.
6. Whether snapshots are filesystem-level, VM-level, process-level, or layered.
7. How package and dependency caches are shared safely.
8. Which network access modes are exposed and how consent is represented.
9. How GPU, USB, serial, camera, audio, and other hardware testing is authorized.
10. Whether sandbox templates are system-provided, user-created, or both.
11. How nested sandboxes and delegated sandbox capabilities work.
12. How the sandbox integrates with the package manager, source-control tools, build system, debugger, and profiler.
13. Which performance costs are acceptable for each isolation profile.
14. Which sandbox guarantees are formally proved, model-checked, tested, or hardware-enforced.

These decisions MUST be addressed in a dedicated `CIV-DEV-SANDBOX-001` specification. This section is the agreed architectural boundary, not the final sandbox design.

---

# 67. UNIFIED MULTI-RESOURCE CONTRACT ARCHITECTURE

**Component:** `CIV-RESOURCE-001`  
**Priority:** Critical  
**Dependencies:** RTIF, G-EDF, hierarchical EEVDF, memory manager, GPU manager, storage, network stack, audio, device manager, capability authority, asynchronous I/O, power manager, telemetry.

### 67.1 Purpose

CIV SHALL provide a common resource-contract model through which workloads can declare, request, inspect, and release bounded resource requirements across multiple system subsystems.

The architecture SHALL coordinate existing resource managers. It MUST NOT replace them or centralize every resource allocation behind one global lock or mandatory high-frequency service.

The purpose is to make resource feasibility, ownership, accounting, and degradation explicit across CPU, memory, GPU, storage, network, IPC, device, and power domains.

### 67.2 Resource dimensions

A resource contract MAY include any applicable subset of the following dimensions:

| Resource | Candidate accounting dimensions |
|---|---|
| CPU | Execution budget, period, deadline, eligible CPUs, class, affinity |
| CPU isolation | Reservation, shielding, SMT policy, interrupt placement |
| Memory | Virtual bytes, resident pages, working-set target, NUMA preference |
| Pinned memory | Page count, pin duration, DMA eligibility |
| GPU | Memory allocation, queue depth, submission rate, execution budget where measurable |
| Storage | I/O operations, bandwidth, queue depth, latency objective, durability class |
| Network | Bytes, packets, connections, queue capacity, bandwidth policy |
| IPC | Endpoint count, queue capacity, message rate, payload size |
| Devices | Device identity, operation set, queue capacity, power state |
| Audio | Period, buffer budget, processing budget, clock domain |
| Power | Energy budget, power preference, thermal and battery constraints |

Resources with incompatible units MUST remain separate. CIV MUST NOT collapse bytes, CPU time, GPU time, bandwidth, energy, and latency into one scalar utilization value and claim that it proves total feasibility.

### 67.3 Resource contract representation

A workload contract SHOULD describe:

```text
ResourceContract {
    contract_identity
    contract_generation
    requester_identity
    security_domain
    workload_identity
    requested_resources[]
    minimum_service_levels[]
    maximum_resource_limits[]
    timing_requirements[]
    locality_constraints[]
    device_requirements[]
    priority_and_fairness_policy
    overload_policy
    revocation_policy
    lifetime_policy
    observability_policy
}
```

This is a semantic model, not a mandated in-memory structure. Implementations MUST use specialized representations appropriate to each subsystem.

Each requested resource entry MUST identify its unit, measurement method, accounting owner, scope, and whether it expresses a minimum guarantee, a maximum limit, a preference, or a best-effort target.

### 67.4 Authorization, admission, and availability

CIV MUST distinguish at least four separate questions:

1. **Authorization:** Is the requester permitted to request or use this resource?
2. **Admission:** Can the requested contract be accepted under the relevant scheduling and resource analysis?
3. **Reservation:** Has the necessary capacity or quota been committed to this workload?
4. **Availability:** Is the resource currently operational and able to provide the admitted service?

These conditions MUST NOT be conflated.

A capability to use a GPU does not reserve GPU execution capacity. A CPU deadline admission does not guarantee radio airtime, remote network behavior, or GPU completion. A memory quota does not prove that contiguous DMA-capable memory will be available.

### 67.5 Distributed admission protocol

The resource coordinator MUST use subsystem-owned admission interfaces.

A multi-resource admission transaction SHOULD follow:

1. Resolve requester identity and contract generation.
2. Validate capabilities and mandatory policy.
3. Normalize resource units and requested guarantees.
4. Identify all affected resource managers.
5. Obtain a feasibility response from each manager.
6. Determine dependency and ordering constraints.
7. Reserve resources using a defined transaction protocol.
8. Revalidate reservations against concurrent changes.
9. Commit the contract or release all tentative reservations.
10. Return the effective contract and limitations to the requester.

The system MUST define how partial reservation failure is handled. A rejected multi-resource contract MUST NOT leave unowned reservations or leak capacity.

The protocol SHOULD avoid a global lock across unrelated resource managers. It MAY use prepare/commit, reservation tokens, generation checks, compensation actions, or an equivalent transaction design. The final mechanism remains an open design decision.

### 67.6 Contract lifecycle

The reference lifecycle is:

```text
PROPOSED
   |
   v
AUTHORIZED
   |
   v
FEASIBILITY_CHECK
   |
   v
TENTATIVE_RESERVATION
   |
   v
COMMITTED
   |
   +------> DEGRADED
   |            |
   v            v
ACTIVE       RENEGOTIATING
   |            |
   +------> REVOKING
                |
                v
             RELEASED
```

Every transition MUST define ownership, idempotency, generation changes, concurrent update behavior, cancellation, and recovery semantics.

### 67.7 Minimum service, maximum limits, and preferences

The resource model MUST distinguish:

- Hard minimum service guarantees.
- Firm or soft service targets.
- Maximum usage limits.
- Best-effort preferences.
- Locality and affinity preferences.
- Device capability requirements.

A preference MUST NOT be represented as a guarantee. A maximum limit MUST NOT be treated as a reservation. A reservation MUST have an accounting and revocation policy.

### 67.8 Runtime accounting

Resource consumption MUST be attributed to the correct workload, process, service, and security domain where the underlying hardware and subsystem provide sufficient attribution.

The accounting architecture MUST define:

- Measurement source.
- Accounting granularity.
- Charge and refund semantics.
- Shared-resource attribution.
- Sampling error and uncertainty.
- Counter wraparound.
- Reset behavior.
- Missing or untrusted measurements.
- Nested workload accounting.
- Administrative overhead.

Where exact attribution is impossible, CIV MUST expose the limitation and use a documented conservative accounting model. It MUST NOT fabricate precise per-process GPU, cache, memory-controller, or device usage when the hardware does not provide it.

### 67.9 Contract renegotiation and overload

A committed contract MUST define what happens when resource conditions change.

Possible actions include:

- Preserve the minimum admitted guarantee.
- Throttle optional work.
- Reduce a nonessential quality level.
- Move eligible work to another locality domain.
- Reject new work.
- Renegotiate a soft target.
- Cancel work under an explicit cancellation contract.
- Enter degraded system mode.

An adaptive policy MUST NOT silently reduce a hard guarantee while continuing to report the original contract as satisfied.

### 67.10 Required invariants

- `RESOURCE-001`: Every resource request has a defined unit, owner, and accounting scope.
- `RESOURCE-002`: Authorization is checked independently from admission and availability.
- `RESOURCE-003`: Committed reservations do not exceed the relevant enforced capacity or declared overcommit model.
- `RESOURCE-004`: Failed multi-resource admission leaves no unaccounted tentative reservation.
- `RESOURCE-005`: Resource release occurs exactly once logically.
- `RESOURCE-006`: A stale contract generation cannot modify or consume a newer contract.
- `RESOURCE-007`: A subsystem cannot grant itself authority or priority by modifying its resource request.
- `RESOURCE-008`: Unavailable measurement or unsupported accounting is reported, not represented as zero consumption.
- `RESOURCE-009`: Runtime degradation follows the contract's declared policy.
- `RESOURCE-010`: Resource coordination does not bypass subsystem ownership or introduce an unjustified global serialization point.

### 67.11 Verification obligations

Models MUST cover concurrent admission, partial failure, reservation commit, cancellation, revocation, process exit, service restart, device reset, capacity change, and contract-generation reuse.

Stress tests MUST include many concurrent contract submissions, conflicting requests, resource exhaustion, manager failure, and cancellation during tentative reservation.

---

# 68. END-TO-END EXECUTION AND LATENCY CONTRACTS

**Component:** `CIV-END-001`  
**Priority:** Critical  
**Dependencies:** Scheduler, RTIF, input, audio, network, storage, IPC, GPU, display, asynchronous I/O, telemetry, resource contracts.

### 68.1 Purpose

CIV SHALL support end-to-end execution contracts for workflows that cross multiple subsystems.

The objective is to make latency and completion behavior visible across an entire operation rather than optimizing each subsystem using isolated measurements.

An end-to-end contract MUST distinguish guaranteed software execution, admitted device service, externally controlled behavior, and statistical targets.

### 68.2 Pipeline model

An end-to-end operation SHOULD be represented as a directed acyclic graph of stages and dependencies.

Each stage MUST identify:

- Stage identity and generation.
- Owning subsystem.
- Input and output objects.
- Required capabilities.
- Resource contract references.
- Release condition.
- Completion condition.
- Timing objective or bound.
- Clock domain.
- Cancellation and failure behavior.
- Data provenance and security label where applicable.

The graph MUST support parallel branches, joins, optional stages, retries, and asynchronous completion where required. Cycles MUST be represented explicitly through bounded iteration or repeated-operation semantics rather than disguised as an acyclic dependency graph.

### 68.3 Operation identity and trace context

A logical end-to-end operation MUST have an identity that can be propagated across authorized subsystem boundaries.

The context SHOULD include:

```text
ExecutionContext {
    operation_identity
    operation_generation
    parent_operation
    requester_identity
    security_domain
    contract_identity
    deadline_or_target
    clock_domain
    trace_context
    cancellation_state
    data_provenance
}
```

The context MUST be bounded in size and MUST NOT become a large dynamic allocation on every kernel fast path. Subsystems MAY use compact identifiers and side tables.

Untrusted user-space or device-provided trace identifiers MUST NOT be accepted as proof of identity or authority.

### 68.4 Timing semantics

CIV MUST distinguish:

- Release time.
- Queue-entry time.
- Dispatch time.
- Start time.
- Device-submit time.
- Device-start time where measurable.
- Completion time.
- Consumer-observation time.
- End-to-end elapsed time.

Each timestamp MUST identify its clock source and uncertainty.

Cross-CPU and cross-device measurements MUST account for clock synchronization error, clock drift, timestamp placement, and measurement overhead.

### 68.5 End-to-end budget composition

A workflow MAY allocate a total objective across stages, but the sum of independently measured averages MUST NOT be represented as an end-to-end worst-case bound.

For hard guarantees, the analysis MUST account for release jitter, precedence constraints, execution budgets, blocking, shared-resource interference, device service guarantees, and clock uncertainty.

For non-hard-real-time workflows, CIV MAY provide statistical targets such as percentile latency or service-level objectives. Such targets MUST be labeled as statistical and MUST NOT be described as hard deadlines.

### 68.6 Reference pipelines

The initial pipeline registry SHOULD include:

- Input event to application consumption.
- Input event to displayed frame.
- Audio capture to playback.
- Network receive to application delivery.
- Application request to network transmission.
- Storage submission to durable completion.
- IPC request to service response.
- GPU submission to presentation completion.
- Device event to authorized user-space notification.

### 68.7 Cancellation and failure propagation

Cancellation of an end-to-end workflow MUST propagate according to stage-specific semantics.

A cancellation request MUST NOT imply that a hardware operation has stopped. Device buffers and object references MUST remain valid until completion or containment is established.

A failed stage MUST identify whether dependent stages are cancelled, retried, degraded, or allowed to complete using already validated inputs.

Retries MUST define idempotency, duplicate suppression, timeout accounting, and resource-budget charging.

### 68.8 Observability

CIV SHOULD expose stage-level and end-to-end measurements, including queueing delay, execution delay, device delay, dependency wait, retry time, and completion-notification delay.

Trace access MUST remain subject to security-domain and capability policy. A process MUST NOT gain visibility into another domain's activity merely because it shares a global tracing facility.

### 68.9 Required invariants

- `END-001`: Every stage has an owner and defined completion semantics.
- `END-002`: Operation identity and generation remain unambiguous across asynchronous boundaries.
- `END-003`: Timestamp comparisons identify their clock domain and uncertainty.
- `END-004`: A statistical target is never reported as a hard guarantee.
- `END-005`: Cancellation does not prematurely release resources still accessible to an asynchronous consumer.
- `END-006`: Retries cannot create unbounded duplicate work or resource consumption.
- `END-007`: Trace propagation does not grant authority or reveal unauthorized cross-domain information.
- `END-008`: End-to-end claims identify external hardware and network assumptions.

---

# 69. FAILURE CONTAINMENT, HEALTH, AND RECOVERY COORDINATION

**Component:** `CIV-FAULT-002`  
**Priority:** Critical  
**Dependencies:** Existing `CIV-FAULT-001`, service supervisor, driver isolation, lifecycle manager, capability authority, DMA/IOMMU, GPU manager, storage, memory manager, resource accounting, telemetry, recovery manager.

### 69.1 Purpose

This component extends the failure-escalation coordinator in §51. It defines a system-wide method for detecting, classifying, containing, and recovering from faults while preserving valid ownership and authority boundaries.

It MUST NOT claim that every failure can be repaired without reboot. Recovery is permitted only where the affected state can be isolated and reconciled safely.

### 69.2 Failure domains

CIV SHOULD distinguish at least:

- Application process.
- Service instance.
- Service dependency group.
- Restricted driver host.
- Individual device.
- GPU execution domain.
- Filesystem or volume.
- Network interface or network service.
- Scheduling domain.
- NUMA node or memory region, where supported.
- Kernel subsystem without an independent protection boundary.
- Whole kernel or platform.

A declared failure domain MUST correspond to a real containment mechanism. Source-module boundaries alone MUST NOT be treated as failure containment.

### 69.3 Health contracts

A supervised component SHOULD publish a health contract containing:

- Component identity and generation.
- Expected progress events.
- Health-check authority.
- Health-check interval or trigger.
- Maximum tolerated delay.
- Resource budget.
- Dependency state.
- Liveness evidence.
- Failure thresholds.
- Recovery policy.
- Restart limit and backoff.

A health check MUST distinguish lack of progress from legitimate blocking, idle operation, long-running computation, or unavailable measurement.

A watchdog MUST NOT terminate a healthy component solely because it did not emit an event that the contract did not require.

### 69.4 Failure classification

A detected anomaly SHOULD be classified as one or more of:

- Crash or process exit.
- No-progress or suspected deadlock.
- Deadline or budget violation.
- Memory-safety or integrity violation.
- Unauthorized access attempt.
- Resource exhaustion.
- Device timeout or device loss.
- IOMMU/DMA fault.
- Storage integrity failure.
- Protocol violation.
- Repeated service failure.
- Hardware-reported fault.
- Unknown or unclassified failure.

Unknown failures MUST NOT be silently downgraded to harmless warnings.

### 69.5 Containment protocol

The reference containment sequence is:

1. Record the triggering event and evidence.
2. Identify the affected component, generation, and failure domain.
3. Stop or restrict new work entering the affected domain.
4. Revoke or suspend new capability use according to policy.
5. Quiesce queues and asynchronous producers where possible.
6. Stop device access or isolate DMA where supported.
7. Track in-flight operations and ownership.
8. Reconcile or invalidate affected handles and generations.
9. Preserve diagnostic evidence without exposing protected data.
10. Determine whether safe recovery is possible.

The order MAY be adjusted when hardware safety requires a different immediate action. Every alternative MUST preserve the no-use-after-free, no-unauthorized-DMA, and stale-generation invariants.

### 69.6 Recovery eligibility

A component MAY be restarted only when CIV can establish:

- Its execution is stopped or genuinely isolated.
- Its authority can be revoked or replaced safely.
- Its in-flight operations are completed, cancelled, or contained.
- Its device and memory references are reconciled.
- Its persistent state is valid or recoverable.
- Its replacement receives a new generation.
- Dependent components can handle the restart.

If these conditions cannot be established, CIV MUST escalate to a wider recovery level, quarantine the affected resource, or enter a declared recovery/reboot path.

### 69.7 Restart and repeated-failure policy

Service restart MUST use a new instance generation. Old capabilities, endpoint registrations, queued messages, and asynchronous completions MUST NOT be accepted as belonging to the new instance unless an explicit transfer protocol validates them.

Restart policies MUST define:

- Maximum attempts.
- Backoff.
- Circuit-breaker or quarantine threshold.
- Dependency restart policy.
- State restoration policy.
- User notification policy.
- Diagnostic retention.
- Manual recovery authority.

Repeated automatic restart MUST NOT create an unbounded crash loop or repeatedly expose the system to the same unsafe operation.

### 69.8 Recovery and state reconciliation

Recovery MUST distinguish volatile state, durable state, device-owned state, and externally observed state.

A service MUST NOT restore a checkpoint that contains stale capabilities, stale object generations, unvalidated file handles, or device operations that may still be active.

Persistent state restoration MUST validate format version, integrity, authority, and compatibility before activation.

### 69.9 Required invariants

- `FAULT-001`: A fault is contained only within a demonstrated failure domain.
- `FAULT-002`: New operations cannot enter a domain while it is being securely quiesced.
- `FAULT-003`: Restarted components receive new instance generations.
- `FAULT-004`: Stale capabilities and completions cannot affect replacement instances.
- `FAULT-005`: DMA and device references remain valid until safely completed or contained.
- `FAULT-006`: Recovery cannot restore authority that was revoked by the failure policy.
- `FAULT-007`: Failed recovery escalates according to an explicit policy.
- `FAULT-008`: Restart loops are bounded and observable.
- `FAULT-009`: Diagnostic capture respects confidentiality and information-flow policy.
- `FAULT-010`: No recovery claim exceeds the available isolation and state-reconciliation mechanisms.

---

# 70. TRANSACTIONAL SECURITY POLICY VALIDATION AND ACTIVATION

**Component:** `CIV-SEC-008`  
**Priority:** Critical  
**Dependencies:** Capability authority, information-flow control, application sandbox, security-domain manager, network policy, device manager, operating profiles, audit, formal verification.

### 70.1 Purpose

CIV SHALL treat security-policy changes as controlled transactions rather than independent configuration writes.

The policy system MUST validate a proposed policy before activation and MUST define the consistency point at which the new policy becomes effective.

### 70.2 Policy objects

A policy package SHOULD identify:

- Policy identity and generation.
- Issuing authority.
- Target security domains and objects.
- Capability grants and restrictions.
- Information-flow rules.
- Device and network permissions.
- Resource-related security limits.
- Required hardware mechanisms.
- Expiration or revocation conditions.
- Compatibility constraints.
- Audit requirements.
- Required proof or validation artifacts.

### 70.3 Validation pipeline

A proposed policy MUST pass applicable checks for:

1. Syntax and schema correctness.
2. Issuer authority.
3. Target identity and generation.
4. Capability derivation and attenuation rules.
5. Mandatory access-control constraints.
6. Information-flow consistency.
7. Device and DMA authority constraints.
8. Network and IPC restrictions.
9. Resource quota consistency.
10. Hardware enforcement availability.
11. Conflict with active operating profile.
12. Revocation and rollback semantics.
13. Required model checks or proof obligations.

The validator MUST distinguish proven properties, model-checked properties, bounded results, static checks, and unverified assumptions.

### 70.4 Transactional activation

The policy activation protocol SHOULD support:

- Prepare a new immutable policy generation.
- Validate it against the active system state.
- Determine affected objects and cached decisions.
- Establish a clear activation point.
- Invalidate or version old authorization caches.
- Activate the new generation.
- Record the result.
- Roll back or enter a safe restrictive state if activation cannot complete.

The design MUST define whether activation is globally atomic, domain-atomic, or performed through a sequence with explicit transitional semantics. It MUST NOT claim global atomicity where distributed caches, devices, or in-flight operations cannot provide it.

### 70.5 Revocation and in-flight operations

A policy update MUST define whether an operation authorized under the previous generation may finish, must be cancelled, or must be revalidated at a later boundary.

Revocation MUST cover cached grants, derived capabilities, brokered authority, registered buffers, device queues, and asynchronous operations within its declared scope.

### 70.6 Required invariants

- `POLICY-001`: Only an authorized issuer can propose or activate protected policy.
- `POLICY-002`: Invalid policy is never activated.
- `POLICY-003`: The active policy generation is unambiguous at each enforcement boundary.
- `POLICY-004`: Stale authorization caches cannot bypass a new restrictive policy.
- `POLICY-005`: Policy activation and rollback have defined in-flight operation semantics.
- `POLICY-006`: Unsupported hardware enforcement is reported and cannot be represented as active.
- `POLICY-007`: Audit records identify the policy generation and activation result.

---

# 71. HARDWARE COMPATIBILITY, QUALIFICATION, AND CAPABILITY PROFILES

**Component:** `CIV-HW-001`  
**Priority:** High  
**Dependencies:** Platform discovery, firmware trust, device manager, driver registry, CPU topology, ACPI, IOMMU, GPU, storage, networking, power manager, release assurance.

### 71.1 Purpose

CIV SHALL maintain explicit hardware qualification profiles describing which features, performance characteristics, security controls, and recovery mechanisms are supported on a tested platform configuration.

Hardware compatibility MUST be evidence-based. Device enumeration or successful initialization alone MUST NOT count as complete qualification.

### 71.2 Hardware profile identity

A profile SHOULD identify:

- CPU vendor, family, model, stepping, and relevant microcode state.
- Core and SMT topology.
- NUMA topology.
- Memory configuration and supported protection features.
- Chipset and platform controller identity.
- Firmware and ACPI versions.
- IOMMU implementation and device grouping.
- PCIe topology and relevant bridges.
- GPU identity, firmware, and driver version.
- Storage controllers and device models.
- Network and wireless devices.
- Audio controllers and codecs.
- USB controllers and relevant device classes.
- Display controller and connected display modes where tested.
- Power and thermal sensors and controls.

Sensitive platform identifiers MUST be handled under the privacy and telemetry policy. A profile SHOULD use stable but appropriately scoped identifiers rather than exposing unnecessary unique hardware identity to applications.

### 71.3 Capability declaration

Each discovered hardware feature MUST be classified as:

- Present and verified.
- Present but unverified.
- Present with limitations.
- Emulated.
- Unavailable.
- Disabled by policy.
- Failed during initialization.

The system MUST distinguish CPU architectural support from firmware enablement, driver support, and actual operational capability.

### 71.4 Qualification levels

CIV SHOULD define qualification levels such as:

- **Enumerated:** identity and basic discovery validated.
- **Initialized:** device driver initialized and basic operations pass.
- **Functionally tested:** declared functionality passes relevant tests.
- **Isolation tested:** DMA, memory, authority, and reset restrictions are tested.
- **Performance characterized:** latency, throughput, power, and interference are measured.
- **Release qualified:** all required evidence for the target release profile is accepted.

These levels MUST NOT be collapsed into one ambiguous supported/unsupported flag.

### 71.5 Driver and hardware compatibility matrix

Each driver compatibility record MUST identify:

- Supported device identities and revisions.
- Required firmware and platform features.
- Driver version and source revision.
- Required capabilities and isolation mode.
- Supported operational modes.
- Known limitations.
- Reset and recovery support.
- Power-management support.
- Performance characterization.
- Security and verification evidence.

### 71.6 Qualification testing

The test plan SHOULD cover:

- Initialization and teardown.
- Repeated hotplug and reset.
- DMA boundaries and invalid mappings.
- Interrupt behavior and affinity.
- Power-state transitions.
- Queue saturation and backpressure.
- Device failure and loss.
- Recovery and stale-handle rejection.
- Performance under competing workloads.
- Firmware and malformed-device-input handling.
- Relevant security and side-channel controls.

### 71.7 Hardware capability negotiation

Applications and services SHOULD query abstract capabilities rather than rely directly on vendor-specific hardware enumeration.

The returned capability description MUST identify required semantics, optional accelerations, and unavailable guarantees.

An application MUST NOT infer a security property from a performance capability name. For example, hardware queue isolation does not automatically prove complete GPU memory or timing isolation.

### 71.8 Required invariants

- `HW-001`: Hardware features are discovered and validated before use.
- `HW-002`: Release claims match the qualified hardware profile.
- `HW-003`: Enumeration is not represented as full functional or security qualification.
- `HW-004`: Driver compatibility identifies supported revisions and limitations.
- `HW-005`: Failure to provide a required isolation feature follows the declared fail-closed or explicit downgrade policy.
- `HW-006`: Hardware capability APIs expose semantics and limitations without exposing unnecessary sensitive identifiers.

---

# 72. PERFORMANCE INTELLIGENCE AND REGRESSION ENGINEERING

**Component:** `CIV-PERF-004`  
**Priority:** High  
**Dependencies:** Existing performance registry and telemetry, build system, test framework, hardware profiles, scheduler, memory, storage, network, GPU, power manager, release assurance.

### 72.1 Purpose

CIV SHALL provide an integrated performance engineering pipeline that connects code changes, benchmark workloads, measurements, regressions, and release decisions.

This component extends the observability system in §42. It does not replace runtime telemetry or turn diagnostic collection into a mandatory global fast path.

### 72.2 Benchmark identity

Every benchmark MUST identify:

- Benchmark ID and version.
- Source revision.
- Build configuration and compiler identity.
- Hardware qualification profile.
- Operating profile.
- Workload and dataset identity.
- Warm-up and duration policy.
- System state and competing workload.
- Instrumentation configuration.
- Measurement sources.
- Statistical method.
- Expected correctness result.

### 72.3 Performance dimensions

The registry SHOULD measure, where applicable:

- Useful-work throughput.
- Operations per second.
- Median and tail latency.
- p95, p99, and p99.9 latency where statistically meaningful.
- Maximum observed latency.
- Deadline miss rate.
- Cycles and instructions per operation.
- Cache and TLB behavior.
- Memory bandwidth and remote NUMA traffic.
- Allocation and copy volume.
- Lock contention and queue wait.
- Interrupt and context-switch overhead.
- GPU submission, execution, and queue delay.
- Frame pacing and presentation latency.
- Audio underruns and callback duration.
- Network throughput, loss, jitter, and CPU cost.
- Storage latency, throughput, IOPS, and durability behavior.
- Energy per unit of useful work.
- Thermal steady-state behavior.
- Security-mechanism overhead.

### 72.4 Workload classes

The benchmark inventory SHOULD include:

- Microbenchmarks for narrow algorithms.
- Component benchmarks.
- End-to-end application workloads.
- Mixed-workload interference tests.
- Saturation and overload tests.
- Cold-start and warm steady-state tests.
- Power and thermal tests.
- Security-enabled versus permitted comparison configurations.
- Fault and recovery benchmarks.

### 72.5 Regression detection

The engine SHOULD compare results against accepted baselines using workload-specific thresholds and statistical confidence rules.

A performance regression MUST identify:

- Affected benchmark and hardware profile.
- Measurement confidence and variance.
- Direction and magnitude of change.
- Potentially affected subsystem.
- Relevant security and correctness changes.
- Whether the change is reproducible.

A single noisy result MUST NOT automatically cause a release failure unless it crosses an explicitly defined safety or correctness threshold.

### 72.6 Optimization acceptance

An optimization MUST be evaluated for:

- Correctness equivalence.
- Security equivalence.
- Resource-accounting impact.
- Tail-latency effects.
- Power and thermal effects.
- Hardware-specific behavior.
- Maintenance and verification cost.

A performance gain MUST NOT justify bypassing authorization, ownership, memory safety, DMA, or other mandatory invariants.

### 72.7 Experiment isolation

Performance experiments SHOULD execute in controlled environments, preferably using the developer sandbox or dedicated test profiles.

Experiments MUST NOT alter production security policy, firmware state, persistent user data, or protected resources without explicit authorization.

### 72.8 Required invariants

- `PERF-001`: Every accepted benchmark result is reproducible from recorded inputs and configuration within declared tolerances.
- `PERF-002`: Benchmark results are bound to exact source, compiler, hardware, and policy identities.
- `PERF-003`: Observed maxima are not represented as analytical worst-case bounds.
- `PERF-004`: Performance regressions are evaluated using workload-specific statistics.
- `PERF-005`: Optimization acceptance includes correctness and security review.
- `PERF-006`: Missing telemetry is never interpreted as zero cost or absence of activity.

---

# 73. NATIVE DEVELOPER PLATFORM AND SDK ARCHITECTURE

**Component:** `CIV-DEVPLAT-001`  
**Priority:** High  
**Dependencies:** Developer sandbox, ABI registry, compiler toolchain, package manager, application manifest, debugger, profiler, tracing, documentation, build assurance.

### 73.1 Purpose

CIV SHALL provide a coherent native developer platform that allows applications and services to use supported OS capabilities through stable, documented, and versioned interfaces.

The platform MUST make secure application development practical. Security controls that cannot be understood or used by ordinary developers will tend to be bypassed or worked around.

### 73.2 Developer platform components

The platform SHOULD provide:

- Native SDK and headers or language bindings.
- Stable system API and ABI documentation.
- Compiler, assembler, linker, and build tools.
- Package and dependency tooling.
- Application manifest tooling.
- Capability declaration and inspection tools.
- Debugger and crash symbolication.
- CPU, memory, I/O, GPU, and latency profiler interfaces.
- Trace viewer and event inspection.
- Unit, property, integration, and system test tools.
- Documentation and examples.
- Application signing and provenance workflow.
- Compatibility and deprecation checking.

### 73.3 Stable ABI governance

Every public ABI MUST have:

- A stable identity.
- Version and feature negotiation.
- Structure layout and alignment rules.
- Calling convention.
- Error semantics.
- Capability requirements.
- Memory ownership and lifetime rules.
- Cancellation and timeout semantics where relevant.
- Compatibility and deprecation policy.
- Tests that validate actual binary behavior.

A source-level API wrapper MUST NOT conceal ABI incompatibility or silently emulate stronger semantics than the kernel provides.

### 73.4 Capability-aware development

The SDK SHOULD provide first-class types and tools for capability-bearing resources.

Developers SHOULD be able to:

- Declare required and optional capabilities.
- Inspect the effective permissions of an application.
- Request scoped authority through brokers.
- Handle denied or revoked authority.
- Express resource budgets.
- Handle partial hardware capability.
- Test under restricted policies.

A development tool MUST NOT grant an application additional runtime privilege merely because the application was built using the official SDK.

### 73.5 Debugging and profiling

Debugger and profiler interfaces MUST be scoped by capabilities and security domain.

The platform SHOULD support:

- Per-process and per-thread inspection.
- Authorized kernel debugging configurations.
- Crash dump generation with sensitive-data controls.
- Symbol and source mapping.
- CPU scheduling traces.
- Allocation and memory-pressure analysis.
- Lock and contention analysis.
- I/O and device pipeline tracing.
- GPU and frame-pacing analysis where supported.
- Power and thermal attribution where measurable.

### 73.6 Compatibility and deprecation

Public APIs MUST have an explicit compatibility lifecycle.

A breaking change SHOULD include:

- A deprecation period where practical.
- A replacement interface.
- Migration guidance.
- Compatibility tests.
- A policy for applications that cannot migrate.

Compatibility layers SHOULD remain separate from privileged kernel mechanisms where possible.

### 73.7 Required invariants

- `DEVPLAT-001`: Public APIs are documented and versioned.
- `DEVPLAT-002`: SDK use does not grant implicit runtime authority.
- `DEVPLAT-003`: Debugging and profiling obey security-domain boundaries.
- `DEVPLAT-004`: ABI compatibility claims are tested against binaries, not inferred only from source compilation.
- `DEVPLAT-005`: Deprecated interfaces have a documented lifecycle and migration path.

---

# 74. BOUNDED ADAPTIVE RESOURCE CONTROL

**Component:** `CIV-RTIF-003`  
**Priority:** High  
**Dependencies:** Existing RTIF and adaptive resource manager, resource contracts, scheduler, power manager, topology, memory, GPU, network, storage, telemetry, security policy.

### 74.1 Purpose

This component extends §41 by defining adaptive resource control as a bounded, policy-constrained feedback system.

Its goal is to improve utilization, responsiveness, throughput, and energy efficiency without violating admitted guarantees or mandatory security policies.

### 74.2 Separation of observation, decision, and actuation

Adaptive control MUST separate:

1. Observation: collect metrics and uncertainty.
2. State estimation: infer resource pressure and workload condition.
3. Policy validation: identify permitted actions.
4. Decision: select a bounded adjustment.
5. Actuation: apply the change through the owning subsystem.
6. Verification: measure the result and detect adverse effects.
7. Reversion: restore a known safe configuration when required.

A controller MUST NOT directly modify another subsystem's private state.

### 74.3 Permitted control dimensions

Subject to the owner's interface and active policy, controllers MAY adjust:

- CPU placement preferences for eligible work.
- Fair-class weights within authorized bounds.
- Background service budgets.
- Queue batch sizes.
- Memory reclaim aggressiveness.
- NUMA placement preferences.
- Storage and network queue allocation.
- GPU queue preferences where hardware permits.
- Device power-state preferences.
- CPU frequency and idle-state preferences.
- Nonessential application quality settings exposed through explicit APIs.

Controllers MUST NOT silently change G-EDF deadlines, admitted hard budgets, capability grants, memory access permissions, or mandatory isolation settings.

### 74.4 Stability and safety constraints

Every controller MUST define:

- Sampling period.
- Measurement delay and error.
- Actuation delay.
- Maximum adjustment per interval.
- Hysteresis or equivalent anti-oscillation control.
- Minimum hold time where appropriate.
- Stability criteria.
- Safe fallback state.
- Controller-disable path.
- Interaction with competing controllers.

The architecture MUST detect conflicting control loops. Two controllers MUST NOT repeatedly counteract each other without a declared arbitration mechanism.

### 74.5 Deterministic safety authority

Adaptive or machine-learning-based recommendations MAY influence optimization choices, but MUST NOT become the authority that grants capabilities, admits a hard real-time task, or disables a security control.

Safety-critical decisions MUST be checked by deterministic policy and admission mechanisms with explicit inputs and outcomes.

An adaptive controller MUST be disableable without making the system unbootable or violating essential correctness.

### 74.6 Required invariants

- `ADAPT-001`: Every adjustment is authorized by the owning subsystem and active policy.
- `ADAPT-002`: Hard scheduling and security guarantees cannot be silently weakened.
- `ADAPT-003`: Control actions are bounded and observable.
- `ADAPT-004`: Untrusted or low-confidence telemetry cannot directly grant additional privilege or priority.
- `ADAPT-005`: Conflicting controllers are detected or prevented by policy.
- `ADAPT-006`: A safe fallback exists when the controller is unavailable or unstable.

---

# 75. COMPOSITIONAL GUARANTEE AND ASSURANCE ARCHITECTURE

**Component:** `CIV-COMPOSE-002`  
**Priority:** Critical  
**Dependencies:** Existing `CIV-COMPOSE-001`, requirement registry, Lean 4, TLA+, SMT, SAT, TQBF, implementation registry, resource contracts, scheduler, memory, capability, DMA, storage, network, GPU, lifecycle, failure recovery.

### 75.1 Purpose

CIV SHALL maintain an explicit architecture for determining whether subsystem guarantees compose into valid system-level guarantees.

A collection of individually verified components MUST NOT automatically be considered a verified operating system. Their shared assumptions, resource dependencies, concurrency behavior, failure modes, and authority transitions must also be considered.

### 75.2 Contract model

Each component contract SHOULD identify:

- Component identity and implementation generation.
- Preconditions and environmental assumptions.
- Required capabilities and authority.
- Owned state and externally visible state.
- Resource requirements and limits.
- Safety guarantees.
- Progress and liveness guarantees.
- Timing guarantees and uncertainty.
- Failure modes and containment boundary.
- Recovery obligations.
- Dependent components.
- Verification and measurement evidence.

### 75.3 Guarantee classes

CIV MUST distinguish at least:

- Mathematical theorem.
- Abstract functional correctness result.
- Refinement result between models.
- Formal state-machine result.
- Bounded model-checking result.
- Static or symbolic analysis result.
- Implementation test result.
- Machine-code property result.
- Hardware qualification result.
- Statistical performance target.
- Analytical real-time bound.
- Operational policy commitment.

These guarantee classes MUST NOT be treated as interchangeable.

### 75.4 Assumption and dependency graph

The assurance registry MUST represent dependencies between claims.

For every guarantee, the registry SHOULD identify:

- Supporting requirements.
- Supporting component contracts.
- Shared assumptions.
- Hardware dependencies.
- Compiler and toolchain dependencies.
- Resource assumptions.
- Security-policy assumptions.
- Proof and test artifacts.
- Affected implementation revisions.

If an assumption changes, the registry MUST identify which guarantees may be invalidated.

### 75.5 Cross-subsystem composition

The initial composition inventory MUST include at least:

1. Scheduler admission with power and thermal throttling.
2. EEVDF fairness with Deadline-class capacity consumption.
3. Memory reclamation with DMA and GPU in-flight references.
4. Capability revocation with registered I/O buffers and completion queues.
5. Device reset with stale handles, queues, and object generations.
6. Service restart with IPC endpoints and late asynchronous completions.
7. Filesystem durability with DMA completion and device write-cache semantics.
8. Suspend/resume with device ownership, timers, scheduling budgets, and capability generations.
9. Network processing with CPU budgets, queue limits, and application resource contracts.
10. GPU scheduling with display presentation and end-to-end frame latency.
11. Audio deadlines with wireless transport timing and power-state transitions.
12. Policy update with authorization caches and already-running operations.
13. Sandbox destruction with descendant processes, asynchronous operations, and artifact export.
14. Recovery with secure boot state, anti-rollback policy, and persistent storage.
15. Adaptive resource control with hard admission and mandatory security settings.

### 75.6 Composition procedure

For each system-level guarantee, CIV SHOULD:

1. State the desired system property.
2. Identify participating components.
3. Extract their assumptions and guarantees.
4. Identify shared state and resource dependencies.
5. Identify concurrent and asynchronous interleavings.
6. Check assumption compatibility.
7. Construct a composed model or proof obligation.
8. Identify implementation correspondence evidence.
9. Test the integrated scenario.
10. Record limitations and residual assumptions.

The procedure MAY use different tools for different properties. Lean MUST NOT be forced to model every scheduling, timing, hardware, or statistical question when another method is more appropriate.

### 75.7 Runtime guarantee monitor

CIV MAY implement runtime monitors for properties that can be observed during execution, including budget overruns, missed soft targets, resource-accounting discrepancies, failed health checks, and unsupported hardware state.

A runtime monitor MUST distinguish detection from prevention. Observing a violation after it occurs does not prove the violation was prevented.

Monitors MUST define their own overhead, sampling limitations, failure behavior, and resistance to untrusted input.

### 75.8 Evidence invalidation

Evidence MUST be linked to the exact code, configuration, model, compiler, target profile, and assumptions it covers.

A change to any relevant dependency MUST trigger impact analysis. The registry SHOULD support incremental re-verification so that unrelated changes do not require repeating every proof and test.

### 75.9 Required invariants

- `COMPOSE-001`: System guarantees identify all material component assumptions.
- `COMPOSE-002`: Incompatible assumptions cannot be silently combined.
- `COMPOSE-003`: Component verification is not represented as system verification without composition evidence.
- `COMPOSE-004`: Every system-level guarantee has an explicit implementation and hardware boundary.
- `COMPOSE-005`: Evidence is invalidated when relevant dependencies change.
- `COMPOSE-006`: Runtime monitoring is not misrepresented as preventive enforcement.
- `COMPOSE-007`: Statistical and observed results are not represented as analytical proofs.
- `COMPOSE-008`: Composition preserves subsystem ownership and does not require a central high-frequency execution path.

---

# 76. OPERATING PROFILE COORDINATION AND GUARANTEE TRANSITIONS

**Component:** `CIV-PROFILE-002`  
**Priority:** High  
**Dependencies:** Existing operating profile manager, security policy manager, resource contracts, scheduler, power and thermal managers, hardware qualification, lifecycle coordinator.

### 76.1 Purpose

This component extends §57 by defining how operating profiles alter system behavior without silently changing existing guarantees or authority.

Profiles are validated policy bundles, not separate operating systems and not arbitrary collections of tuning flags.

### 76.2 Profile contents

A profile SHOULD specify:

- Profile identity and generation.
- Intended workload class.
- Required hardware capabilities.
- Scheduler and fairness policy parameters within permitted bounds.
- Resource reservation policy.
- CPU shielding and SMT policy.
- Power and thermal policy.
- Device and network policy.
- Security controls and restrictions.
- Telemetry and audit policy.
- Permitted adaptive controls.
- Unsupported features and known limitations.
- Transition and rollback rules.

### 76.3 Profile transition

A profile transition MUST:

1. Authenticate the requesting authority.
2. Validate the target profile against hardware qualification.
3. Check active reservations and workload contracts.
4. Determine which controls require quiescence.
5. Prepare the target configuration.
6. Apply changes through owning subsystems.
7. Revalidate active guarantees.
8. Commit the profile generation or execute rollback.
9. Publish the effective profile and limitations.

A transition MUST NOT claim success while one subsystem silently failed to apply a required control.

### 76.4 Guarantees during transition

The architecture MUST specify which existing guarantees continue during a profile transition, which workloads must quiesce, and which targets may temporarily degrade.

A profile transition MUST NOT revoke mandatory security controls merely to obtain a performance target.

A request for a stronger security profile MUST fail or remain pending if the required isolation controls cannot be established.

### 76.5 Required invariants

- `PROFILE-001`: A profile is validated against the actual hardware profile.
- `PROFILE-002`: Profile changes are authorized and generation-tracked.
- `PROFILE-003`: Active contracts are checked before incompatible policy changes.
- `PROFILE-004`: A profile is not reported active until its mandatory controls are applied.
- `PROFILE-005`: Failure during transition follows rollback or an explicit degraded-state policy.
- `PROFILE-006`: A profile cannot weaken mandatory security policy without a separately authorized policy change.

---

# 77. SYSTEM-WIDE INTEGRATION SCENARIO REGISTRY

**Component:** `CIV-VERIFY-004`  
**Priority:** Critical  
**Dependencies:** Existing verification framework, performance registry, lifecycle, service manager, resource contracts, end-to-end contracts, hardware profiles, sandbox, fault containment.

### 77.1 Purpose

CIV SHALL maintain a reusable registry of realistic system-wide scenarios that exercise interactions between subsystems.

A scenario MUST include more than a happy-path demonstration. It MUST exercise relevant concurrency, overload, cancellation, failure, recovery, and security boundaries.

### 77.2 Required scenario families

The initial inventory SHOULD include:

**Interactive workload under contention**

- Foreground application rendering.
- Admitted audio playback.
- Wi-Fi and Bluetooth traffic.
- Background storage activity.
- Competing Fair-class workload.
- Thermal or power-state change.

**Asynchronous device failure**

- I/O submission.
- Device timeout.
- Cancellation request.
- Device reset.
- Late completion.
- Handle and generation invalidation.
- Buffer reclamation.

**Service restart**

- Service failure during active IPC.
- Capability revocation.
- In-flight asynchronous request.
- Replacement service generation.
- Client reconnection.
- Duplicate or stale completion rejection.

**Security policy transition**

- Active operations under old policy.
- New restrictive policy validation.
- Authorization-cache invalidation.
- Revocation semantics.
- Partial subsystem failure.
- Rollback or degraded mode.

**Developer sandbox**

- Malformed build input.
- Resource exhaustion.
- Unauthorized filesystem access.
- Network-policy violation.
- Process escape attempt within the declared threat model.
- Device-access denial.
- Sandbox cancellation during asynchronous I/O.
- Artifact export and provenance validation.

**Suspend and resume**

- Active device queues.
- Pending DMA.
- Timers and scheduler budgets.
- Network and wireless state.
- GPU and display state.
- Resume failure and device reinitialization.
- Capability and generation validation.

**Storage and update integrity**

- Power loss during write.
- Power loss during update activation.
- Recovery boot.
- Anti-rollback validation.
- Filesystem consistency check.
- Restored service state validation.

### 77.3 Scenario definition

Each scenario MUST record:

- Scenario identity and revision.
- Initial system state.
- Hardware profile.
- Operating profile.
- Participating components.
- Workload and input distribution.
- Security policy.
- Injected faults.
- Expected invariants.
- Expected observable outcomes.
- Timeout and resource bounds.
- Reproducibility information.
- Evidence classification.

### 77.4 Determinism and replay

The test framework SHOULD support deterministic input replay for software-controlled portions of a scenario.

It MUST identify nondeterministic external inputs such as radio contention, device firmware behavior, hardware interrupts, and physical timing. A replay result MUST NOT claim exact reproduction of events that the test environment cannot control.

### 77.5 Required invariants

- `SCENARIO-001`: Every release-critical cross-subsystem scenario has explicit expected invariants.
- `SCENARIO-002`: Fault injection is scoped and cannot silently alter production policy.
- `SCENARIO-003`: External nondeterminism is identified.
- `SCENARIO-004`: Regressions produce actionable component and evidence references.
- `SCENARIO-005`: Scenario results are tied to source, build, hardware, and policy identities.

---

# 78. SYSTEM-WIDE ARCHITECTURAL QUALITY RULES

The following rules apply to all components introduced by this expansion and to future extensions of CIV-MASTER-001.

1. **No duplicate authority systems.** New components MUST use the existing capability architecture.
2. **No duplicate schedulers.** New workload managers MUST express execution through the existing Deadline, Fair, and Idle scheduling model.
3. **No hidden resource manager.** Components MUST use explicit resource ownership and admission interfaces.
4. **No false isolation claims.** Logical separation MUST NOT be described as hardware-enforced isolation.
5. **No false real-time claims.** A low average or observed maximum MUST NOT be described as a worst-case bound.
6. **No implicit trust inheritance.** Build success, package installation, device pairing, sandbox execution, or service registration MUST NOT automatically create broader authority.
7. **No premature reclamation.** Memory, DMA buffers, GPU resources, handles, and service state MUST remain valid while a permitted asynchronous reference exists.
8. **No unbounded background work.** Background and maintenance work MUST be subject to resource limits and a defined overload policy.
9. **No silent degradation.** When a guarantee cannot be maintained, the system MUST expose the degraded state and applicable reason.
10. **No unnecessary centralization.** High-frequency paths SHOULD remain local to the CPU, NUMA node, device, queue, or owning subsystem.
11. **No proof laundering.** A proof of an abstract model MUST NOT be presented as proof of the implementation unless the refinement boundary is established.
12. **No implementation reset by specification.** New architecture MUST be mapped to the existing codebase before implementation changes are prescribed.

---

# 79. COMPONENT REGISTRY ADDITIONS

| Component ID | Component | Relationship |
|---|---|---|
| `CIV-DEV-001` | Built-in Developer Environment and Code Sandbox | New; sandbox execution model reserved for dedicated design |
| `CIV-RESOURCE-001` | Unified Multi-Resource Contract Architecture | New; coordinates existing resource owners |
| `CIV-END-001` | End-to-End Execution and Latency Contracts | New; extends performance attribution and RTIF |
| `CIV-FAULT-002` | Failure Containment, Health, and Recovery Coordination | Extends existing `CIV-FAULT-001` |
| `CIV-SEC-008` | Transactional Security Policy Validation and Activation | New; extends capability and information-flow policy |
| `CIV-HW-001` | Hardware Compatibility, Qualification, and Capability Profiles | New; consumes platform and device registries |
| `CIV-PERF-004` | Performance Intelligence and Regression Engineering | New; extends `CIV-PERF-003` |
| `CIV-DEVPLAT-001` | Native Developer Platform and SDK Architecture | New; integrates with `CIV-DEV-001` |
| `CIV-RTIF-003` | Bounded Adaptive Resource Control | Extends `CIV-RTIF-002` |
| `CIV-COMPOSE-002` | Compositional Guarantee and Assurance Architecture | Extends `CIV-COMPOSE-001` |
| `CIV-PROFILE-002` | Operating Profile Coordination and Guarantee Transitions | Extends `CIV-PROFILE-001` |
| `CIV-VERIFY-004` | System-Wide Integration Scenario Registry | Extends `CIV-VERIFY-003` |

Every component MUST satisfy the CIV completeness rule. A component is not complete merely because an implementation exists. Its specification, ownership, interfaces, invariants, resource cost, complexity, failure behavior, tests, and verification evidence MUST be documented.

---

# 80. OPEN DESIGN DECISIONS

The following decisions MUST be resolved through implementation mapping, architecture analysis, and evidence. The developer sandbox decisions in §66.12 are intentionally reserved for collaborative design.

| ID | Decision | Required evaluation |
|---|---|---|
| 064 | Developer sandbox isolation model | Security boundary, performance, hardware dependencies, recovery |
| 065 | Developer workspace representation | Existing filesystem/process objects versus new abstractions |
| 066 | Sandbox execution and nesting model | Process lifecycle, descendants, resource accounting |
| 067 | Sandbox snapshot and reproducibility model | Determinism, storage cost, cache integrity |
| 068 | Sandbox network policy modes | Capability UX, default-deny behavior, testability |
| 069 | Sandbox device and GPU testing | Broker model, IOMMU groups, hardware reset, threat boundary |
| 070 | Sandbox language/toolchain baseline | Maintenance, SDK, compiler provenance, debugging support |
| 071 | Multi-resource admission protocol | Reservation transaction, rollback, concurrency, partial failure |
| 072 | Resource accounting precision | Hardware counters, attribution error, conservative accounting |
| 073 | End-to-end stage representation | DAG model, compact operation identity, runtime overhead |
| 074 | End-to-end hard-bound eligibility | Supported device timing and external assumptions |
| 075 | Failure health contracts | Progress signals, false positives, watchdog overhead |
| 076 | Recovery state transfer | Durable state, generation invalidation, idempotency |
| 077 | Transactional policy activation | Atomicity boundary, cache invalidation, in-flight operations |
| 078 | Hardware qualification levels | Evidence thresholds and release policy |
| 079 | Benchmark statistical acceptance | Confidence rules, noise, regression thresholds |
| 080 | SDK ABI stability policy | Versioning, deprecation, compatibility targets |
| 081 | Adaptive controller design | Control stability, arbitration, safe fallback |
| 082 | Guarantee composition method | Proof granularity, model tools, refinement evidence |
| 083 | Profile transition atomicity | Subsystem coordination, quiescence, rollback |
| 084 | Scenario replay mechanism | Controlled nondeterminism, event logging, privacy |

An open decision MUST have an owner, status, dependencies, decision criteria, and a recorded resolution. No open decision may be treated as an implementation requirement until accepted.

---

# 81. IMPLEMENTATION INTEGRATION AND PHASING

The following order is a planning baseline. It MUST NOT require pausing existing work or rewriting functioning components.

### Phase S: Implementation inventory and contract mapping

- Map current implementations to §§65-80.
- Identify existing resource managers and accounting interfaces.
- Identify any existing developer or test execution facilities.
- Identify existing tracing and benchmark infrastructure.
- Identify existing failure recovery and service supervision facilities.
- Mark each requirement with implementation status and evidence.

**Exit condition:** Every proposed addition has a known implementation gap, specification gap, or verification gap. No replacement is prescribed without evidence.

### Phase T: Resource and end-to-end contracts

- Specify common resource-contract semantics.
- Define subsystem admission interfaces.
- Define tentative reservation and rollback behavior.
- Define operation identity and clock semantics.
- Select initial end-to-end pipelines.
- Add cross-subsystem accounting and latency tests.

**Exit condition:** A limited set of representative workloads can be admitted, accounted, traced, and tested end to end without centralizing subsystem ownership.

### Phase U: Fault containment and policy lifecycle

- Define health contracts for selected services and driver domains.
- Integrate restart generations with capability revocation.
- Add failure containment tests for selected devices.
- Define transactional policy validation and activation.
- Model stale completions and resource reconciliation.

**Exit condition:** Recovery and policy transitions preserve object lifetime, authority, and generation invariants for the supported subset.

### Phase V: Developer platform foundation

- Inventory existing toolchains and developer tools.
- Define SDK and ABI governance.
- Specify developer workspace external contracts.
- Build the developer sandbox specification collaboratively.
- Integrate the eventual sandbox with resource contracts, capabilities, tracing, and artifact provenance.

**Exit condition:** The developer environment has explicit authority and resource boundaries, and its concrete isolation design has separate reviewed evidence.

### Phase W: Hardware and performance qualification

- Define initial reference hardware profiles.
- Qualify critical CPU, memory, storage, network, GPU, and power paths.
- Establish benchmark identities and accepted baselines.
- Add workload-specific regression thresholds.
- Record unsupported hardware guarantees.

**Exit condition:** Performance and compatibility claims are repeatable and tied to exact hardware and software identities.

### Phase X: Compositional assurance

- Build the dependency graph of component contracts.
- Select release-critical cross-subsystem guarantees.
- Create composed formal models where appropriate.
- Add integration scenarios and fault injection.
- Establish evidence invalidation and incremental re-verification.

**Exit condition:** Release-critical system-level claims have current component and composition evidence or explicit limitations.

---

# 82. SYSTEM-WIDE ACCEPTANCE REQUIREMENTS

A CIV release claiming support for this expansion MUST demonstrate the applicable requirements for its declared hardware and operating profiles.

1. Existing implementations have been mapped before redesign is proposed.
2. The developer environment has a documented trust boundary, capability model, resource policy, and lifecycle contract.
3. The developer sandbox's concrete isolation mechanism is separately specified and tested before any strong isolation claim is made.
4. Sandbox execution is default-deny and does not inherit trust from the developer toolchain.
5. Sandbox resource consumption is accounted for within declared hardware and measurement limitations.
6. Exported build artifacts carry source, toolchain, dependency, and configuration provenance.
7. Multi-resource contracts distinguish authorization, admission, reservation, and availability.
8. Failed multi-resource admission does not leak reservations.
9. End-to-end operations identify stage ownership, timing semantics, and external assumptions.
10. Statistical latency targets are not represented as hard timing guarantees.
11. Cancellation and recovery preserve asynchronous buffer and device lifetimes.
12. Failure containment claims correspond to actual isolation boundaries.
13. Service restart invalidates stale capabilities and operation generations.
14. Security-policy changes are validated before activation and have explicit in-flight operation semantics.
15. Hardware capability and qualification reports distinguish enumeration, functional testing, isolation testing, performance characterization, and release qualification.
16. Performance regression results are bound to exact source, compiler, hardware, workload, and policy identities.
17. Performance optimizations preserve correctness, authority, ownership, and mandatory security invariants.
18. Adaptive resource control is bounded, authorized, observable, and safely disableable.
19. Compositional assurance identifies shared assumptions and cross-subsystem interactions.
20. Runtime monitoring is not represented as preventive proof.
21. Integration scenarios cover concurrent operation, overload, failure, cancellation, restart, and recovery.
22. Evidence is invalidated when relevant implementation or environmental assumptions change.
23. New components do not duplicate or bypass existing subsystem ownership.
24. Release claims match the actual implementation and qualified hardware profile.

A release MAY implement only a subset. Its release manifest MUST identify implemented, partially implemented, unverified, deferred, and unsupported capabilities.

---

# 83. FINAL ARCHITECTURAL REQUIREMENT

CIV SHALL evolve toward an operating system that coordinates the machine as a whole while retaining specialized subsystem ownership and local fast paths.

Its defining engineering objectives are:

- High useful-work throughput.
- Low end-to-end latency.
- Predictable and fair CPU service.
- Multi-resource admission and accounting.
- Strong capability-based authority.
- Enforceable isolation and bounded failure domains.
- Safe service and device recovery.
- Hardware-qualified functionality.
- A productive, secure native developer environment.
- A built-in developer sandbox for untrusted and experimental code.
- Adaptive resource decisions constrained by deterministic safety policy.
- Compositional correctness with implementation-linked evidence.

CIV MUST NOT equate architectural sophistication with quality. A subsystem is valuable when it provides a necessary capability, has a clear owner, preserves system invariants, has measured cost, and can be maintained and verified.

**CIV's defining goal is not merely to execute programs quickly. It is to provide a trustworthy environment in which programs can request resources, execute across the machine, interact with hardware, recover from failure, and evolve through development without escaping explicit authority, resource, timing, and correctness contracts.**

# CIV-DEV-SANDBOX-001
# HARDWARE-ASSISTED, LOW-OVERHEAD DEVELOPER SANDBOX ARCHITECTURE

**Design revision:** 0.1  
**Status:** Proposed architecture for collaborative design; implementation mapping, hardware qualification, detailed ABI, and formal verification remain open.  
**Parent specification:** CIV-MASTER-001 §§33, 49, 54, 55, 56, 58, 65, 66, 73, and 75, plus the existing process, memory, capability, scheduling, DMA/IOMMU, asynchronous I/O, and recovery specifications.  
**Component:** `CIV-DEV-SANDBOX-001`  
**Architecture:** Existing x86-64 monolithic kernel; Rust primary implementation; narrowly scoped x86-64 assembly where necessary.  
**Primary objectives:** Maximum practical execution speed, strong enforceable isolation, and minimal sandbox-control memory overhead.  
**Design rule:** No new manager may duplicate ownership already assigned to the scheduler, memory manager, capability authority, IOMMU/DMA manager, filesystem, or RTIF.

---

## 0. EXECUTIVE ARCHITECTURAL DECISIONS

This specification proposes one developer-sandbox architecture with two execution backends. The backends share one workspace model, one capability model, one resource-contract interface, one lifecycle model, and one audit/provenance model.

They differ only in the mechanism used to enforce the execution boundary.

### 0.1 Proposed decision A: Native isolated execution is the low-overhead backend

Ordinary development workloads SHOULD execute as restricted user-mode processes under the existing CIV kernel.

The native backend MUST reuse:

- Existing process and address-space management.
- Existing capability authority and revocation.
- Existing filesystem objects and page cache.
- Existing Deadline/Fair/Idle scheduler classes and EEVDF group accounting.
- Existing memory accounting and reclaim.
- Existing asynchronous-I/O and completion contracts.
- Existing network and device brokers.

It MUST NOT start a separate guest operating system, a private copy of the kernel, or a persistent supervisor process for every workspace.

This backend is optimized for ordinary development, source editing, compilation, testing, debugging, and execution of code whose threat profile does not require a separate guest-kernel boundary.

**Security boundary:** native isolation prevents ordinary sandbox code from directly accessing unmapped memory, unauthorized objects, or restricted operations. It still shares the host kernel and its system-call and kernel-driver attack surface. It MUST NOT be represented as protection against a successful host-kernel compromise.

### 0.2 Proposed decision B: Hardware-virtualized execution is the hardened backend

For untrusted build scripts, untrusted dependencies, hostile test cases, kernel development, exploit testing, and other high-risk workloads, CIV SHOULD use a minimal hardware-virtualized execution cell.

The backend SHOULD use supported Intel VMX/EPT or AMD SVM/NPT facilities. Guest execution SHOULD run directly on the physical CPU; the hardware virtualization layer enforces guest-physical-to-host-physical translation and traps configured privileged or external operations.

The hardened backend MUST NOT require a complete desktop CIV installation for each cell. It SHOULD use a deliberately minimal guest runtime with:

- A minimal guest kernel or execution monitor.
- A small, versioned guest ABI.
- A restricted set of virtual devices.
- Shared immutable runtime and toolchain pages where safe.
- Private writable guest state.
- No general host-device passthrough by default.

A cell SHOULD represent one mutually distrustful workspace or workload group, not one VM per compiler process or per command. Multiple processes within the same cell may share that cell's trust boundary.

**Security boundary:** the guest's memory and virtual CPU state are isolated from the host by the virtualization architecture and the CIV virtualization monitor, subject to the correctness of the monitor, hardware, firmware, and configured platform protections. The monitor and relevant host-kernel virtualization code are part of the trusted computing base.

### 0.3 Proposed decision C: Select the weakest backend that satisfies the required threat model

Backend selection MUST be based on code provenance, operation type, requested privileges, security policy, and the required isolation guarantee.

A user preference for speed MUST NOT silently downgrade a policy that requires the hardened backend.

An unavailable hardware feature MUST be reported. The system MUST reject a strict isolation request when its required enforcement mechanism is unavailable, unless a separately specified and authorized alternative satisfies the same threat model.

### 0.4 Proposed decision D: Sandbox overhead and workload consumption are separate budgets

CIV MUST account separately for:

1. **Control-plane overhead:** memory and CPU consumed by workspace metadata, sandbox supervision, policy state, virtual-machine control structures, instrumentation, and brokers.
2. **Workload consumption:** memory and CPU consumed by compilers, tests, user code, build tools, and child processes.

The sandbox MUST keep control-plane overhead small and measurable. It MUST NOT hide its own costs inside the workload's reported usage.

The sandbox MUST NOT arbitrarily starve the code it is supposed to execute. Workload resource limits remain explicit policy limits; they are not to be confused with sandbox implementation overhead.

### 0.5 Decisions deliberately not made here

This revision does not finalize:

- Developer UI, editor, terminal, or command language.
- Initial language/toolchain list.
- Exact guest syscall ABI.
- Guest-kernel implementation strategy.
- Filesystem snapshot format.
- Dependency-cache format.
- Deterministic replay semantics.
- GPU virtualization or mediated Vulkan ABI.
- Hardware passthrough policy for each device class.
- Exact per-workspace memory and CPU defaults.

These remain collaborative design questions. The architecture below defines requirements and a recommended baseline without pretending those interfaces are already settled.

---

# 1. DESIGN GOALS AND NON-GOALS

## 1.1 Primary goals

`SBX-GOAL-001 Speed`: Native-backend code SHOULD execute as ordinary native user-mode code. The sandbox MUST NOT interpret or emulate instructions unless a separately selected runtime requires it.

`SBX-GOAL-002 Security`: Every host resource access MUST be mediated by a capability, an explicit broker interface, or a documented kernel ABI check. The hardened backend MUST provide a hardware-enforced guest-memory boundary.

`SBX-GOAL-003 Memory`: The control plane MUST use shared system services, immutable shared objects, demand allocation, and copy-on-write where appropriate. A workspace MUST NOT require a full guest OS image by default.

`SBX-GOAL-004 Resource preservation`: Sandbox supervision, telemetry, and maintenance MUST not consume unbounded resources or materially interfere with other admitted workloads.

`SBX-GOAL-005 Developer utility`: The environment MUST support source editing, builds, tests, debugging, profiling, and controlled artifact export.

`SBX-GOAL-006 Composability`: The sandbox MUST reuse existing CIV security, scheduling, memory, I/O, storage, network, and recovery contracts.

`SBX-GOAL-007 Observability`: Developers and administrators MUST be able to inspect effective capabilities, resource limits, backend selection, and termination reasons.

`SBX-GOAL-008 Portability across supported x86-64 hardware`: Hardware-specific fast paths MUST be feature-detected and have a documented fallback or rejection policy.

## 1.2 Non-goals

The sandbox is not intended to:

- Replace the process manager.
- Replace CIV's application sandbox.
- Become a second general-purpose operating system.
- Give sandboxed code privileged access to the host kernel.
- Guarantee that all hardware or firmware is trustworthy.
- Guarantee hard real-time execution for arbitrary developer code.
- Provide direct access to every host device.
- Make all side channels impossible.
- Treat successful compilation, testing, or execution as proof that an artifact is safe.
- Run every workspace inside a heavyweight VM.

---

# 2. THREAT MODEL AND SECURITY BOUNDARIES

## 2.1 Untrusted inputs

The following MUST be treated as untrusted unless independently verified and authorized:

- Source code entered or imported by a developer.
- Build scripts and compiler plugins.
- Procedural macros and code generators.
- Package hooks and dependency installation scripts.
- Test binaries and test data.
- Debug adapters and third-party toolchains.
- Generated binaries and libraries.
- Network responses and downloaded packages.
- Device data exposed to a test workload.
- Guest-kernel code in kernel-development workflows.

A project being locally authored MUST NOT automatically make every build-time executable trustworthy. A dependency's build script can execute code just as an ordinary program can.

## 2.2 Assets to protect

The host protection boundary MUST include:

- Host kernel code and memory.
- Other processes and developer workspaces.
- User credentials and authentication material.
- Cryptographic keys and secure storage.
- System configuration and boot/update policy.
- Kernel, driver, and firmware interfaces.
- Physical memory not assigned to the sandbox.
- DMA mappings and device ownership.
- Network credentials and privileged endpoints.
- Developer data outside the workspace.
- Build-signing and release-signing authority.

## 2.3 Native backend threat boundary

The native backend MUST enforce process address-space separation, capability-controlled object access, syscall validation, resource limits, and restricted IPC.

It reduces the authority available to sandboxed code. It does not remove the host kernel from the trusted computing base.

A kernel vulnerability reachable through an allowed system-call interface may compromise the host. For this reason, unknown build scripts, hostile samples, and code specifically intended to test kernel behavior SHOULD use the hardened backend.

## 2.4 Hardened backend threat boundary

The hardened backend MUST isolate guest physical memory through hardware second-level translation. It MUST not map host secrets or unrelated host memory into the guest.

Host/guest interaction MUST be limited to explicitly defined virtual devices, shared-memory channels, and brokered operations.

The virtualization monitor MUST validate all guest-controlled addresses, lengths, identifiers, message formats, state transitions, and resource requests.

The guest MUST NOT be trusted to enforce host-side resource limits or host authority policy.

## 2.5 Residual threats

The architecture MUST document residual exposure to:

- CPU and cache side channels.
- SMT sibling contention.
- Shared memory-controller and interconnect contention.
- Firmware and System Management Mode behavior.
- Microcode and hardware defects.
- Vulnerabilities in the CIV kernel or virtualization monitor.
- Vulnerabilities in brokers and virtual-device implementations.
- Physical attacks outside the declared threat model.
- Device firmware that cannot be authenticated.

A successful test campaign that observes no leakage MUST NOT be described as proof that no side channel exists.

---

# 3. SYSTEM ARCHITECTURE

## 3.1 Logical architecture

```text
                    CIV DEVELOPER ENVIRONMENT
                 Editor / Terminal / SDK / Debugger
                               |
                               v
                     Workspace Control API
                               |
                               v
                    CIV Sandbox Supervisor
                    (shared system service)
                               |
                  Policy + Backend Selection
                               |
             +-----------------+-----------------+
             |                                   |
             v                                   v
     NATIVE EXECUTION                     HARDENED EXECUTION
     Restricted processes                 Minimal virtualized cell
             |                                   |
             v                                   v
     Existing CIV kernel                VMX / SVM guest boundary
             |                                   |
             +-----------------+-----------------+
                               |
                               v
                      Explicit Capability
                          Brokers
          Filesystem / Network / IPC / GPU / Devices
                               |
                               v
                    Existing CIV Subsystems

 Hardware enforcement:
 CPU paging / NX / SMEP / SMAP / CET / optional PKU
 VMX + EPT or SVM + NPT / VPID or ASID where supported
 IOMMU / interrupt remapping for authorized device assignment
 Optional cache and memory-bandwidth QoS facilities
```

## 3.2 Separation of control plane and execution plane

The **control plane** creates workspaces, evaluates policy, establishes capability sets, selects an execution backend, assigns resource limits, and records lifecycle state.

The **execution plane** runs compilers, build scripts, tests, debuggers, and developer code.

The control plane MUST NOT execute arbitrary project code in its own authority domain.

The control plane SHOULD be one shared service for the machine, not one permanently resident manager per workspace. Per-workspace state SHOULD be represented by compact kernel objects and user-space metadata allocated on demand.

## 3.3 Existing subsystem ownership

| Responsibility | Owner |
|---|---|
| Process and thread creation | Existing process manager |
| CPU scheduling and group accounting | Existing scheduler / RTIF |
| Physical and virtual memory | Existing memory manager |
| Capability creation, validation, and revocation | Existing authority manager |
| Filesystem objects and page cache | Existing VFS/filesystem/storage subsystem |
| DMA and device mappings | Existing DMA/IOMMU manager |
| Network endpoints and policy | Existing network subsystem |
| GPU resources and Vulkan authorization | Existing GPU manager |
| Lifecycle and restart | Existing service/lifecycle architecture |
| High-frequency telemetry | Existing performance/observability subsystem |
| Virtual CPU and guest-memory containment | New narrow virtualization component within the existing kernel architecture |

No sandbox-specific global scheduler or replacement allocator is introduced.

## 3.4 Proposed components

| Component ID | Name | Responsibility |
|---|---|---|
| `CIV-DEV-SBX-001` | Sandbox Supervisor | Shared control plane and lifecycle |
| `CIV-DEV-SBX-002` | Workspace Manager | Workspace identity, generation, and state |
| `CIV-DEV-SBX-003` | Policy Compiler | Convert declared intent into an effective capability/resource policy |
| `CIV-DEV-SBX-004` | Backend Selector | Select native or hardened execution |
| `CIV-DEV-SBX-005` | Native Cell Manager | Create and tear down restricted process groups |
| `CIV-DEV-SBX-006` | Virtual Cell Monitor | Create and manage minimal VM execution cells |
| `CIV-DEV-SBX-007` | Capability Broker | Provide narrowly scoped host operations |
| `CIV-DEV-SBX-008` | Resource Contract Adapter | Connect workspaces to RTIF and existing resource managers |
| `CIV-DEV-SBX-009` | Artifact and Provenance Manager | Track build inputs, outputs, and export trust |
| `CIV-DEV-SBX-010` | Developer Observability Adapter | Scoped logs, traces, profiling, and crash records |
| `CIV-DEV-SBX-011` | Cell Reaper | Complete teardown and reconcile outstanding resources |
| `CIV-DEV-SBX-012` | Sandbox Qualification Suite | Security, memory, performance, and fault tests |

These are logical component boundaries. They do not require twelve daemons, twelve address spaces, or twelve independently allocated runtime objects. Implementation MUST consolidate components where that reduces overhead without weakening ownership or testability.

---

# 4. EXECUTION BACKENDS

## 4.1 Backend selection policy

The selector MUST consider:

- Code provenance and trust classification.
- Whether build-time scripts or plugins will execute.
- Whether the workload tests the kernel or privileged interfaces.
- Required host-compromise resistance.
- Availability of VMX/SVM and required translation features.
- IOMMU and interrupt-remapping availability if device assignment is requested.
- Memory budget.
- Performance requirements.
- Active operating profile.
- Explicit administrator policy.

The selector MUST return the effective backend and its guarantee boundary to the developer. It MUST NOT silently downgrade a requested hardened profile to native execution.

## 4.2 Backend profile: `NATIVE-DEV`

Purpose: low-overhead ordinary development, compilation, unit tests, and execution of code that does not require a separate guest-kernel boundary.

Required enforcement:

- Separate process address spaces.
- User-mode execution only.
- Default-deny capability set.
- Restricted filesystem view.
- No direct physical-memory access.
- No kernel-module loading.
- No privileged MSR, I/O-port, or MMIO access.
- No raw device access.
- Network access denied unless explicitly brokered.
- Child-process inheritance constrained by policy.
- Resource limits integrated with existing managers.
- Debugging limited to the workspace and authorized descendants.

The native backend SHOULD execute project machine code directly on the host CPU. It SHOULD NOT add an instruction interpreter, dynamic binary translator, or mandatory per-instruction monitor.

## 4.3 Backend profile: `HARDENED-CELL`

Purpose: untrusted build scripts, third-party plugins, unknown code, adversarial test inputs, and workloads requiring a stronger host boundary.

Required enforcement:

- Hardware virtualization when supported.
- EPT or NPT second-level translation.
- Guest memory isolated from host memory.
- Minimal guest runtime.
- Restricted virtual devices.
- Brokered host filesystem, network, and IPC access.
- No host secrets mapped into the guest.
- No unrestricted device passthrough.
- Host-controlled CPU and memory limits.
- Guest reset and teardown generation tracking.
- Validated guest-to-host message formats.

The guest SHOULD run native code on the CPU. Virtualization MUST not be implemented as an interpreter for ordinary guest instructions.

## 4.4 Backend profile: `KERNEL-LAB`

Purpose: building, booting, debugging, and testing experimental kernels, bootloaders, drivers, and privileged code.

Requirements:

- MUST use a virtualized cell by default.
- MUST use virtual firmware and virtual devices where practical.
- MUST prevent direct access to host boot storage, host kernel memory, and host privileged device interfaces.
- MUST provide controlled serial, console, storage, network, and display devices.
- MUST keep test images separate from the host boot chain.
- MUST support disposable VM state and reset to a known base image.
- MUST record the exact test image, virtual hardware profile, and execution configuration.

Nested virtualization MAY be supported for hypervisor development when hardware and policy permit. It is not a baseline requirement because it adds complexity and is not uniformly available.

## 4.5 Backend profile: `DEVICE-LAB`

Purpose: testing code against selected physical devices.

This profile is high-risk and MUST be disabled by default.

Direct device assignment MUST require:

- Explicit device capability.
- IOMMU domain assignment.
- Verified requester identity.
- Safe device grouping.
- Interrupt remapping where required by the platform policy.
- Defined reset and reassignment semantics.
- No outstanding DMA before revocation completes.
- A device-specific recovery procedure.

If a device cannot be safely isolated from unrelated devices, it MUST NOT be passed through as though it had an independent security boundary. The sandbox MUST use a brokered or virtual device instead.

---

# 5. HARDWARE-ASSISTED ENFORCEMENT

## 5.1 Hardware discovery and feature qualification

CIV MUST discover CPU, chipset, virtualization, protection, IOMMU, and resource-control capabilities at boot and validate them against the active hardware profile.

The feature registry MUST distinguish:

- Present and enabled.
- Present but disabled by firmware or policy.
- Present but unusable due to platform configuration.
- Absent.
- Unknown or not safely validated.

A feature MUST NOT be enabled merely because a CPU vendor or family is known. Individual feature bits, control-register requirements, MSR capabilities, firmware configuration, and relevant chipset support MUST be validated.

## 5.2 CPU paging and privilege controls

The native backend MUST rely primarily on the existing x86-64 paging and privilege architecture:

- Separate user and supervisor mappings.
- NX enforcement for non-executable data pages.
- W^X policy for executable mappings.
- SMEP where supported and enabled.
- SMAP where supported and enabled.
- Existing user/supervisor privilege checks.
- Address-space switching and TLB invalidation contracts.

SMEP and SMAP are host-kernel hardening controls, not substitutes for process address-space isolation or capability validation.

## 5.3 Control-Flow Enforcement Technology

Where supported and validated, CIV SHOULD enable applicable CET protections for supported kernel and user-space binaries:

- Shadow stack protection.
- Indirect branch tracking.

CET SHOULD be integrated with the compiler, linker, executable format, signal/exception handling, context switching, and debugger interfaces.

CET is defense in depth. It MUST NOT be described as a complete control-flow or memory-safety proof.

## 5.4 Memory Protection Keys

PKU MAY be used for selected intra-process compartments or trusted runtime components when the threat model is appropriate.

PKU MUST NOT be the primary boundary between hostile sandbox code and the host. It has a limited key space, applies to data-access permissions rather than instruction-fetch permissions on x86, and its user-controlled permission register requires careful treatment. It is not a replacement for page-table isolation, capabilities, or virtualization.

PKS MAY be evaluated for supervisor-side protection where hardware support and kernel design justify it. It MUST NOT be assumed universally available.

## 5.5 Intel VMX and AMD SVM

The hardened backend SHOULD support:

- Intel VMX with Extended Page Tables (EPT), where available.
- AMD SVM with Nested Page Tables (NPT), where available.
- Hardware-assisted guest entry and exit.
- Per-guest virtual CPU state.
- Configured interception of privileged operations and external events.
- Host-controlled guest physical memory mapping.
- Explicit invalidation of stale guest mappings.

The virtualization component MUST validate all required control settings before entering guest mode. Unsupported or malformed control state MUST fail closed.

## 5.6 Second-level translation and TLB efficiency

EPT/NPT MUST be used to enforce guest-physical-to-host-physical access boundaries. The host MUST maintain the authoritative mapping policy.

Where supported and correctly qualified, CIV SHOULD use:

- VPID (Intel) or ASID-related facilities (AMD) to reduce unnecessary translation flushes.
- Hardware accessed/dirty tracking where available.
- Large second-level pages for suitable aligned, immutable, consistently permissioned regions.
- Targeted invalidation rather than broad flushes when correctness permits.
- Batched mapping updates with explicit completion semantics.

Large pages MUST NOT be used where they would weaken required isolation granularity or make revocation and memory accounting incorrect.

A stale translation MUST NOT survive revocation or reassignment of a guest page.

## 5.7 VM-exit minimization

The hardened backend MUST measure and minimize avoidable VM exits.

It SHOULD:

- Let ordinary guest instructions execute directly.
- Handle ordinary guest system calls inside the guest runtime.
- Use a small paravirtual interface for host services.
- Batch host requests and completions.
- Use shared-memory rings for suitable request paths.
- Avoid unnecessary interception of benign instructions.
- Avoid frequent forced exits solely for fine-grained accounting when hardware counters or bounded sampling suffice.
- Use hardware-supported interrupt and timer mechanisms where appropriate.

Security-sensitive operations MUST still exit or be mediated when required. Reducing VM exits MUST NOT expose host mappings, privileged controls, or devices.

The monitor MUST record VM-exit reasons and rates in development/performance profiles. Production telemetry MAY sample to keep overhead bounded.

## 5.8 IOMMU and interrupt remapping

The hardened backend MUST NOT permit guest DMA to arbitrary host physical memory.

The default policy is no direct hardware passthrough. Host services expose virtual devices or brokered operations.

If passthrough is explicitly authorized, existing CIV DMA/IOMMU ownership rules remain authoritative. Interrupt remapping and device-group constraints MUST be applied where supported and required.

The sandbox MUST not own a second independent IOMMU policy manager.

## 5.9 Cache, memory-bandwidth, and CPU resource controls

Where supported, CIV MAY use hardware resource controls such as cache allocation, cache monitoring, and memory-bandwidth monitoring/allocation to reduce interference between sandbox workloads and latency-sensitive host work.

These facilities are optional optimization and observability mechanisms. They MUST NOT be treated as complete security isolation or precise hard bandwidth reservations unless a hardware-specific analysis establishes that guarantee.

If hardware allocation is approximate, CIV MUST report it as approximate. The scheduler and resource manager remain responsible for software policy and accounting.

## 5.10 Performance counters

Performance-monitoring counters MAY be used by the host to attribute sandbox resource consumption.

Untrusted code MUST NOT receive unrestricted access to host performance counters. Guest virtual counters, if provided, MUST be virtualized, filtered, or restricted according to the security policy.

Counter multiplexing, sampling overhead, and event uncertainty MUST be recorded. Counter-derived estimates MUST not be mislabeled as exact resource accounting.

## 5.11 SMT and side-channel policy

High-assurance profiles SHOULD support conservative SMT policies, including keeping sensitive work away from untrusted sibling threads where supported.

The policy MAY combine:

- CPU affinity and shielding.
- SMT sibling restrictions.
- Cache allocation controls.
- Timer precision restrictions.
- Performance-counter restrictions.
- Sensitive workload placement.

These controls reduce selected forms of interference or leakage. They do not eliminate every shared-resource side channel.

---

# 6. MEMORY-FOOTPRINT MINIMIZATION

## 6.1 Core principle

The sandbox MUST consume memory in proportion to the state it actually needs. It MUST NOT reserve a complete operating-system image, duplicate toolchains, preallocate maximum workloads, or keep unused workspaces resident merely because they exist.

## 6.2 Shared immutable system objects

The following SHOULD be shared read-only wherever content identity and security policy permit:

- System runtime image.
- Compiler and linker binaries.
- SDK headers and libraries.
- Read-only standard libraries.
- Immutable dependency packages.
- Common guest-runtime image.
- Debug information and symbol files where safe.

Sharing MUST be based on immutable object identity and content integrity, not on filename equality alone.

A writable consumer MUST receive a private copy-on-write view or an explicitly separate writable object. A writable mapping MUST NOT alter a shared immutable base object.

## 6.3 Copy-on-write workspaces

Workspace creation SHOULD use a lightweight metadata view over shared immutable project dependencies and toolchains.

Project files and generated outputs MUST have explicit ownership. Copy-on-write MAY be used for snapshots and layered workspace images.

The system SHOULD avoid cloning every file into a new physical copy for each workspace.

## 6.4 Demand allocation

Workspace metadata, guest pages, stack pages, page tables, and I/O buffers SHOULD be allocated on demand.

The system MUST NOT eagerly allocate the maximum configured memory limit at workspace creation.

Unused virtual address space MUST NOT imply physical memory commitment.

The hardened backend SHOULD lazily instantiate guest memory and second-level page-table structures as memory is touched, subject to the required security checks.

## 6.5 Shared hardened-cell base images

Hardened cells SHOULD use a common immutable base image whose read-only physical pages can be mapped into multiple independent cells where the hardware translation and lifetime contracts permit.

Each cell MUST retain private writable memory, guest page tables, virtual CPU state, and mutable runtime state.

A shared base image MUST be authenticated and immutable for the lifetime of all mappings. Updating the base image MUST create a new generation; it MUST NOT mutate pages visible to running cells.

## 6.6 No full guest OS by default

The hardened backend MUST use a minimal guest runtime rather than a complete desktop or general-purpose CIV installation.

The initial guest image SHOULD contain only the facilities needed for the selected execution profile: basic virtual memory, process/thread execution as required, a small syscall surface, virtual console or serial support, restricted storage, and the paravirtual host-request interface.

Additional services MUST be loaded only when a profile needs them.

## 6.7 Cache policy

Build caches and dependency caches MUST have explicit memory and storage budgets.

The memory manager MUST be able to reclaim clean cached pages without destroying source data or committed artifacts.

Cache eviction SHOULD prefer reproducible regeneration over pinning large inactive build caches in RAM.

Cache hits MUST be content-validated. A cache entry MUST NOT be reused across incompatible toolchain, target, feature, or build-option identities.

## 6.8 Pinned and registered memory

Pinned memory MUST be minimized and duration-accounted.

The sandbox MUST NOT pin an entire workspace or guest memory image merely to simplify I/O.

Registered buffers MUST use the existing memory-object, DMA, and asynchronous-I/O contracts.

Revocation MUST not reclaim a page while a device or asynchronous operation may still access it.

## 6.9 Separate overhead accounting

The system MUST separately report, at minimum:

- Supervisor and workspace metadata.
- Native process/address-space overhead attributable to the sandbox.
- Virtualization control structures.
- Guest runtime resident memory.
- Guest workload resident memory.
- Shared immutable memory.
- Private copy-on-write memory.
- Pinned/registered memory.
- Cache memory.
- Diagnostic and profiling buffers.

Shared pages MUST be reported distinctly from per-workspace private memory. The same physical page MUST NOT be counted as fully private to every workspace in system-wide physical-memory totals.

## 6.10 Memory pressure behavior

When memory pressure occurs, CIV SHOULD reclaim in this order where semantics permit:

1. Unused clean caches.
2. Inactive diagnostic buffers.
3. Reconstructible build artifacts held only in memory.
4. Reclaimable guest memory through a safe guest cooperation protocol.
5. Low-priority workspace workloads through explicit throttling or termination policy.

The system MUST NOT reclaim live guest or DMA-owned memory without completing the required ownership transition.

Kernel-critical memory, admitted real-time memory residency, and other protected reservations MUST remain governed by their existing contracts.

---

# 7. CPU AND EXECUTION OVERHEAD

## 7.1 Native execution

Native sandbox code SHOULD run directly as normal user-mode machine code. The sandbox MUST NOT add an interpreter or dynamic binary translation layer to ordinary native execution.

The principal costs SHOULD be limited to process setup, address-space mappings, capability checks at protected operations, resource accounting, and requested instrumentation.

## 7.2 Hardened execution

Guest code SHOULD execute directly on the processor in VMX non-root or SVM guest mode. The virtualization layer SHOULD intercept only operations that require host mediation or isolation enforcement.

The guest runtime handles its own ordinary user-to-guest-kernel transitions. Host interaction uses explicit paravirtual operations rather than routing every guest instruction through the host.

## 7.3 Scheduler integration

All sandbox vCPU and native tasks MUST use the existing CIV scheduler.

Ordinary developer workloads SHOULD run in the Fair class under a workspace scheduling group with configured weight and limits.

The sandbox MUST NOT create an independent scheduler or automatically assign Deadline class.

Deadline-class use requires a separate authorized contract and normal RTIF admission.

The sandbox supervisor SHOULD use a small bounded Fair-class service budget. It MUST NOT run continuously at elevated priority.

## 7.4 CPU affinity and cache locality

CPU affinity SHOULD remain flexible by default. Hard pinning MUST require evidence of a performance or isolation benefit.

Where appropriate, placement SHOULD use the existing NUMA and topology policies. Sandbox code MUST NOT be migrated in ways that violate an admitted contract or an active high-assurance isolation profile.

## 7.5 Bounded accounting overhead

Resource accounting MUST avoid an expensive global operation on every ordinary instruction or memory access.

The design SHOULD combine:

- Scheduler runtime accounting.
- Existing per-process and per-group counters.
- Bounded queue accounting.
- Hardware counters where available.
- Sampling for expensive diagnostic metrics.
- Exact accounting at resource ownership and submission boundaries.

Approximate sampled metrics MUST be labeled as estimates. Hard limits MUST use enforcement mechanisms capable of enforcing those limits, not only periodic sampling.

---

# 8. HOST RESOURCE BROKERS

## 8.1 General rule

Sandboxed code MUST NOT receive raw host authority simply to make development tools convenient.

Host interaction MUST occur through narrow broker interfaces backed by capabilities.

A broker MUST validate request identity, object generation, lengths, offsets, permissions, quotas, and lifecycle state.

## 8.2 Filesystem broker

The filesystem broker SHOULD expose:

- Workspace source tree: read/write as authorized.
- System toolchains: read-only.
- Dependency store: read-only by default.
- Build output: workspace-private writable storage.
- Artifact export: explicit operation.
- Host file selection: explicit brokered capability.

The broker MUST prevent path traversal, symlink escape, mount-namespace confusion, stale object reuse, and unauthorized access through hard links or equivalent filesystem aliases.

## 8.3 Dependency-fetch broker

Network activity required to acquire dependencies SHOULD be separated from execution of dependency build scripts.

A preferred workflow is:

1. A broker fetches dependencies under a restricted network policy.
2. Package identity and content digest are verified.
3. Dependencies are placed into a read-only, content-addressed store.
4. Build scripts execute inside the selected sandbox backend, preferably hardened when dependency provenance is untrusted.
5. The build phase can run offline unless the project explicitly requires network access.

This separation reduces the need to grant arbitrary network access to every compiler and build process.

## 8.4 Network broker

The default policy SHOULD deny network access to sandbox workloads unless the workspace requests an approved mode.

The eventual policy model SHOULD support:

- Offline.
- Dependency-fetch-only.
- Explicit endpoint allowlist.
- Restricted development network.
- Administrator-authorized broad network access.

The exact mode names and consent UI remain open. Network authority MUST be revocable and attributable to the workspace.

## 8.5 IPC broker

Host IPC SHOULD use bounded shared-memory queues and explicit notifications where suitable.

Messages MUST be versioned, length-checked, and validated. Shared-memory ownership and cache-coherency rules MUST be explicit.

The host broker MUST not trust guest-provided pointers. Every shared-memory region MUST be identified by an authorized object and bounded offset/length pair.

## 8.6 GPU broker

Native sandboxes MAY receive mediated Vulkan or graphics access through the existing GPU manager, subject to process isolation and GPU resource quotas.

Hardened cells MUST NOT receive direct GPU passthrough by default. The initial hardened design SHOULD use a CPU/virtual-display path or a narrow host graphics broker.

Any future mediated-GPU interface MUST define command validation, object ownership, resource lifetime, queue accounting, reset, and device-loss behavior.

GPU passthrough MUST require a separate device-lab profile and all existing DMA/IOMMU and device-reset requirements.

## 8.7 Other devices

USB, serial, camera, audio, input, and other physical device access MUST be brokered or virtualized by default.

Direct passthrough requires an explicit capability, compatible IOMMU group, reset containment, and device-specific qualification. A paired or connected device MUST NOT automatically become sandbox authority.

---

# 9. ARTIFACT TRUST AND PROMOTION

## 9.1 Untrusted output rule

All executables, libraries, scripts, generated code, and build outputs produced inside a sandbox MUST be treated as untrusted artifacts by default.

Passing tests or compiling successfully MUST NOT automatically authorize installation, signing, boot, privileged loading, or access to protected resources.

## 9.2 Artifact provenance

An artifact record SHOULD bind:

- Artifact content identity.
- Workspace identity and generation.
- Source revision or source content hashes.
- Toolchain and compiler identity.
- Dependency identities and hashes.
- Build options and environment identity.
- Backend and effective security profile.
- Relevant resource and execution records.
- Test and verification results.

## 9.3 Promotion boundaries

Exporting an artifact from a sandbox moves data; it does not elevate trust.

Installation, package signing, privileged deployment, kernel loading, and system update operations MUST remain separate authorized workflows.

The artifact manager MUST make the trust state visible and prevent a sandbox from using its own successful execution as proof of artifact safety.

---

# 10. WORKSPACE LIFECYCLE

## 10.1 States

A workspace SHOULD use an explicit lifecycle:

```text
ABSENT
  |
  v
CREATING
  |
  v
POLICY_VALIDATION
  |
  v
READY
  |
  v
RUNNING <------> QUIESCING
  |                  |
  v                  v
FAILED             STOPPED
  |                  |
  +-------> REAPING <+
               |
               v
           DESTROYED
```

Snapshot and restore states MAY be added after their semantics are designed.

## 10.2 Creation

Creation MUST:

1. Allocate a unique workspace identity and generation.
2. Validate the requested security profile.
3. Resolve toolchain and dependency identities.
4. Compile and validate the effective policy.
5. Reserve or limit resources through existing resource managers.
6. Create the selected native or virtualized execution cell.
7. Establish broker capabilities.
8. Record the effective policy and backend.
9. Transition to READY only after every mandatory boundary is active.

## 10.3 Execution

Every process, vCPU, child process, asynchronous operation, and device request MUST remain attributable to the owning workspace.

Descendants MUST NOT escape the workspace's capability, resource, network, or lifecycle policy merely by creating additional processes or threads.

## 10.4 Cancellation and timeout

Cancellation MUST distinguish:

- Request cancellation.
- Prevent new submissions.
- Stop guest or process execution.
- Drain or contain in-flight I/O.
- Revoke future authority.
- Reconcile resource ownership.
- Complete teardown.

A timeout MUST NOT be treated as proof that a device stopped DMA or that an asynchronous request completed.

## 10.5 Teardown

Teardown MUST:

- Stop new work.
- Terminate or reset execution according to backend semantics.
- Revoke workspace capabilities.
- Retire IPC queues and notifications.
- Reconcile asynchronous I/O and DMA references.
- Invalidate guest mappings and virtual CPU generations.
- Release private memory only after references are gone.
- Preserve explicitly retained artifacts and logs.
- Record the termination reason.

The cell reaper MUST be idempotent. Repeated teardown requests MUST NOT double-release resources or revive stale handles.

---

# 11. DEVELOPER INTERFACE CONTRACTS

This section defines logical operations, not a final command syntax or ABI.

The developer environment SHOULD eventually expose equivalent operations for:

| Operation | Intent |
|---|---|
| CreateWorkspace | Create isolated project workspace |
| InspectPolicy | Show effective authority and restrictions |
| SelectProfile | Request an authorized execution profile |
| Build | Compile inside the workspace |
| Test | Run tests under the workspace policy |
| Run | Execute a selected artifact |
| Debug | Attach to authorized workspace processes |
| Profile | Collect scoped performance measurements |
| GrantCapability | Request a narrowly scoped capability |
| RevokeCapability | Revoke a workspace capability |
| InspectResources | View CPU, memory, I/O, and GPU accounting |
| ExportArtifact | Export an untrusted artifact with provenance |
| Stop | Stop execution and begin teardown |
| DestroyWorkspace | Reap resources and invalidate generations |

The exact CLI, IDE integration, terminal model, scripting language, and GUI are intentionally open.

---

# 12. RESOURCE CONTRACTS AND FAIRNESS

## 12.1 Resource dimensions

The sandbox MUST integrate with the CIV unified resource model and account for:

- CPU time and scheduling-group service.
- Resident and virtual memory.
- Pinned and registered memory.
- Process and thread counts.
- Storage capacity and I/O queue depth.
- Network bytes, connections, and queue capacity.
- GPU memory, submissions, and execution where measurable.
- IPC queue capacity.
- Diagnostic buffer capacity.

## 12.2 Separate sandbox overhead from user workload

The system MUST expose at least two distinct accounting views:

`SandboxOverhead`: control-plane, monitor, metadata, broker, and instrumentation cost attributable to sandbox infrastructure.

`SandboxWorkload`: compiler, linker, test, runtime, and user-code cost attributable to the project.

Shared immutable pages MUST be reported as shared. They MUST NOT be charged as private memory to every workspace in physical-memory totals, although policy may account for a workspace's logical use of those pages.

## 12.3 CPU policy

Native processes and hardened-cell vCPUs MUST be scheduled by the existing CIV scheduler.

The default class SHOULD be Fair, using an EEVDF group associated with the workspace or authorized developer group.

The sandbox MUST NOT create a new scheduling class.

A developer request for additional CPU priority MUST be constrained by the existing group-weight authority and resource policy.

Deadline-class membership MUST require a distinct timing contract and successful RTIF admission.

## 12.4 Host protection and workload progress

The resource policy SHOULD reserve capacity for kernel-critical services and any admitted real-time workloads according to existing system policy.

Within the workspace's authorized allocation, the scheduler SHOULD allow the developer workload to use available CPU capacity without unnecessary sandbox-induced throttling.

The sandbox control plane MUST have bounded CPU service. It MUST not poll continuously when event notification is sufficient.

## 12.5 Memory policy

Workspace memory limits MUST distinguish:

- Address-space reservation.
- Committed physical memory.
- Resident memory.
- Shared immutable pages.
- Private writable pages.
- Pinned/registered pages.
- Guest runtime and monitor overhead.

The policy MUST define allocation failure, reclaim, swap eligibility if supported, process termination, and guest-cell teardown behavior.

---

# 13. SECURITY AND TRUSTED COMPUTING BASE

## 13.1 Native backend TCB

The native backend's relevant TCB includes:

- Boot and platform trust chain.
- CIV kernel and memory manager.
- Process manager and syscall entry/validation.
- Capability authority.
- Filesystem and network brokers.
- Any privileged sandbox supervisor functionality.
- CPU memory-protection implementation.

The native backend MUST state this boundary in its user-visible security description.

## 13.2 Hardened backend TCB

The hardened backend's relevant TCB includes:

- Boot and platform trust chain.
- Host CIV kernel.
- Virtualization monitor and VMX/SVM setup.
- EPT/NPT mapping and invalidation implementation.
- Host brokers and virtual-device backends.
- IOMMU manager when device assignment is used.
- Relevant CPU, firmware, and chipset behavior.

The guest kernel and guest applications are untrusted from the host's perspective, subject to the virtualization and hardware boundary.

## 13.3 Minimize monitor attack surface

The virtualization monitor SHOULD contain only the functionality required to:

- Create, enter, exit, and destroy guest execution contexts.
- Manage guest CPU state.
- Manage second-level memory mappings.
- Process required VM exits.
- Provide bounded paravirtual communication.
- Coordinate timers and interrupts.
- Enforce resource limits.
- Record security-relevant faults.

Complex network stacks, filesystem implementations, package managers, and developer tooling MUST remain outside the privileged monitor.

The monitor MUST use validated interfaces and small, reviewable unsafe regions. Its unsafe operations MUST be covered by the existing unsafe-code assurance registry.

## 13.4 Broker hardening

Brokers MUST treat all sandbox requests as adversarial input.

Every broker MUST define:

- Input validation.
- Capability validation.
- Object generation checks.
- Bounds and integer-overflow checks.
- Queue limits.
- Cancellation semantics.
- Failure behavior.
- Audit policy.
- Model-based or adversarial tests.

A broker MUST NOT expose a generic host syscall proxy that grants broader authority than the specific operation requires.

## 13.5 Policy changes

A running workspace MUST NOT silently gain broader authority when system policy changes.

Policy updates MUST have explicit activation semantics. Revocation MUST prevent new operations and follow the documented treatment of operations already in flight.

---

# 14. OBSERVABILITY AND DEBUGGING

## 14.1 Required measurements

The sandbox SHOULD record:

- Workspace creation and teardown latency.
- Native process startup overhead.
- Virtual-cell startup and reset latency.
- Control-plane resident memory.
- Guest runtime resident memory.
- Shared versus private memory.
- CPU time consumed by sandbox infrastructure.
- CPU time consumed by workload processes.
- VM exits by reason and rate.
- EPT/NPT faults and mapping churn.
- Context switches and migrations.
- Cache and memory-bandwidth metrics where supported.
- IPC and broker latency.
- I/O queue depth and completion latency.
- Resource-limit events.
- Failed authorization requests.
- Reclaim, cancellation, and teardown duration.

## 14.2 Instrumentation levels

CIV SHOULD provide at least:

- **Off/minimal:** required security audit only; lowest performance overhead.
- **Standard:** bounded workspace metrics and lifecycle records.
- **Diagnostic:** detailed tracing, profiling, and additional integrity checks.

Instrumentation MUST NOT silently become part of the uninstrumented performance baseline. Diagnostic overhead MUST be measured and disclosed.

## 14.3 Debugger boundary

A debugger MUST require an explicit workspace-scoped capability. It MUST not gain access to unrelated processes, protected keys, host kernel memory, or another workspace's state.

For hardened cells, debugger communication SHOULD use an authenticated virtual debug channel. A guest's request to debug itself MUST NOT grant host-level debug authority.

---

# 15. FAILURE BEHAVIOR

| Failure | Required behavior |
|---|---|
| Policy compilation failure | Reject creation; expose reason |
| Required hardware feature unavailable | Reject strict profile; report available alternatives |
| Guest launch failure | Destroy partial cell and reconcile allocations |
| Native process crash | Terminate descendants according to policy; reclaim safely |
| Guest crash | Stop or reset the cell; invalidate old generations |
| Host broker crash | Revoke or suspend affected operations; restart only under lifecycle rules |
| Malformed guest request | Reject, account, and apply violation policy |
| Memory exhaustion | Reclaim permitted caches; reject/throttle/terminate by declared policy |
| I/O timeout | Do not assume device ownership has ended |
| IOMMU fault | Contain device/cell according to existing DMA policy |
| GPU/device loss | Revoke stale resources and use existing device recovery |
| Teardown race | Idempotent reaper; no double free or stale reuse |
| Supervisor restart | Reconstruct or safely reap workspaces from authoritative kernel state |

The supervisor MUST NOT be the sole keeper of security-critical ownership state. Kernel objects and existing subsystem managers remain authoritative for active mappings, capabilities, and resource ownership.

---

# 16. REQUIRED INVARIANTS

### Authority

- `SBX-001`: No workspace operation accesses a host object without valid authority.
- `SBX-002`: A workspace cannot derive greater authority than its authorized parent policy permits.
- `SBX-003`: Revoked workspace authority cannot authorize a new operation.
- `SBX-004`: Workspace identifiers and generations prevent stale-handle reuse.
- `SBX-005`: Exporting an artifact does not elevate its trust.

### Memory and virtualization

- `SBX-006`: Native sandbox code cannot access unmapped host or peer-workspace memory through ordinary architectural memory access.
- `SBX-007`: A guest physical page maps only to host memory assigned to that guest or an explicitly authorized shared immutable object.
- `SBX-008`: No guest mapping remains usable after completed revocation and required translation invalidation.
- `SBX-009`: A shared immutable page cannot be modified through any sandbox mapping.
- `SBX-010`: Memory cannot be reclaimed while a valid CPU, guest, DMA, or asynchronous reference remains.
- `SBX-011`: Control-plane overhead and workload memory are separately accounted.

### Execution and resources

- `SBX-012`: Sandbox code does not receive Deadline-class scheduling without normal authorization and admission.
- `SBX-013`: All descendants remain attributable to the owning workspace.
- `SBX-014`: Sandbox resource limits are enforced by the authoritative resource manager.
- `SBX-015`: A sandbox cannot consume another domain's protected reservations.
- `SBX-016`: Instrumentation overhead is measurable and bounded by its selected mode.

### I/O and lifecycle

- `SBX-017`: Every host interaction uses an authorized broker or device capability.
- `SBX-018`: Guest-provided addresses and lengths are validated before host access.
- `SBX-019`: Teardown does not release resources with outstanding valid references.
- `SBX-020`: Repeated cleanup is idempotent and logically releases each resource exactly once.
- `SBX-021`: A reset invalidates stale guest, queue, mapping, and capability generations.

### Assurance

- `SBX-022`: The declared isolation guarantee matches the selected backend and actual hardware enforcement.
- `SBX-023`: Unsupported security features are reported, not silently assumed.
- `SBX-024`: A hardened profile cannot silently fall back to native isolation.

---

# 17. FORMAL VERIFICATION AND TESTING

## 17.1 Formal models

Lean 4 SHOULD specify:

- Workspace identity and generation.
- Capability inheritance and attenuation.
- Resource-contract state.
- Backend-selection policy.
- Native workspace lifecycle.
- Guest-cell lifecycle.
- Guest memory ownership and mapping permissions.
- Artifact trust transitions.
- Teardown and reaping semantics.

TLA+ or an equivalent temporal model SHOULD cover:

- Creation versus cancellation races.
- Guest reset versus completion races.
- Capability revocation versus broker use.
- Supervisor failure and restart.
- I/O completion after workspace stop.
- Teardown with outstanding DMA.
- Concurrent reaping requests.

SMT and bit-vector reasoning SHOULD cover address arithmetic, bounds, page ranges, identifier generations, and request lengths.

Bounded model checking and fuzzing SHOULD explore malformed guest requests and lifecycle interleavings.

The formal model MUST not claim properties outside its hardware and implementation assumptions.

## 17.2 Security tests

Mandatory tests SHOULD include:

- Host-memory mapping rejection.
- Peer-workspace memory access rejection.
- Capability forgery and stale-generation rejection.
- Path traversal and symlink escape.
- Unauthorized device and network requests.
- Guest escape attempts against the hypercall and virtual-device interfaces.
- Malformed descriptors and queue entries.
- Integer overflow and boundary-length inputs.
- Repeated reset and teardown.
- DMA revocation and IOMMU invalidation failure.
- Artifact trust separation.
- Supervisor crash and recovery.

## 17.3 Performance tests

Native-backend measurements MUST include:

- Process/workspace startup overhead.
- CPU cycles per syscall or broker operation.
- Build and test throughput.
- Context-switch overhead.
- Memory overhead per workspace.
- Page-fault behavior.
- Filesystem and cache performance.
- Network and IPC overhead.

Hardened-backend measurements MUST additionally include:

- Cell creation and reset latency.
- vCPU entry/exit overhead.
- VM exits by reason.
- EPT/NPT translation and fault behavior.
- Guest memory overhead.
- Shared-page savings.
- Broker and paravirtual I/O latency.
- Build/test throughput relative to native execution.

All results MUST state hardware, firmware, microcode where relevant, kernel revision, compiler, backend, policy, instrumentation mode, workload, and trial methodology.

A maximum observed latency MUST NOT be represented as a proven worst-case bound.

---

# 18. PERFORMANCE ACCEPTANCE AND MEMORY EFFICIENCY

## 18.1 No invented universal target

The architecture MUST NOT specify a universal percentage of native performance or a fixed memory overhead before a working reference implementation and target hardware set exist.

Instead, CIV MUST establish baselines for each supported hardware profile and workload class.

## 18.2 Native backend acceptance

The native backend SHOULD have no mandatory per-instruction monitoring, no separate guest OS, no per-workspace permanent daemon, and no duplicate toolchain image.

Its measured overhead SHOULD be limited to the existing process isolation cost plus workspace-specific policy, accounting, and requested observability.

Any additional overhead MUST be attributable to a specific security or developer feature.

## 18.3 Hardened backend acceptance

The hardened backend SHOULD minimize guest startup and memory costs through:

- A minimal guest runtime.
- Shared immutable base pages.
- Demand allocation.
- Lazy second-level page-table population.
- Reuse of safe control-structure pools.
- Bounded paravirtual channels.
- Avoidance of unnecessary VM exits.
- No device emulation unless required by the selected profile.

Reuse MUST not allow stale guest state, identifiers, mappings, or secrets to cross workspace generations.

## 18.4 Host responsiveness

Under sandbox stress, CIV MUST measure and preserve the configured service guarantees for:

- Kernel-critical services.
- Admitted Deadline workloads.
- Interactive workloads under their declared policy.
- Other Fair groups under configured weights.

The sandbox SHOULD be throttled or rejected before it violates protected system reservations.

---

# 19. IMPLEMENTATION PHASING

The phases are an order of design and integration, not a requirement to rewrite existing components.

### Phase A: Inventory and baseline

- Map existing process, memory, capability, filesystem, scheduler, I/O, and device code to this specification.
- Measure current process startup, memory overhead, and syscall costs.
- Identify what existing application sandbox features can be reused.
- Define the first native profile's exact capability set.

**Exit:** Existing implementation mapping and performance baseline exist.

### Phase B: Native backend

- Implement workspace identity and generation.
- Implement workspace-scoped policy compilation.
- Reuse existing processes and address spaces.
- Integrate capabilities, filesystem view, resource accounting, and descendant tracking.
- Implement safe teardown and artifact provenance.

**Exit:** Native sandbox passes security, lifecycle, memory, and performance qualification.

### Phase C: Minimal virtualized cell

- Qualify VMX/EPT or SVM/NPT on reference hardware.
- Define the minimal guest runtime and guest ABI.
- Implement virtual CPU and guest memory lifecycle.
- Implement host/guest request and completion channels.
- Implement guest reset and reaping.

**Exit:** Hardened cell passes guest-memory isolation, host-broker validation, reset, and measured-overhead tests.

### Phase D: Developer workflows

- Integrate compiler and linker toolchains.
- Separate dependency fetching from untrusted build-script execution.
- Integrate tests, debugger, profiler, and crash reports.
- Add kernel-lab workflow.
- Add artifact export and trust status.

**Exit:** Real development workloads operate under declared backend and resource policies.

### Phase E: Hardware resource assistance

- Integrate qualified performance counters.
- Evaluate cache/memory-bandwidth controls where available.
- Evaluate SMT and CPU-shielding profiles.
- Add authorized device-lab support only after IOMMU and reset qualification.

**Exit:** Hardware features improve measured isolation or performance without weakening safety.

### Phase F: Assurance and optimization

- Complete formal models and implementation refinement evidence.
- Run adversarial guest and broker testing.
- Run lifecycle fault injection.
- Compare native and hardened performance.
- Optimize memory sharing and VM-exit paths.
- Publish per-hardware guarantee manifests.

**Exit:** Release claims match exact code, toolchain, hardware, firmware, configuration, and test evidence.

---

# 20. OPEN DESIGN DECISIONS FOR COLLABORATIVE WORK

The following decisions remain open deliberately. They should be resolved in design sessions with a stated owner, evaluation criteria, and evidence requirements.

| ID | Decision | Candidate directions | Main tradeoff |
|---|---|---|---|
| SBX-OD-001 | Minimal guest runtime | Tiny guest kernel; purpose-built execution monitor; reuse selected CIV runtime components | Attack surface versus compatibility and implementation cost |
| SBX-OD-002 | Workspace process model | One process group; multiple isolated process groups; one hardened cell per trust domain | Memory overhead versus cross-process isolation |
| SBX-OD-003 | Guest ABI | Minimal syscall ABI; paravirtual API; compatibility personality | Simplicity versus developer compatibility |
| SBX-OD-004 | Shared filesystem model | Brokered VFS; read-only base plus COW overlay; content-addressed workspace store | Memory/disk efficiency versus complexity |
| SBX-OD-005 | Dependency strategy | Shared immutable cache; per-workspace cache; hybrid | Cache reuse versus provenance and isolation |
| SBX-OD-006 | Default backend policy | Native for trusted project code; hardened for untrusted build steps; stricter profile-wide policy | Speed versus host-kernel exposure |
| SBX-OD-007 | Guest reset model | Destroy/recreate; snapshot restore; generation-based reusable cell | Startup speed versus stale-state risk |
| SBX-OD-008 | Debugging | Native debugger interface; virtual debug channel; both | Visibility versus attack surface and overhead |
| SBX-OD-009 | GPU development | Native mediated Vulkan; software rendering in guest; later mediated GPU | Performance versus device isolation complexity |
| SBX-OD-010 | Network interface | Offline by default; brokered dependency fetch; endpoint policy | Security versus build convenience |
| SBX-OD-011 | Deterministic replay | None initially; syscall/event recording; broader replay model | Memory/CPU overhead versus reproducibility |
| SBX-OD-012 | Memory pressure | Reclaim guest pages; swap; terminate cell; hybrid | Responsiveness versus complexity and predictability |
| SBX-OD-013 | Per-cell vCPU policy | Dynamic vCPU count; fixed cap; scheduler-managed demand | Throughput versus overhead and contention |
| SBX-OD-014 | Hardware passthrough | Prohibited initially; qualified device-lab only; per-device policy | Functionality versus attack surface |
| SBX-OD-015 | High-assurance profile | Core isolation; SMT restriction; cache partitioning where supported | Leakage reduction versus hardware utilization |

---

# 21. COMPONENT REGISTRY

| Component ID | Component | Priority |
|---|---|---|
| `CIV-DEV-SBX-001` | Sandbox Supervisor | Critical |
| `CIV-DEV-SBX-002` | Workspace Manager | Critical |
| `CIV-DEV-SBX-003` | Policy Compiler | Critical |
| `CIV-DEV-SBX-004` | Backend Selector | Critical |
| `CIV-DEV-SBX-005` | Native Cell Manager | Critical |
| `CIV-DEV-SBX-006` | Virtual Cell Monitor | High |
| `CIV-DEV-SBX-007` | Capability Broker | Critical |
| `CIV-DEV-SBX-008` | Resource Contract Adapter | Critical |
| `CIV-DEV-SBX-009` | Artifact and Provenance Manager | High |
| `CIV-DEV-SBX-010` | Developer Observability Adapter | Medium |
| `CIV-DEV-SBX-011` | Cell Reaper | Critical |
| `CIV-DEV-SBX-012` | Sandbox Qualification Suite | Critical |

Every component MUST satisfy CIV's component-completeness rule: specification, ownership, interfaces, invariants, failure behavior, complexity, tests, verification evidence, and implementation status.

---

# 22. RELEASE ACCEPTANCE REQUIREMENTS

A release claiming support for `CIV-DEV-SANDBOX-001` MUST demonstrate:

1. Native backend runs user code without a per-workspace guest operating system.
2. Native backend enforces capability, address-space, filesystem, network, device, and resource restrictions.
3. Native backend clearly reports that the host kernel remains in its TCB.
4. Hardened backend uses qualified VMX/EPT or SVM/NPT support where advertised.
5. Guest memory cannot map unauthorized host physical memory under the verified model and implementation.
6. Guest/host interfaces validate every request and shared-memory range.
7. VM exit and broker overhead are measured.
8. Shared immutable pages are accounted separately from private pages.
9. Workspace control-plane overhead is separately measured from workload consumption.
10. Resource limits are enforced through existing authoritative managers.
11. Sandbox workloads cannot acquire Deadline class without normal RTIF admission.
12. Device passthrough is unavailable by default.
13. Any passthrough profile uses existing IOMMU/DMA and reset-containment contracts.
14. Teardown preserves in-flight I/O and DMA safety.
15. Workspace generations invalidate stale handles and mappings.
16. Exported artifacts remain untrusted until separately verified and authorized.
17. Supervisor failure cannot silently free live resources or revive stale authority.
18. Security and performance tests pass for the exact declared backend and hardware profile.
19. Unsupported hardware guarantees are reported accurately.
20. No strict hardened profile silently falls back to native execution.

A release MAY support only the native backend initially. It MUST identify the missing hardened guarantees rather than imply that they exist.

---

# 23. FINAL DESIGN POSITION

CIV-DEV-SANDBOX-001 SHOULD be built around one workspace and policy architecture with multiple execution backends.

The low-overhead native backend reuses CIV's existing process and kernel infrastructure. The hardened backend uses hardware virtualization and a minimal guest runtime only when the stronger boundary is justified.

Hardware support is used to enforce memory isolation, reduce translation overhead, constrain device DMA, strengthen control-flow protections, and measure or mitigate resource interference. Optional hardware facilities are discovered and qualified rather than assumed.

Memory efficiency comes from shared immutable objects, copy-on-write, demand allocation, minimal guest state, bounded metadata, and explicit separation of sandbox overhead from developer workload memory.

Performance comes from native instruction execution, avoiding unnecessary VM exits, reusing existing kernel services, minimizing copies, and keeping supervision off hot paths.

Security comes from default-deny capabilities, hardware-enforced address-space boundaries, a small virtualization monitor, brokered host access, strict device policy, lifecycle-safe revocation, and explicit TCB boundaries.

**The target is not the most isolated sandbox regardless of cost. It is the strongest isolation that the selected workload requires, enforced with the least additional CPU and memory overhead that the hardware and threat model permit.**

---

# 24. TECHNICAL REFERENCES

The following references inform hardware mechanisms discussed in this design. They do not establish that a given CIV target machine supports a feature; CIV must perform runtime discovery and hardware qualification.

- [AMD64 Architecture Programmer's Manual, Volume 2: System Programming](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf) — paging, privilege, SVM, nested paging, and processor system programming.
- [Intel Virtualization Technology for Directed I/O Architecture Specification](https://cdrdv2-public.intel.com/671081/vt-directed-io-spec.pdf) — DMA remapping, device assignment, and interrupt remapping.
- [Intel Control-Flow Enforcement Technology and speculative-execution guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/hardware-behavior-related-to-speculative-execution.html) — CET shadow stack and indirect branch tracking.
- [Linux kernel documentation: Memory Protection Keys](https://www.kernel.org/doc/html/latest/core-api/protection-keys.html) — PKU/PKRU semantics and limitations relevant to treating protection keys as defense in depth.
- [Intel Resource Director Technology](https://www.intel.com/content/www/us/en/architecture-and-technology/resource-director-technology.html) — cache and memory-bandwidth monitoring and allocation capabilities.
- [Linux kernel documentation: x86 resctrl](https://www.kernel.org/doc/html/v6.3/x86/resctrl.html) — OS-facing resource-control concepts and feature discovery.
