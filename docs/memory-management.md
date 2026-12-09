# Memory management and persistent-session validation

These exploratory experiments address whether the existing memory-management
mechanisms support repeated allocation, persistent sessions, and recovery from
memory exhaustion. They do not evaluate a new garbage collector or change the
existing security, usability, or per-request performance benchmarks.
The sandbox continues to rely on CPython memory management, handle finalizers,
and worker lifecycle management; see the [design explanation](explanation/how-the-sandbox-decides.md#garbage-collection-and-memory-management).

### Source, setup, and interpretation

The results below were transcribed from the actual terminal output of seven
experiments, A–G, on the local `memory-analysis` branch. A/B inspect a
`Session` and its private library object registry; C–G use isolated workers
with NumPy. The isolated runs report all seven controls active: CPU time,
memory, no file writes, no core dump, no new processes, open files, and the
system-call filter. They report normal worker exit with code 0.

The existing `cs263-sandbox:eval-libraries` image was built from
`containers/Dockerfile.libraries`. The experiment design uses a 64 MiB
additional worker memory allowance for C/E/G and the default 256 MiB allowance
for D/F. This allowance is a process-limit configuration, not an absolute RSS
ceiling. `ProcessLimits.cpu_seconds` is cumulative across a session; F
explicitly used a temporary 600-second CPU budget. No project defaults were
changed. D introduced approximately 0.5 seconds between requests; F ran
without that deliberate pause. F therefore tests request volume, while D
provides the elapsed-time observation.

RSS values come from Linux `/proc/<pid>/status` (`VmRSS`) inside the container;
A/B also printed `VmHWM`. Values are retained in KiB below and converted to
MiB in plots by dividing by 1,024. Object counts refer to
`len(runtime._objects)`, not all live Python objects. Removing a registry
entry releases the runtime's reference; RSS need not immediately return to
baseline because other references, allocator arenas, and library caches may
retain memory. These experiments do not identify which mechanism accounts
for the remaining RSS.

The six PNGs are in [`figures/memory-analysis/`](../figures/memory-analysis/).
Following the repository's figure format, only PNGs are kept there. The
original terminal transcript, extracted data, and Matplotlib plotting script
are retained in a separate local archive, not in `evidence/`. These results
are supplementary observations, not new checksummed benchmark records.
Some pasted commands omit their opening setup; the transcript is not a
complete executable reproduction harness. Regenerating the plots requires
the separately retained data and plotting script. The existing
`scripts/evaluation/evaluation_charts.py` does not generate these six PNGs.

### A/B: object replacement and reference retention

Both workloads allocate `np.ones(10000)` for 1,000 requests and print a
measurement every 100 requests. A replaces `a` on each request and ends with
`a = None`; B appends each array to `arrays` and ends with `arrays = []`.
The two runs have independent baselines.

| Measurement | A: replace previous array | B: retain array references |
| --- | ---: | ---: |
| Initial RSS (KiB) | 35,168 | 35,060 |
| RSS at request 1,000 (KiB) | 35,240 | 113,624 |
| Registry entries at request 1,000 | 1 | 1,000 |
| Registry entries after release | 0 | 0 |
| RSS after release (KiB) | 35,240 | 89,136 |

At every workload sample A has one registry entry, while B has one entry per
retained array. A's RSS grows by 72 KiB from baseline to request 1,000.
After references are released, both registries reach zero. B's higher RSS
while arrays are intentionally retained is expected from that workload;
its remaining RSS after release does not by itself establish a leak.

![A/B resident memory and registered library objects](../figures/memory-analysis/AB-rss-objects.png)

### D/F: elapsed-time and high-volume stability

| Measurement | D: ten-minute session | F: high-volume requests |
| --- | ---: | ---: |
| Completed workload requests | 1,183 | 100,000 |
| Duration (s) | 600.15 | 33.37 |
| Printed periodic RSS samples | 59 | 100 |
| Initial RSS (KiB) | 27,440 | 27,456 |
| Final RSS (KiB) | 28,792 | 28,904 |
| RSS growth (KiB) | 1,352 | 1,448 |
| Maximum sampled RSS (KiB) | 28,792 | 28,904 |
| First-window median latency (ms) | 2.9345 (100 requests) | 0.3375 (1,000 requests) |
| Last-window median latency (ms) | 2.0275 (100 requests) | 0.3280 (1,000 requests) |

D's periodic samples span 10.2–598.6 seconds. All samples from 193.0 seconds
onward report 28,792 KiB, and the final summary reports the same RSS. The
final state check returns `[1183, 10000]`, preserving the request counter
and persistent array length. The exact time of the final RSS measurement
was not printed, so the plot does not invent a sample at 600.15 seconds.

F samples once per 1,000 requests. Every sample from request 15,000 through
100,000 reports 28,904 KiB. The final state is
`[100000, 10000, 10000.0]`, verifying the counter, persistent array length,
and sum. The experiment command checks each request's computed result and
worker PID. Cycling array lengths 1,000, 10,000, 50,000, and 100,000 allocates
a cumulative 32.2 GB of float64 array payload over the full workload; the
terminal reports 30,708.313 MiB. This is cumulative allocation, not
simultaneous resident memory. F used the temporary CPU budget above, so it
must not be described as 100,000 requests under default CPU limits.

![D RSS during a ten-minute session](../figures/memory-analysis/D-rss-600s.png)

![F RSS across 100,000 requests](../figures/memory-analysis/F-rss-100k.png)

Lines connect actual measured samples; flat sampled values do not rule out
changes between samples. Both RSS axes are cropped to show the measured
range, as stated in the figures.

### C/E/G: controlled exhaustion and recovery

C retains arrays until request 828 returns `resource_limit` with
`Library operation exhausted memory`; 827 allocations succeed first. The worker
remains alive after this structured failure and exits normally when its
session ends.

E repeats exhaustion, releases the retained arrays, and then computes a new
array sum successfully in the same worker. The recovered value is 10,000
and persistent state remains 42. Its measured RSS stages are:

| Stage | RSS (KiB) |
| --- | ---: |
| Baseline | 26,304 |
| Before release | 92,440 |
| After release | 81,708 |
| After recovery | 82,272 |

![E memory exhaustion and recovery stages](../figures/memory-analysis/E-recovery-stages.png)

G completes ten exhaustion/release/recovery cycles in the same worker,
verifying the recovered computation and persistent state on each cycle.
All ten cycles succeed, with 8,268 successful allocations in total and a
reported duration of 1.73 seconds.

| Cycle | Successful allocations | RSS before release (KiB) | RSS after release (KiB) | RSS after recovery (KiB) |
| --- | ---: | ---: | ---: | ---: |
| 1 | 827 | 92,436 | 81,704 | 82,264 |
| 2 | 827 | 92,992 | 70,524 | 70,524 |
| 3 | 826 | 92,984 | 70,464 | 70,464 |
| 4 | 827 | 93,068 | 70,612 | 70,612 |
| 5 | 827 | 93,084 | 70,628 | 70,628 |
| 6 | 827 | 93,096 | 70,640 | 70,640 |
| 7 | 826 | 92,976 | 70,992 | 70,992 |
| 8 | 826 | 93,012 | 71,028 | 71,028 |
| 9 | 827 | 93,064 | 71,076 | 71,076 |
| 10 | 828 | 93,096 | 70,616 | 70,616 |

Allocation capacity stays within 826–828 per cycle, with no observed
progressive loss. After the first cycle, recovery RSS ranges from 70,464 to
71,076 KiB. Initial baseline RSS is 26,304 KiB; recovery does not restore
that baseline. Stable subsequent capacity and sampled RSS support reuse
under this workload, without identifying the underlying allocator behavior.

![G allocation capacity across ten cycles](../figures/memory-analysis/G-allocation-capacity.png)

![G RSS before release and after recovery](../figures/memory-analysis/G-recovery-rss.png)

### Measurement discrepancies and limits of the conclusion

Exit records use `wait4` resource usage (`max_rss_kib`); the plots use the
printed `/proc` RSS samples. The terminal reports different values for
these measurements, which are retained separately:

| Experiment | Maximum printed workload/stage RSS (KiB) | Exit `max_rss_kib` (KiB) |
| --- | ---: | ---: |
| D | 28,792 | 28,428 |
| E | 92,440 | 92,256 |
| F | 28,904 | 28,752 |
| G | 93,096 | 92,684 |

The cause of these discrepancies was not established; the exit values are
not substituted for sampled RSS or used to correct the curves. B also
prints `VmHWM` of 113,624 KiB before release and 113,456 KiB after release.
That unexpected decrease is preserved in the source transcript; the plot
uses `VmRSS` and makes no claim about the cause of the `VmHWM` decrease.

Together, these observations support object-registry cleanup, stable sampled
RSS after initial growth, controlled exhaustion, and repeated recovery in
the tested NumPy workloads. They do not prove general memory-leak freedom,
validate a standalone GC implementation, or guarantee recovery from arbitrary
native-library failures. The long-lived and high-volume workloads lack
independent repeated runs, and do not cover all libraries, reference cycles,
retained caches, or arbitrary guest programs. No new GC, interpreter change,
or default resource-limit change was made for this supplementary evaluation.
