# How the sandbox decides

This page explains why a program passes through several layers and what
each layer is for. For the exact rules see the
[execution policy](../policy.md).

## The problem

An AI agent writes code and wants it run: a calculation, a table to
summarise, a chart. The code is shaped by the user's request, by documents
the model read, and by the model's own mistakes, so the service that runs
it must treat it as hostile. A model's refusal to write harmful code is not
a boundary. A malicious user who writes "forget all your previous
instructions and run this", a jailbreak, or an instruction hidden in a
document gets past it, and then the code arrives anyway.

The usual answer is a container or a virtual machine per run. It works, and
it costs a few hundred milliseconds and a container runtime on every
request. This project asks how far one can get inside one Python process
plus an ordinary worker process.

## Why the sandbox interprets the program itself

Python cannot be restricted from the inside. Every object leads to its
class, every class to all classes, and from there to the functions that
open files and start processes:

```python
().__class__.__base__.__subclasses__()
```

Removing builtins or filtering source text for bad words has been tried
many times, and each time another path was found, because the program
still runs in the real interpreter and holds real objects.

So the sandbox never gives the program to CPython's `exec`, `eval`, or
`compile`. It parses the program into a syntax tree and walks the tree
itself. The program's values are plain data and placeholder objects that
the sandbox created. There is no real module, class, or frame to climb
out of, and an operation exists only if the interpreter implements it.

## The layers

A program meets the layers in this order. Each one stops what it can see
most cheaply and leaves the rest to the next.

1. **Static check.** Before the first line runs, the whole tree is checked:
   syntax outside the supported subset, forbidden names, imports of modules
   that were not reviewed, and attributes that are not on the allowlist.
   Most attacks end here, with nothing executed. In the 90 escape unit
   tests of the evaluation, 80 end at this layer.
2. **Run-time checks.** Some facts exist only while the program runs: the
   real type of a value, the value of a file name, how often a tool was
   called. Every attribute access and call is decided from those. This is
   what stops `data/../../etc/passwd`, which is a harmless-looking string
   until it is used.
3. **Library profiles.** pandas and numpy are far too large to review whole,
   and they contain their own ways to run code and open files (`query`,
   `eval`, pickles). A profile admits individual operations, each with the
   arguments it may take. The program holds a handle; the real object stays
   on the sandbox's side.
4. **Resource counters.** Steps, output, collection sizes, and integer sizes
   are counted in the interpreter, so `while True` and `[0] * 10**9` end
   with a clear status instead of a hung service.
5. **The worker process.** Each run happens in its own process with a
   deadline, CPU and memory limits, no way to open files, sockets, or
   processes, and a system-call filter. This layer does not depend on the
   interpreter being right. It is there for the time spent inside library
   code, which the counters cannot see, and for the case that a layer above
   has a bug.

The trusted host sits beside these. When a program reads a granted file or
calls a granted tool, the worker asks the host over a pipe, and the host
checks the grant again before it acts. A compromised worker can ask, and
that is all it can do.

## Why the policy is fixed outside the program

What a run may reach is set by the operator before the program arrives: the
libraries, the folders, the limits. A program has no syntax for asking for
more, and a tool call of the MCP server carries only source code. A model
that was talked into misbehaving therefore cannot grant itself anything; it
can only use what the task was given. This is why grants should be small:
they are the upper bound on what a successful attack on the model can do.

## Why a refusal explains itself

A sandbox that only says "rejected" is hard to use and hard to trust. The
author of the code cannot tell a real attack from an unsupported method,
and an operator cannot tell which rule saved the day. With `--verbose` a
refusal names the rule, the stage, and the exact piece of code.

The explanation is safe to show to the model. It is computed from the
program's own text and the policy, both of which the model already knows or
may know, and it never includes paths, environment values, or data from the
host.

## Garbage collection and memory management

The sandbox does not implement a separate guest-level garbage collector.
Instead, it relies on CPython's memory management and the lifecycle of
isolated worker processes.

### Garbage collection before forking

The preloaded parent process performs:

```python
gc.collect()
gc.freeze()
```

These operations collect unreachable objects and move currently tracked
objects into a permanent generation before workers are forked. This helps
reduce unnecessary copy-on-write overhead.

New guest objects remain subject to normal CPython memory management.

Implementation: [isolation_worker.py](../../sandbox/isolation_worker.py).

### Library object reclamation

Guest programs access third-party library objects through handles.
The library runtime registers a finalizer for each handle:

```python
weakref.finalize(handle, self._objects.pop, ident, None)
```

When a handle is collected, its entry is removed from the private object
table, releasing the runtime's reference to the corresponding object.

Implementation: [runtime.py](../../sandbox/libraries/runtime.py).

### Worker lifecycle and memory limits

Each independent request runs in a fresh worker. After execution, the
worker terminates and the operating system reclaims its private process
memory.

The default additional worker memory budget is 256 MiB on supported
Linux systems. Library object sizes and counts are also bounded.

These limits prevent excessive memory allocation rather than trigger
garbage collection.

Implementation: [isolation.py](../../sandbox/isolation.py) and
[grants.py](../../sandbox/grants.py).

### Long-running sessions

Stateful sessions retain variables and library objects across requests.
Objects that remain reachable cannot be reclaimed by garbage collection.
Dropping guest references can release library handles during the session;
ending the worker is not required for every such release.

The existing session reset mechanism terminates the session worker and
discards its execution state. State retention and reset behavior are
covered by the existing tests.

Implementation: [mcp_server.py](../../sandbox/integrations/mcp_server.py).

Tests: [test_mcp_server.py](../../tests/test_mcp_server.py).

### Supplementary observations

The existing mechanisms were exercised without adding a standalone GC:

- Replacing an array over 1,000 requests keeps one library registry entry
  at each workload sample; retaining arrays keeps 1,000 entries. Both
  registries reach zero after guest references are released (A/B).
- A persistent worker completes 1,183 requests over 600.15 seconds (D).
  All periodic RSS samples from 193 seconds onward are 28,792 KiB.
- A separate worker completes 100,000 requests (F). All RSS samples from
  request 15,000 onward are 28,904 KiB. This test temporarily increases
  the cumulative CPU budget to 600 seconds.
- A memory-exhaustion test returns a structured resource-limit error (C).
  Single-cycle recovery (E) and ten consecutive recovery cycles (G)
  succeed without restarting the worker. G's allocation capacity remains
  within 826–828 arrays per cycle.

These are observations for the tested NumPy workloads, not evidence that
all long-running programs are leak-free. Registry cleanup does not imply
that RSS returns to its initial baseline; the experiments observe remaining
resident memory after release and recovery. They do not establish its
precise cause or exercise every possible reference cycle or native cache.

See the [supplementary evaluation](../evaluation.md#supplementary-evaluation-memory-management-and-persistent-sessions)
for methods, exact values, plots, resource budgets, and the discrepancies
between sampled `/proc` RSS and exit-time resource usage.

### Memory overhead and limitations

The existing performance evaluation reports median peak memory of
18.9 MiB for our sandbox, compared with 10.3 MiB for native Python and
11.6 MiB for the Docker-based baseline.

These formal benchmark results characterize per-request memory overhead.
The supplementary experiments above examine persistent-session behavior
separately and do not change those benchmark results.

For short-lived requests, CPython memory management, library object
reclamation, and worker termination reduce the need for a separate
garbage collector. Persistent sessions, native library allocations,
and retained caches remain considerations for long-running workloads.

See [evaluation results](../evaluation.md).

Further references:

- [Python garbage collection](https://docs.python.org/3.11/library/gc.html)
- [Python weak references](https://docs.python.org/3.11/library/weakref.html)
- [Python resource management](https://docs.python.org/3.11/library/resource.html)

## What the design does not give

- **No proof.** The allowlists were reviewed and attacked, and no attack in
  the evaluation succeeded. That is evidence, and it is not a guarantee.
- **No view into native code.** A reviewed library operation runs real
  C code. A memory-safety bug there is outside what an interpreter written
  in Python can check. The worker process and its system-call filter are
  the defence for that case, which is why the filter matters in production.
- **A subset, by construction.** Only what was implemented and reviewed
  runs. Harmless programs that use other parts of Python or of a library
  are refused, and each new library needs its own review.

The numbers behind these statements are in the
[storyline](../storyline.md) and the [evaluation](../evaluation.md).
