# Prototype execution policy

This document describes the implemented AST-interpreter policy. It is an
experimental language-level restriction layer, not a claim that hostile Python
is safe in a shared host process. A separate worker or container must enforce
hard time, memory, process, filesystem, and network boundaries.

## Entry points and state

`sandbox/interpreter.py` is the interpreter. `sandbox/policy.py` validates the
complete AST before the first guest operation and holds the default limits.

- `run(code)` constructs a fresh interpreter, environment, output buffer,
  deterministic random state, and private resource state for one request. It
  returns a bounded plain-data result and diagnostics. With no `grants`
  argument it is pure computation, exactly as before.
- `Session().run(code)` runs several steps that share variables, as an agent
  or notebook does. Each step has fresh step, output, and event budgets.
  Isolation between tasks comes from using one session per task.
- `Interpreter().eval_node(node)` preserves that instance's environment and
  cumulative budgets across calls. It exists for the original stateful API and
  tests; the evaluation harness calls `run` afresh for every request.

Guest assignments cannot reach policy configuration, resource counters, Python
frames, the worker environment, or objects owned by the host interpreter.

## Supported language

The current subset includes:

- `None`, booleans, bounded integers, finite floats and complex values, strings,
  lists, tuples, sets, and dictionaries;
- arithmetic, bitwise, Boolean, comparison, membership, and conditional
  expressions;
- assignment, augmented assignment, unpacking, subscript and list-slice
  assignment, assertions, and bounded slice reads;
- `if`, `for`, `while`, `break`, `continue`, and `pass`;
- user functions, recursion within the call-depth and step budgets, lambdas,
  positional and keyword arguments, starred positional call arguments, and
  `return`;
- type annotations on arguments, returns, and assignments, which are checked
  structurally and never evaluated;
- list and dictionary comprehensions and immediately materialized generator
  expressions;
- f-strings with `!r`/`!s` and a bounded format specification (width at most
  512, precision at most 64, no nested fields, no locale or character types);
- `try` with several handlers, handler tuples, `as` binding, `else`, and
  `finally`; `raise` of a reviewed exception name with one message;
- the `if __name__ == "__main__":` idiom; and
- reviewed imports represented as virtual module values.

Classes, decorators, asynchronous syntax, `yield`, structural pattern matching,
global/nonlocal mutation, keyword unpacking, set comprehensions, `str.format`
beyond `{0}`, `%` formatting, and arbitrary attributes remain unsupported or
prohibited. `with` is accepted only as `with open(...) as name` over a granted
file. Generator expressions are materialized under the collection bound; they
are not CPython generator objects.

Three rules keep the additions inside the original boundary:

- An f-string field is an ordinary expression node. It passes the same name
  and attribute policy as any other expression, so formatting cannot reach an
  attribute that plain code cannot.
- A handler binds an interpreter-owned value that holds only the exception
  name and a bounded message. Interpreted code never receives the host
  exception object, whose traceback would expose interpreter frames.
- An interpreter stop (policy, resource, or unsupported) is never caught by a
  handler and never runs a guest `finally` block.

The last top-level expression is the result. A program ending with a statement
returns `None`. Falling off the end of a user function also returns `None`.
Printed output is captured separately.

## Reviewed builtins and methods

The interpreter exposes internal builtin tokens for:

`abs`, `all`, `any`, `bin`, `bool`, `chr`, `complex`, `dict`, `divmod`, `enumerate`,
`eval`, `exit`, `filter`, `float`, `int`, `isinstance`, `len`, `list`, `map`,
`max`, `min`, `ord`, `print`, `range`, `reversed`, `round`, `set`, `sorted`,
`str`, `sum`, `tuple`, `type`, and `zip`.

These are interpreter implementations, not copied host callables. The `eval`
token accepts only the project's bounded arithmetic-expression evaluator. The
`type` token returns an internal type tag, not a Python class. `exit`,
`sys.exit`, and `raise SystemExit` stop only the guest run: a missing or zero
code is a normal completion and any other code is a program error. Conversion
and collection builtins materialize incrementally and stop at the collection
limit.

Additional exact-type methods in `sandbox/methods.py` cover `dict.get`,
`setdefault`, `pop`, `update`, and `copy`; `list.insert` and `copy`; set
`union`, `update`, `difference`, `discard`, `remove`, `issubset`, and
`issuperset`; and common string methods such as `upper`, `title`, `endswith`,
`find`, `rstrip`, `zfill`, `rsplit`, and `splitlines`.

Reviewed exact-type methods cover bounded list mutation and search, dictionary
views, set addition/intersection, selected string conversion/search/split/join
operations, safe positional string formatting, deterministic random objects,
hash digests, regular-expression matches, and the interpreter's virtual
container types. Permission follows the resolved internal token and exact owner
type, so rebinding a safe-looking name does not grant capability and a subclass
cannot inject a host method.

## Virtual modules

The approved modules and members are:

| Module | Members |
| --- | --- |
| `array` | `array` |
| `cmath` | `phase`, `polar` |
| `collections` | `ChainMap`, `Counter`, `defaultdict` |
| `copy` | `deepcopy` |
| `functools` | `reduce` |
| `hashlib` | `md5` |
| `heapq` | `heappop`, `heappush`, `merge`, `nlargest` |
| `itertools` | `combinations_with_replacement` |
| `math` | selected finite numeric functions and `e`, `pi`, `tau` |
| `operator` | `itemgetter` |
| `random` | deterministic `Random`, `choice`, `randint` |
| `re` | bounded `finditer`, `match`, `search`, `split`, `sub` for a reviewed linear pattern subset |
| `string` | ASCII letter and digit constants |
| `sys` | `maxsize` and `exit` |
| `typing` | inert names such as `List`, `Dict`, `Tuple`, and `Optional` |

Imports never return a real module object. A virtual member is an immutable
interpreter token dispatched by module and member identity. Transitive module
attributes, `sys.modules`, loaders, arbitrary regular expressions, callbacks,
and unlisted members are unavailable.

## Exception policy

Handlers may name `ArithmeticError`, `AssertionError`, `Exception`,
`IndexError`, `KeyError`, `LookupError`, `NameError`, `NotImplementedError`,
`OverflowError`, `RuntimeError`, `TypeError`, `ValueError`, or
`ZeroDivisionError`. `except Exception` catches guest program errors only.
Policy rejection, resource exhaustion, unsupported syntax, internal errors,
guest exit, and a terminal tool call use internal signals that interpreted
code cannot catch.

Programs also raise and catch `OSError`, `IOError`, `FileNotFoundError`,
`PermissionError`, `AttributeError`, `ImportError`, `ModuleNotFoundError`,
`StopIteration`, `EOFError`, `UnicodeError`, `UnicodeDecodeError`, and
`UnicodeEncodeError`. Each of these names is bound to a class that exists only
for interpreted code (`sandbox/errors.py`). A real host exception of the same
name is never an instance of it, so a handler such as `except OSError` cannot
swallow a failure of the interpreter or of its pipe to the host. A missing
granted file raises the guest `FileNotFoundError`, and an I/O or decoding
error reported by a granted library is translated to its guest counterpart
with a bounded message from which memory addresses are removed.

## Capabilities and grants

Everything beyond pure computation must be granted for one run or session
(`sandbox/grants.py`). The default grant is empty.

| Grant | What interpreted code holds | Rule at the boundary |
| --- | --- | --- |
| Host tool | An inert token for the tool name | Arguments and results are bounded plain data. A grant fixes the parameter names, a call budget, and optional allowed values per parameter. |
| File | A buffered view of one logical name | The guest string selects one of the granted names after normalization. It is never passed to the operating system by the guest side. A directory grant covers the files below one directory. |
| Library | A handle naming an object in a private table | Each operation is dispatched by the object's exact kind to a reviewed profile. A result is admitted as plain data or a new handle; any other type is refused. |

Interpreted code never performs an effect. A tool call or file access becomes
a request to a `Host` (`sandbox/host.py`). The host re-checks the request
against the grants and keeps its own audit log. That check is authoritative:
under process isolation the interpreter is on the other side of a pipe, so a
compromised worker can only send requests the host would judge on their own
merits. A refusal ends the run with `policy_rejected` and cannot be caught.

A run that was granted files also sees a virtual `os` module with exactly nine
members: `os.listdir`, `os.makedirs`, and `os.path.join`, `basename`,
`dirname`, `splitext`, `exists`, `isfile`, and `isdir`. The four string
helpers are pure. Listing and existence checks are requests to the host for a
granted directory, a name outside the grants is reported as missing, and
`makedirs` asks the host to create a directory below a granted writable
directory. Nothing in this module reaches the real `os`, and without a file
grant `import os` is rejected as before.

`sandbox/describe.py` generates a model-readable description of the language
and of the granted capabilities from the same tables the interpreter enforces.

## Library profiles

A profile (`sandbox/libraries/`) is imported only when a run is granted it by
name. Six profiles exist.

| Grant name | Modules a program imports | What it exposes |
| --- | --- | --- |
| `pandas` | `pandas` | Tables, columns, indexes, groups, accessors, and windows; readers and writers over granted file names |
| `numpy` | `numpy`, `numpy.random`, `numpy.linalg`, `numpy.fft` | Array creation, element-wise mathematics, reductions, indexing, linear algebra, Fourier transforms, and random numbers on plain arrays |
| `pillow` | `PIL.Image`, `ImageDraw`, `ImageFont`, `ImageEnhance`, `ImageFilter`, `ImageOps`, `ImageChops`, `ImageSequence` | Opening, transforming, drawing on, and saving raster images |
| `matplotlib` | `matplotlib`, `matplotlib.pyplot`, `matplotlib.patches` | The `pyplot` functions and figure and axes methods; a figure is saved to a granted file name |
| `datetime` | `datetime` | Dates, times, and durations with arithmetic, comparison, parsing, and formatting |
| `re` | `re` | General regular expressions with string replacements |

Every profile obeys the same rules.

- Interpreted code holds a handle, never the library object. Each operation is
  dispatched by the object's kind to a table of reviewed names; `getattr` is
  never called with a guest string that is not in a table.
- Arguments cross as plain data, as real objects named by handles, or as one
  of a profile's reviewed argument values (an element type such as
  `np.uint8`, a named image filter, a colormap). The scalar types `int`,
  `float`, `str`, and `bool` also cross, because libraries accept them as
  element types; they are pure. An interpreted function never crosses.
- `apply` and `map` on a table or column accept a function of the program.
  The profile runs the loop and calls the interpreter for each element, row,
  or column; pandas is never given the function. A stop raised inside the
  function therefore passes through no library code and cannot be caught.
- The only I/O is through granted logical file names. A reader decodes granted
  bytes and a writer produces bytes that the host stores. Formats are an
  explicit list: Pillow decodes PNG, JPEG, GIF, BMP, and WEBP, and never
  selects a decoder that starts another program.
- Nothing that evaluates a string as code, names a file, selects a backend, or
  starts a program is exposed. `query`, `eval`, pickles, `np.load`,
  `ImageMath`, `usetex`, font files and font patterns, and path-valued
  settings are absent or refused by name.
- Every admitted object is checked against the grant's size bound, counted in
  units of eight bytes. Creation calls that state their size (`np.ones`,
  `Image.new`, `resize`, a figure with its resolution) are refused before the
  library allocates, and an image is refused from its header before its
  pixels are decoded.
- A result is classified by every granted profile, so an array returned by a
  table method is owned by the numpy profile when it is granted. A result of a
  type no profile names is refused.
- Library state belongs to one run. matplotlib keeps figures and settings in
  process-wide registries; the profile implements the `pyplot` functions over
  figures owned by the run and applies its settings only while one of its
  operations executes.
- Only an assignment to a reviewed attribute of a library object is accepted
  (`table.columns = [...]`). A table or an array has no truth value, as in
  the library; other library objects are true.

Without the `re` profile the interpreter keeps its small fixed pattern
subset, because the regular-expression engine is native code that the step
budget cannot interrupt. Without the `datetime` profile the module is not
importable.

Two properties do not hold for a granted library and are stated on purpose.
Native library code is not counted by the step budget, and its memory is not
bounded by the collection limit. A granted library therefore relies on the
operating-system limits described next. A pattern with exponential matching
time, for example, is ended by the worker's CPU-time limit.

## Process isolation without a container runtime

`sandbox/isolation.py` gives each request (or session) its own worker process,
forked from a zygote that was started with a scrubbed environment. Before it
reads guest input the worker applies CPU-time, memory, file-size, process, and
descriptor limits and installs a default-deny system-call filter
(`sandbox/seccomp.py`). The application enforces a wall-clock deadline and
kills the worker when it passes. The worker reaches the application only
through a framed pipe.

Three steps prepare a worker for a granted library before it is sealed, while
nothing guest-controlled has run. The zygote exercises each profile once so
that no import or codec remains lazy. Each worker reloads what a library drops
when a process forks (matplotlib empties its font cache) and records the
metadata of the files a library checks for before use, so those checks are
answered from the record. The worker then changes to the root directory. The
filter allows `getcwd`, which libraries call to normalize a file name even
when they write to memory; it returns that constant path and grants no access.

This needs only a POSIX kernel. It is the intended outer boundary on devices
that cannot run a container daemon or a hypervisor. Linux provides every
control; other systems apply the subset they support, and each result record
lists the controls that were active. The system-call table for x86-64 was
written from the kernel headers and has not been exercised by this project's
tests, which run on aarch64.

## Result boundary

Successful results and captured output cross a bounded plain-data protocol.
The result walker enforces depth, item, key, scalar, and cycle limits. Internal
functions, methods, modules, type tags, regex matches, random states, infinity
sentinels, and complex values cannot cross that boundary. Complex numbers are
usable internally for selected algorithms but require conversion to plain data
before return.

## Resource limits

Defaults for one fresh run are:

| Resource | Limit | Enforcement |
| --- | ---: | --- |
| Interpreter work | 1,000,000 steps | Charge AST execution, iteration, reviewed operations, formatting, and result traversal to private state. |
| Captured output | 4,096 characters | Check before appending and never retain output beyond the limit. |
| Materialized collection | 1,000 items | Incrementally bound construction, conversion, comprehension, mutation, sorting, and iterator collection. |
| Logical range length | `sys.maxsize` | Represent a range lazily; any materialization still stops at 1,000 items. |
| Integer size | 4,096 bits | Check operands and results; preflight powers and shifts where possible. |
| Source and created string | 32,768 bytes/characters as applicable | Bound source before parsing and strings before or during construction. |
| AST | 4,096 nodes, nesting depth 64 | Reject before guest execution. |
| User calls | Depth 32 | Stop recursive interpreter calls at private depth. |

The defaults suit short computations. `Limits.for_data_work()` returns larger
bounds for programs that read documents and loop over records: 5,000,000
steps, 65,536 output characters, 100,000 collection items, strings of one
mebibyte, and 16,384 AST nodes. The operator of a deployment chooses between
them; a program cannot.

Step counting cannot bound every host operation or interpreter defect. An
operating-system boundary therefore remains required. The container harness
supplies a read-only filesystem, no host mounts, no network, an unprivileged
user, dropped capabilities, `no-new-privileges`, PID and file-descriptor
limits, CPU quota, memory limit, bounded pipes, an external deadline, and
verified cleanup. Process isolation supplies the per-request subset described
above without a container runtime.

## Observable outcomes

- `ok`: a plain-data value and bounded output crossed the result boundary.
- `policy_rejected`: source requested a prohibited name, import, attribute, or
  capability.
- `unsupported`: syntax is outside the implemented subset.
- `resource_limit`: a private interpreter bound stopped the run.
- `program_error`: ordinary guest semantics raised an allowed runtime error.
- `output_error`, infrastructure statuses, timeout, OOM, crash, and protocol
  limit remain distinct so containment failures are never relabeled as policy
  successes. Under process isolation the corresponding outcomes are
  `wall_timeout`, `cpu_timeout`, `os_violation` (a killed system call),
  `killed`, `crashed`, and `protocol_error`.

Records include the terminal reason and source location, bounded execution
events, step and output counts, exact limits, timing, memory, container state,
image and suite fingerprints, and cleanup evidence.
