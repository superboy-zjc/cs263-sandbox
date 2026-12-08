# How to build and install the sandbox

Pick the section that matches where the sandbox will run. All commands start
in the repository root.

## Install into a virtual environment

The sandbox needs Python 3.11 or later and has no required dependencies.
Extras add the optional parts:

| Extra | Adds | Needed for |
| --- | --- | --- |
| none | nothing | the interpreter and the worker process |
| `libraries` | numpy, pandas, matplotlib, Pillow, openpyxl, XlsxWriter | runs that are granted a library |
| `mcp` | the MCP SDK | the MCP server |
| `test` | pytest, ruff | the test suite and the style check |

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[libraries,mcp]'
```

Leave an extra out when you do not need it. A run can be granted only
libraries that are installed.

## Check the installation

```sh
echo 'sum(range(10))' | .venv/bin/python -m sandbox.integrations.run_file -
```

```text
status: ok
value: 45
```

For the full check, install the `test` extra and run the suite and the
style check:

```sh
.venv/bin/python -m pip install -e '.[test,libraries,mcp]'
.venv/bin/python -m pytest -q
.venv/bin/ruff check sandbox tests scripts demo examples
```

## Know what your platform enforces

The interpreter's rules are the same everywhere. The operating-system
controls around the worker process depend on the platform:

| Control | Linux | macOS |
| --- | --- | --- |
| CPU time limit | yes | yes |
| no new files | yes | yes |
| open-file limit | yes | yes |
| no new processes | yes | yes |
| no core dump | yes | yes |
| memory limit | yes | no |
| system-call filter (seccomp) | yes | no |

On Windows only the in-process API (`sandbox.interpreter.run`) works; the
worker process needs `fork`.

To see what is active on your machine:

```sh
.venv/bin/python -c "
from sandbox.integrations.mcp_server import SandboxService, parse_config
service = SandboxService(parse_config([]))
print(service.info()['active_controls'])
service.close()"
```

For all seven controls on macOS or Windows, run the sandbox in a Linux
container, as in the next section.

## Build a container image

Two image definitions are in `containers/`:

```sh
# The sandbox alone, about 160 MB.
docker build -f containers/Dockerfile.prototype \
  -t cs263-sandbox:eval-prototype .

# With pinned numpy, pandas, matplotlib, Pillow, openpyxl, XlsxWriter.
docker build -f containers/Dockerfile.libraries \
  -t cs263-sandbox:eval-libraries .
```

Run a program in the image with the container locked down, and require the
system-call filter so that the run fails loudly if it is missing:

```sh
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 64 --memory 512m \
  --user 65534:65534 --tmpfs /tmp:rw,nosuid,size=64m \
  cs263-sandbox:eval-prototype \
  python -m sandbox.integrations.run_file - --syscall-filter required \
  --verbose < examples/adversarial/04_class_walk.py
```

With the library image, mount the data read-only and grant the mount:

```sh
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 64 --memory 512m \
  --user 65534:65534 --tmpfs /tmp:rw,nosuid,size=64m \
  -e HOME=/tmp -e MPLCONFIGDIR=/tmp/mpl \
  -v "$PWD/examples:/examples:ro" cs263-sandbox:eval-libraries \
  python -m sandbox.integrations.run_file \
  /examples/benign/03_orders_by_region.py \
  --library pandas --read-dir data=/examples/data --syscall-filter required
```

The images do not contain the MCP SDK. To serve MCP from a container, add
`pip install mcp` to an image of your own, or use the demo image
(`demo/Dockerfile`), which has it.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `The isolated worker did not start: No reviewed system-call table for this host` | `--syscall-filter required` on a platform without seccomp. Use `auto`, or run in a Linux container. |
| `No reviewed library profile is named ...` | The name is not one of `datetime`, `matplotlib`, `numpy`, `pandas`, `pillow`, `re`. |
| `Granted directory does not exist` | The path after `NAME=` must be an existing folder. |
| the first run with matplotlib takes several seconds | matplotlib builds its font cache once per `MPLCONFIGDIR`. |
