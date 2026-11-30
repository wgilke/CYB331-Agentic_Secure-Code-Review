# Tools and model calls

The scanner uses Python wrappers to run external security tools. Each wrapper
checks the target with the scope guard, starts a subprocess, captures output,
and returns a dictionary to the scanner. The wrappers are in
[`src/tools`](../src/tools).

## sqlmap

[`sqlmap_wrapper.py`](../src/tools/sqlmap_wrapper.py) runs sqlmap to test for
SQL injection. It builds a URL from the target, endpoint, and optional query
string, and adds a request body and headers when supplied. Although the wrapper
accepts a `method` argument, it does not add that argument to the command.

The command uses batch mode, flushes the previous session, specifies SQLite,
sets level 3 and risk 2, and uses one thread. Its subprocess timeout is 300
seconds when a body or query is present and 90 seconds otherwise.

The wrapper captures stdout and stderr and marks a completed command
successful when its exit code is zero. It reports a timeout or missing
executable as a failed result.

## Dalfox

[`dalfox_wrapper.py`](../src/tools/dalfox_wrapper.py) runs a Dalfox scan for
XSS against the constructed URL, with an optional query string. The command
disables color, sets a 45-second request timeout, and uses eight workers.
The subprocess has a 300-second timeout.

The result includes stdout, stderr, exit code, and error information. A
completed command is marked successful when its exit code is zero; timeouts
and a missing executable are recorded as failures.

## Fuxploider

[`fuxploider_wrapper.py`](../src/tools/fuxploider_wrapper.py) runs file-upload
tests. It validates that the endpoint is a local relative path, constructs the
full URL, and checks the resulting URL against the scope guard.

A nonzero exit code or `No valid extension found.` is recorded as failure.
The wrapper combines stderr and stdout into its returned `stdout`,
it also returns the original stderr.
