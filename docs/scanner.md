# Scanner agent

The scanner selects a security tool and endpoint, runs the tool against the
target, and stores the raw result. Its implementation is in
[`scanner.py`](../src/agents/scanner.py), and its LLM instructions are in
[`scanner_system.txt`](../prompts/scanner_system.txt).

## Input and scope

The scanner reads `target_url` and any existing `scan_findings` from shared
state. It removes trailing slashes from the target and checks that its host is
`localhost` or `127.0.0.1` and its port is `3000`. The check validates the URL,
not the identity of the service.

The available tools are `sqlmap`, `dalfox`, and `fuxploider`. The scanner
offers the model these endpoints:

- `/rest/products/search` and `/rest/user/login`
- `/file-upload`
- `/#/search` and `/#/track-result`
- `/api/Users` and `/api/Products`

The scanner has preset request parameters for some endpoints. For example,
product search receives `q=test`, and login has a JSON body and content-type
header. It filters these parameters to those accepted by the selected wrapper.

## Decision loop

The scanner loads its system prompt and runs up to six decision iterations:

1. It sends the target, available tools, endpoints, iteration number, limit,
   and a summary of the last eight findings to the LLM. Each summary contains
   the tool, endpoint, success flag, and up to 300 characters of stdout.
2. The prompt requests a JSON decision containing `action`, `tool`, `endpoint`,
   and `reasoning`. The scanner records the returned object in `decisions`.
3. If the action is `stop`, the loop ends. Otherwise, the scanner checks that
   the selected tool and endpoint are in its lists. An invalid selection is
   logged and consumes an iteration.
4. It runs the selected wrapper, adds the tool, endpoint, and iteration to the
   result, and appends the result to `scan_findings`. Successful and failed
   executions are recorded in `logs` or `errors`.

The limit counts decision iterations, including a stop or invalid decision.
If the LLM call raises, the scanner records an error locally but then tries
to read the missing decision, which raises and can stop the pipeline.

## Output

Wrapper reports contain raw tool output and execution metadata such as
`command`, `start`, `end`, `success`, `stdout`, and `stderr`. Fields vary by
wrapper and failure. The success flag describes tool execution, not whether a
vulnerability was found.

