# 12. Capturing Values

Pull a value out of a response and reuse it in later requests — the classic "log in, then call the
API (application programming interface) with the token" pattern, without copy-paste.

## Automatic bearer tokens (zero setup)

The most common case is handled for you. When a response contains a bearer token, certapi captures it
automatically — see [Authentication → Auto](08-Authentication.md). You usually don't need a capture
rule at all: call your login endpoint, then send to the same host, and the `Authorization: Bearer …`
goes out on its own.

Reach for explicit capture rules when you need a **different** value, or a value used somewhere other
than the Authorization header.

## Capturing from one request

`--capture var=path` (repeatable) saves a response value after the send. The path is a JSON
(JavaScript Object Notation) path into the body, or `header:Name` for a response header:

```powershell
# Log in and capture the token into a workspace, then reuse it
# (in Windows PowerShell 5.1, write \" for each " inside the body)
certapi send https://api.example.com/login -X POST -d '{"user":"me","pass":"..."}' `
  --capture token=access_token --workspace team.json

certapi send https://api.example.com/orders --workspace team.json --env Captured `
  -H "Authorization: Bearer {{token}}"

# Capture a header value
certapi send https://api.example.com/login --capture sid=header:X-Session-Id
```

The value is written into the [environment](09-Environments-and-Variables.md) you name with `--env`, as
a **secret** variable. Without `--env` it goes into the workspace's active environment; when none is
active, certapi creates one named `Captured` and makes it active. Name the environment with `--env` to
use the value in a header, URL (Uniform Resource Locator), or body.

## Capture rules on a saved request

A saved request can carry its own rules, and `certapi run` applies them after each response that
arrives. A rule has three parts:

- **Variable** — the name to save into, e.g. `token` (reuse it as `{{token}}`).
- **Source** — the body or a header.
- **Path** — the JSON path, or the header's name.

A rule is one `# @certapi.capture` line in the request's file:

```http
# @certapi.capture {"variable":"token","source":0,"path":"access_token"}
```

See [Assertions and captures](32-Git-Workspaces-and-Cassettes.md#assertions-and-captures) for the
form. Importing a Bruno collection brings its post-response variables across as rules.

## JSON paths

A body path walks the JSON: `access_token` (top level), `data.token`, `result.items` — dotted
navigation into objects. Non-JSON bodies or missing paths simply fail that capture (reported, never
fatal).

## Chaining requests

Capture is what makes a **suite** cohesive: one request logs in and captures `{{token}}` (or relies on
automatic tokens), and the rest of the collection uses it. In a `certapi run`, a bearer token from an
early request is reused by the later ones. For values saved by capture rules, name the environment with
`--env`: the rules write into it, and the later requests read from it. Add `--cookies` to also carry a
`Set-Cookie` session across the run.

## Request chains (the explicit form)

A suite relies on the order requests happen to sit in. A **chain** says the order out loud: it is a
named, saved list of steps, each naming a saved request, run as one unit. That makes "log in, then call
the API" a thing you keep rather than a convention you remember.

A chain is a small JSON file in a [folder workspace](32-Git-Workspaces-and-Cassettes.md#the-chain-file).
It lists the requests' ids in order, says for each step whether the chain stops if that step fails (it
does by default), and can name the environment its captures are written into — it is created on first
use.

Run it by name:

```powershell
# step 1 logs in and captures the token; step 2 uses it as {{token}}
certapi run --chain "login then browse" --workspace .\api-workspace
```

A chain runs exactly the way a suite does — variables resolved, the request sent, assertions
evaluated, capture rules applied, variables rebuilt — so a value captured by one step is available to
the next as a `{{variable}}`, and known-good results are recorded per step. Each step reports PASS or
FAIL, and any failed step exits 1. When a failing step is set to stop the chain, the steps that never
ran are reported as **SKIP** rather than quietly disappearing. An explicit `--env` wins over the
environment the chain names.

When a chain names no capture environment and you give no `--env`, `{{variables}}` have no environment
to come from, so a step can't use what an earlier one captured.

Chains are included in an exported workspace, and merged or replaced on import like everything else. See
the [CLI Reference](21-CLI-Reference.md#run) for the flag's full rules.

## Session cookies

Separately from tokens, certapi can keep a **cookie jar** like a browser: a `Set-Cookie` in a response
is stored and sent back on later requests to that host, so cookie-based logins work.

- `certapi run --cookies` keeps a jar for the length of the run.
- `--cookie-jar <file>`, on `send` and `run`, keeps the jar in a file, so a login carries from one
  command to the next.

To reuse a login made in a **browser**, see [Session Capture](26-Session-Capture.md).

Next: [Data-Driven Runs](13-Data-Driven-Runs.md).
