# 9. Environments & Variables

Reuse one set of requests against many targets — dev, staging, prod — by swapping a named set of
variables instead of editing every URL (Uniform Resource Locator).

## The idea

An **environment** is a named collection of `{{variable}}` values. Anywhere you write `{{name}}` — in
a URL, a header, a body, or the method of a saved request — it's replaced with the value from the
environment you name with `--env`. Name another environment and the same requests go somewhere else.

Example: an environment **Staging** with

```
host = staging-api.corp
apiKey = abc123
```

lets a request to `https://{{host}}/v1/things` with header `X-Api-Key: {{apiKey}}` hit staging, and a
**Prod** environment retargets it without touching the request.

A saved request whose method is not an HTTP method once its variables are filled in is not sent, and the
message says so. A method of your own, one that no standard defines, has to be written out: from a variable it
would be a word that certapi can't tell from a secret. `--safe-mode` judges the filled-in method: `certapi run` reports a request that would write
as failed and still sends the others.

## Creating and editing environments

Environments are part of the workspace. The way to write one by hand is a
[folder workspace](32-Git-Workspaces-and-Cassettes.md), where each environment is a text file with one
`name=value` per line:

```powershell
certapi workspace init .\api-workspace
Set-Content .\api-workspace\environments\staging.env "host=staging-api.corp"
certapi send "https://{{host}}/v1/things" --env staging --workspace .\api-workspace
```

The file's name is the environment's name, unless a `# @certapi.name` line gives another. To edit the
environments you already have, write your workspace out as a folder with `certapi workspace
export-dir`, change the files, and read them back with `certapi workspace import-dir`.

Environments also arrive with an imported [Postman, Insomnia, or Bruno](17-Import-and-Export.md)
collection, and [capturing a value](12-Capturing-Values.md) writes into one.

## Using variables

Pick an environment and override individual variables per run:

```powershell
certapi send "https://{{host}}/v1/things" --env Staging
certapi send "https://{{host}}/v1/things" --env Staging --var host=localhost:8080
```

`--var k=v` is repeatable and takes precedence over the environment's value.

## Unresolved variables

If a `{{token}}` has no value:

- By default you get a **warning** and the literal `{{token}}` is sent as-is.
- Add `--strict-vars` to make an unresolved variable a **hard error**
  instead — useful in CI (continuous integration) so
  a typo fails the run rather than sending a malformed request. In a
  [data-driven run](13-Data-Driven-Runs.md), this is how a request that needs a per-row value fails
  cleanly when the dataset doesn't supply it.

## Where variables come from

At send time the variable map is built from:

1. The variables of the environment named with `--env` (a [chain](12-Capturing-Values.md) can name its
   own), including values **captured** into it from earlier responses — a login can save `{{token}}`
   that later requests use, plus
2. any `--var` **overrides**, plus
3. the **environment of the process itself**, through the `env:` namespace — see below.

Without `--env`, only `--var` and `{{env:NAME}}` fill anything in.

## Secrets that are never stored: `{{env:NAME}}`

A token written `{{env:NAME}}` is read from an **environment variable** at send time:

```powershell
$env:API_TOKEN = "…"
certapi send https://api.internal/orders -H "Authorization: Bearer {{env:API_TOKEN}}"
```

Nothing about the value is stored — not in the workspace, not in an exported file, not in source
control. That makes it the right way to hold a credential in a continuous-integration job or a
shared repository: the request text says *which* secret it needs, and the secret itself lives
wherever your pipeline keeps secrets.

It works anywhere `{{variables}}` do — `send`, `run`, chains, and the MCP server — because
they all resolve through the same seam.

Three rules worth knowing:

- **A saved variable of the same name wins.** If your workspace genuinely has a variable called
  `env:TOKEN`, that value is used, and the namespace does not overrule it.
- **A missing variable is reported, never blanked.** `{{env:NOT_SET}}` is left in the text and
  listed as unresolved, exactly like any other unknown token — it never silently becomes an empty
  credential. `{{env:}}` with no name is treated the same way.
- **The `env:` prefix is case-insensitive; the variable name is not** — the name is passed to the
  operating system as written, so `NAME` and `name` differ wherever the platform says they do.

## Values with special characters: `{{urlencode:name}}`

`{{urlencode:name}}` is the variable `name` with its value percent-encoded. Use it in a form body or in an
address you write yourself, where a `+`, `&` or `=` in a password would otherwise change what arrives:

```powershell
certapi send https://idp.corp/token --content-type application/x-www-form-urlencoded -d "user=svc&password={{urlencode:env:SVC_PASSWORD}}"
```

It works with `env:` too, as above. Query rows, `--data-urlencode` and `-F` need no prefix: they encode the
value themselves. The importers write the prefix where a form body or a query needs it.

## Marking a variable secret

Mark a variable **secret** when its value is a credential — an API key, a password, a token you pasted
in by hand. A secret variable is encrypted in the workspace with the Windows Data Protection API
(DPAPI), scoped to the Windows user who saved it, instead of sitting in plain text like an ordinary
value; a value written by [capture](12-Capturing-Values.md) is marked automatically, since that's
exactly the path that lands a token in an environment. Everything else about the variable — its key,
and where `{{name}}` is used — works the same either way.

In a folder workspace, a variable is secret when its value in the `.env` file is the placeholder
`{{secret}}`; the real value lives in `.env.local`, which Git ignores. See
[Secrets in a folder workspace](32-Git-Workspaces-and-Cassettes.md#secrets-in-a-folder-workspace).

## Workspaces vs. environments

An environment lives inside a **workspace** (`state.json` or a `--workspace` file). Export a workspace
to share both the requests and the environments; `certapi export workspace` strips a secret variable's
value by default (its key and its **secret** flag still travel), so a shared workspace doesn't hand
out credentials by accident — `--include-secrets` keeps it, encrypted for whoever exported it. See
[Import & Export](17-Import-and-Export.md).

Next: [Collections & Workspaces](10-Collections-and-History.md).
