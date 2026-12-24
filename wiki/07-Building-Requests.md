# 7. Building Requests

Method, URL (Uniform Resource Locator), query parameters, headers, and the body — plus multipart
uploads, GraphQL, and transport settings.

This page uses `certapi send`.

## Method and URL

The URL is a positional argument, and `-X` names the method (default GET):

```powershell
certapi send "https://api.example.com/search?q=abc"
certapi send https://api.example.com/orders/7 -X DELETE
```

`{{variables}}` in the URL are filled in from the [environment](09-Environments-and-Variables.md) you
name with `--env`, and from `--var`.

## Query parameters

Put them in the URL (quote it in PowerShell), or let `--query` encode them for you. It is repeatable:

```powershell
certapi send https://api.example.com/search --query "q=red shoes" --query page=2
```

## Headers

Repeat `-H`:

```powershell
certapi send https://api.example.com/x -H "Accept: application/json" -H "X-Trace: 1"
```

Some headers (like `Authorization`) are managed for you when you use an [auth option](08-Authentication.md)
— you don't have to set them by hand.

## The body

### Text body

Free-form text (JSON (JavaScript Object Notation), XML (Extensible Markup Language), plain text, …).
The content type is `application/json` unless `--content-type` says otherwise:

```powershell
certapi send https://api.example.com/users -X POST -d '{"name":"Ada"}'
certapi send https://api.example.com/users -X PUT --data-file .\payload.json
certapi send https://api.example.com/x -X POST -d 'raw text' --content-type text/plain
```

The examples use the quoting of PowerShell 7.3 and later. Windows PowerShell 5.1 takes the double quotes
out when it starts a program, so write `'{\"name\":\"Ada\"}'` there, and `"{\"name\":\"Ada\"}"` in cmd.exe.
`-d "@body.json"` and `--data-file body.json` work in every shell.

`-d` (or `--data-file`) implies POST unless `-X` names another method, as in curl, so
the `-X POST` above is optional. `-d @file` reads the body from a file. A file that is text — UTF-8,
or UTF-16/32 with a byte-order mark — is sent as text, with `{{variables}}` resolved; any other file
is sent byte for byte as `application/octet-stream` unless `--content-type` says otherwise. A
`-H "Content-Type: …"` sets the body's type too, as in curl (`--content-type` wins if both are
given), and is sent without a body as well:

```powershell
certapi send https://api.example.com/upload -d "@.\logo.png" --content-type image/png
certapi send https://api.example.com/x -d '<a/>' -H "Content-Type: application/xml"
```

### Multipart form (file uploads)

`-F` builds a `multipart/form-data` body and implies POST. It is repeatable; `name=@path` uploads a
file, `;type=` sets its content type and `;filename=` the name it is sent under:

```powershell
certapi send https://api.example.com/upload -F "notes=cover page" -F "file=@.\report.pdf"
certapi send https://api.example.com/upload -F "img=@.\logo.png;type=image/png"
certapi send https://api.example.com/upload -F "img=@.\tmp81f3.png;filename=logo.png"
```

Multipart and `-d`/`--data` are mutually exclusive.

## GraphQL

Send a correctly-formed GraphQL request (a JSON `{ query, variables }` POST) with `--graphql`:

```powershell
certapi send https://api.example.com/graphql `
  --graphql "query(`$id:ID!){ user(id:`$id){ name } }" `
  --gql-variables '{"id":1}'
```

`--gql-variables` must be a JSON object (in Windows PowerShell 5.1, write `'{\"id\":1}'`); the query is escaped for you. For schema introspection and
subscriptions, use [`certapi graphql`](33-Contract-Drift-and-GraphQL.md).

## Copy the request as code

`certapi export code` turns a [saved request](10-Collections-and-History.md) into a ready-to-run
snippet — **cURL**, **PowerShell** (`Invoke-RestMethod`), **Python** (`requests`), or **C#**
(`HttpClient`) — that sends what `run` sends, with `{{variables}}` filled in from `--env`:

```powershell
certapi export code curl "petstore/Get pet by id"
certapi export code python "petstore/Get pet by id" --env Staging -o get-pet.py
```

A variable the environment can't resolve stays literal (`{{tok}}`) instead of arriving
percent-escaped, so the snippet is a fillable template rather than a silently broken URL. Handy for
sharing a repro or moving a call into code.

The snippet carries the address, headers, the body or the form parts with their files, the sign-in
(Basic, Bearer, Digest, Windows, and AWS in curl), the client certificate, the proxy, whether
redirects are followed, the HTTP version and the timeout. **That includes the password**, so look
before you share one. What a language cannot do (an HTTP version, a signature) is named in a warning
and again in a comment at the top of the snippet. A PowerShell file written with `-o` starts with a
byte order mark, because Windows PowerShell 5.1 misreads text outside ASCII without one. A curl
snippet for a POST that follows redirects has no `-X POST`: its body makes it one, and with `-X` curl
would repeat the POST where `run` goes on with a GET.

## Timeout

Set the per-request timeout with `--timeout <seconds>` (default 100).

## Transport settings

How the connection is made has its own options, shared across `send`, `run`, `fuzz`, `bench`, and
`serve`: a proxy override or bypass (including a per-host `--noproxy` list), redirect following with
your own hop limit, automatic decompression, HTTP version pinning, retries, and revocation checking.
See the [CLI Reference](21-CLI-Reference.md) for each one.

A saved request can carry these settings itself, and `certapi run` uses them; an option you type
overrides only what it names. They sit on the request's `# @certapi.transport` line in a
[folder workspace](32-Git-Workspaces-and-Cassettes.md#transport-settings).

Next: [Authentication](08-Authentication.md).
