# 10. Collections & Workspaces

Your saved library of requests, and the workspace that holds it.

## Collections

A **collection** is a tree of folders and requests. `certapi run` runs one request, one folder, or all
of it, and names each by its path:

```powershell
certapi run "petstore/Get pet by id"     # one request
certapi run petstore/smoke               # everything in a folder
certapi run --all                        # the whole workspace
```

### Where saved requests come from

- **Import** them from cURL, OpenAPI, Postman, Insomnia, Bruno, WSDL, HAR, or an `.http` file. See
  [Import & Export](17-Import-and-Export.md).
- **Discover** them: `certapi fuzz --save-collection <name>` saves the
  [endpoints it finds](14-Endpoint-Discovery.md).
- **Write** them as text files in a folder workspace (below).

### Editing saved requests

A [folder workspace](32-Git-Workspaces-and-Cassettes.md) holds one readable `.http` file per request,
and its folders are your collections. Write your workspace out as a folder, change the files in any
editor, and run them from there:

```powershell
certapi workspace export-dir .\api-workspace
# edit .\api-workspace\collections\...\*.http
certapi run --all --workspace .\api-workspace
```

To rename, move, or delete a saved request, do the same to its file. If you want the changes back in
your live workspace, read the folder in again:

```powershell
certapi workspace import-dir .\api-workspace --replace
```

[Git Workspaces](32-Git-Workspaces-and-Cassettes.md#the-request-file) describes everything a request
file can hold: headers, body, certificate, auth, assertions, captures, and transport settings.

### Known-good responses

When `certapi run` runs saved requests, it records each one's last status, and keeps the last 2xx
response as its **known-good** response. `certapi send <url> --diff known-good` compares a new response
with it; see [Response Views](16-Response-Views.md#diff). A run against a `--workspace` file records
nothing unless you add `--record`, and `--no-record` turns recording off for your live workspace too.

## Saved websites (base URLs)

A workspace can also keep a list of base URLs (Uniform Resource Locators), and the
[gateway](19-Local-Gateway.md) can start from one of them: `certapi serve <saved-website>`. The list is
`savedBaseUrls` in a folder workspace's `certapi-workspace.json`.

## Workspaces

Everything above lives in a **workspace**:

- **Live workspace** — `%AppData%\CertApiTester\state.json`, shared by every command.
  Secrets in it — captured tokens/cookies, a saved request's auth secret,
  a variable marked **secret** — are encrypted for your Windows user, not stored in plain text.
- **Separate workspaces** — a `.json` file, or a folder, that you manage explicitly. Point any command
  at one with `--workspace suite.json`. Use these to:
  - check a request suite into source control,
  - hand a reproducible set of requests + environments to a teammate,
  - run a suite in CI (continuous integration) without touching your personal state.

Export/import whole workspaces from [Import & Export](17-Import-and-Export.md):

```powershell
certapi export workspace -o team-setup.json   # strips secrets by default
```

What an export strips, and how `--include-secrets` keeps it, is in
[Export a whole workspace](17-Import-and-Export.md#export-a-whole-workspace).

## Keeping a record of what was sent

certapi doesn't log the requests it sends. To keep a record, add [`--har <file>`](21-CLI-Reference.md#send)
to `send` or `run`, or record a [cassette](32-Git-Workspaces-and-Cassettes.md).

Next: [Testing & Assertions](11-Testing-and-Assertions.md).
