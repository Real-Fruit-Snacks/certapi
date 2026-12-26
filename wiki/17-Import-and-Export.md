# 17. Import & Export

Move requests in and out — from a cURL command, an OpenAPI/Swagger document, a HAR capture, and
whole workspaces.

An import never replaces a folder that is there. Importing the same file again adds a second folder of the
same name, and a warning says so; commands that take the name refuse it until one of the two is renamed or
removed.

## Import a cURL command

Paste a `curl` command and get a request. Great for turning a "copy as cURL" from browser dev-tools or
a colleague's snippet into an editable, saved request.

```powershell
certapi import curl "curl -X POST https://api.example.com/login -H 'Content-Type: application/json' -d '{}'"
certapi import curl "curl ..." --into "auth"          # into a folder
certapi import curl "curl ..." --workspace suite.json # into a workspace file
```

The command is read as curl reads it: method, headers, data, form parts with their `;type=` and
`;filename=`, credentials (`-u`, also with `--digest` or `--ntlm`, and those in the address), `-G`,
`--url-query` and `-T`. A file whose contents curl would send — `-d @body.json`, `-T report.json` — is
read during the import and saved in the request; it has to be there and to be text, or the import is
refused. A `-F` file stays a path. An option a saved request has no place for, such as a proxy,
`--resolve` or a cookie file, is named in a warning.

## Import OpenAPI / Swagger

Turn an OpenAPI (or Swagger) document into a collection of ready-to-send requests:

```powershell
certapi import openapi .\petstore.json
certapi import openapi .\petstore.json --into "petstore"
certapi import openapi .\petstore.json --workspace .\suite.json
```

Paths, methods, base servers, and operation names come across. A path parameter such as `{petId}` becomes
the variable `{{petId}}`: give it a value with `--var petId=7` or in an environment. Query, header and cookie
parameters, request bodies and credentials do not come across; a warning names what was left out, for you to
add to the requests.

Each operation also gets the checks its documented answer implies: a **status assertion** for its
first 2xx response and, when that response has a JSON schema, a **schema assertion**
(`body $ schema …`) carrying the schema with only the `components.schemas` (or Swagger 2
`definitions`) it reaches. A `certapi run` of the imported collection is a contract test from the
first run; edit or delete either assertion like any other.

A reference to any other place in the document (`#/paths/…`, as bundlers write them) is followed too. One
that leads nowhere, or to another file, is named in a warning, and the check accepts any value there. A
required property that is marked `writeOnly`, such as a password, is not demanded of an answer.

**Calling an operation without importing anything.** `certapi call` reads the document directly and
calls one operation by its `operationId`, with each `--param` placed where the document says —
path, query, header or cookie — then checks the response's status and body against it:

```powershell
certapi call .\petstore.json getPetById --param petId=7 --cert "CN=svc"
certapi call .\petstore.json addPet -d '@pet.json' --server https://staging.example.com/v1
certapi call .\petstore.json --list
```

A required parameter that is missing stops the call before anything is sent. Repeat `--param` with
the same name for a parameter that is a list. Every `send` option works too. See the [CLI Reference](21-CLI-Reference.md#call).

## Queries that are not text

An imported query becomes rows that you can edit. An escape that is not UTF-8, such as `%E9` (an é in
Latin-1) or raw bytes, has no text that a row could hold, and a row cannot say that a name has no `=`, as in
`?wsdl`. A request with one of these keeps its query in the address, and it is sent as it is written there.

## Variables in form bodies and queries

A `{{variable}}` in an imported form body, or in a query that stays in the address, is written as
[`{{urlencode:variable}}`](09-Environments-and-Variables.md#values-with-special-characters-urlencodename),
so that a value with a `+`, `&` or `=` in it arrives unchanged. Versions before 4.0.1 left such a variable as it
was: import a collection again if a secret with one of these characters is refused.

## Addresses without http://

`localhost:3000/items` in a Postman, Insomnia, Bruno or `.http` file is imported as
`http://localhost:3000/items`, which is where those tools send it. An address that starts with a
`{{variable}}` stays as it is, since the variable may hold the scheme.

## Import a HAR file

Turn a captured session — a browser's DevTools export, or a `--har` capture from `certapi` — into
saved requests:

```powershell
certapi import har .\session.har
certapi import har .\session.har --into "captured" --workspace .\suite.json
```

A HAR file may be UTF-8 or UTF-16 with a byte-order mark, which is what Windows PowerShell 5.1's `>`
and `Out-File` write.

Each entry in the archive becomes one saved request, in order, in a collection named after the
file; each is named after its method and path. Headers come across except HTTP/2 pseudo-headers
(`:authority`, …) and `Host`. A text request body comes across with its content type, and so does a
form that the archive holds as a list of fields. A saved request keeps its body as text, so an entry
with a binary body, or one the archive does not hold, is saved without it and named in a warning. Entries
that are not `http(s)`, such as a WebSocket or a `data:` address, are left out and counted in a warning. A
value the capture redacted stays redacted, so put the real credential back before sending. To replay
the archive as it was recorded instead, binary bodies included, use
[`certapi run <file.har>`](21-CLI-Reference.md#run).

## Import a Postman collection

The format most teams already have in hand. Point at a Collection v2.0/v2.1 export:

```powershell
certapi import postman .\orders.postman_collection.json
certapi import postman .\orders.postman_collection.json --into "orders" --workspace .\suite.json
```

Folders, methods, both of Postman's URL forms, path variables (`/users/:userId`), query rows, and
headers come across, with disabled rows staying disabled. Bodies map by mode — raw (a `Content-Type`
header decides the content type, or else the language), urlencoded, and formdata with the type of each
part — and auth maps for bearer, basic, digest, awsv4 and apikey, with request-level auth
beating folder- and collection-level, exactly as Postman resolves it. `{{variables}}` share their
syntax between the two products, so request text imports unchanged, and collection-level variables
become an environment named after the collection — a variable Postman marked `secret` is stored
encrypted here, the same as any other secret at rest. Two deliberate cautions: a **file** form
part imports disabled (its path came from someone else's machine — point it somewhere real before
sending), and anything that cannot carry across faithfully — pre-request and test scripts, first of
all — is a **named warning** on stderr, never a silent drop.

An environment that you already have under the same name is added to, here and with the imports below:
your own variables stay, a value you filled in is never replaced by an empty one, and the values that
the import does replace are named.

## Import an Insomnia export

```powershell
certapi import insomnia .\Insomnia_2026-07-28.json
certapi import insomnia .\export.json --into "orders" --workspace .\suite.json
```

Use Insomnia's **Export Data → Insomnia v4 (JSON)**. Folders, methods, URLs, query and header rows
come across with disabled rows staying disabled; text and form bodies map by their media type; and
bearer, basic, digest and IAM (AWS Signature v4) authentication map directly (a block Insomnia has switched off is ignored rather
than applied). Path parameters and a query typed into the URL come across beside the parameter rows.
Insomnia's environments become environments here; a sub-environment also gets the values it inherits
from the one above it. What a folder sets for its requests — headers, authentication, variables — is
written into each of them. WebSocket, gRPC and other requests that are not HTTP are named in a warning.

Two things about templates are worth knowing, because the two products spell variables differently:

- **`{{ _.name }}` is translated to `{{name}}`** — Insomnia's variable syntax becomes this
  product's, everywhere it appears: URL, query, headers, body, auth, and the values of environments.
  A nested value is reached by its path: `{{ _.api.host }}` and `{{ _['api'].host }}` are
  `{{api.host}}`. An expression that computes (`{{ _.name | upper }}`) is left as it is, with a warning.
- **A tag template — `{% uuid 'v4' %}`, `{% response … %}` — is a small program, not a value**, and
  has no equivalent here. It is left in the text exactly as written and named in a warning at
  import time, which is more useful than dropping it silently and discovering the gap at send time.

## Import a Bruno collection

```powershell
certapi import bruno .\people-api                 # the collection folder Bruno keeps on disk
certapi import bruno .\people-api\users\get-user.bru
certapi import bruno .\people-api.json --into "people" --workspace .\suite.json   # Export Collection JSON
```

Bruno keeps a collection as a folder of `.bru` files, so point at the folder (the one with
`bruno.json`). Folders come across with their names from `folder.bru`, requests in their `seq`
order, and query rows, path parameters, headers (disabled rows stay disabled) and bodies — JSON,
text, XML, GraphQL (rebuilt as the `{"query", "variables"}` it sends), form and multipart. Auth maps
for bearer, basic, digest, NTLM (as Windows auth), AWS Signature v4 and API key, and **`inherit`**
is resolved the way Bruno resolves it: the nearest `folder.bru`, then `collection.bru`.
`{{variables}}` share their syntax and import unchanged; `environments/*.bru` become environments.

Requests here inherit nothing, so what Bruno's hand down is written into them: the **headers** of
`collection.bru` and each `folder.bru`, and the **variables** (`vars:pre-request`) of the collection,
folder and request, filled in where they are used. A collection variable that an environment sets as
well stays a `{{variable}}` and is added to the environments that lack it, so run with `--env`. A
warning names the variables of either kind.

Two of Bruno's blocks have a counterpart here and come across as one: an **`assert`** line such as
`res.status: eq 200` or `res.body.id: isDefined` becomes an assertion, and a
**`vars:post-response`** entry that reads a body path or header (`token: res.body.access_token`)
becomes a capture. Scripts and tests are JavaScript and are named in a warning, as is an assert
operator with no equivalent (`length`, `isJson`, …). Bruno keeps **secret** environment values out of
its files, so they arrive empty — the warning says how many to fill in.

## Variables built from other variables

A variable's value is used as it stands: a `{{name}}` inside it is not filled in when the request is
sent. Postman, Insomnia and Bruno do fill it in, and so does an import: `base_url` with the value
`{{scheme}}://{{host}}` arrives as `https://api.example.com`. A warning names each environment and value
this was done for, since changing `host` afterwards no longer changes `base_url`.

## Imported requests that read your environment

`{{env:NAME}}` in a request is filled in from an
[environment variable](09-Environments-and-Variables.md#secrets-that-are-never-stored-envname) of your
computer when the request is sent, and goes to the server that the imported file names. A HAR, OpenAPI or
WSDL file has no such variables, so a request that holds one is **left out**. In a Postman, Insomnia,
Bruno or `.http` file and in a cURL command it may be meant, so the request is imported. A warning names
the request and the variable either way: read it before you run requests from a file that somebody else
wrote.

## Import a WSDL (SOAP)

```powershell
certapi import wsdl .\OrdersService.wsdl
certapi import wsdl .\OrdersService.wsdl --into "soap" --workspace .\suite.json
```

Reads a WSDL 1.1 document (and the SOAP 1.2 binding variant) and turns each operation into a saved
**POST** at the port's address, with:

- the right content type — `text/xml` plus a `SOAPAction` header for SOAP 1.1, or
  `application/soap+xml;…;action="…"` for SOAP 1.2, where the action travels in the content type
  instead;
- an **envelope skeleton** in the correct envelope namespace. For a document/literal operation
  (its message parts name elements), the body holds each part's element itself, in that element's
  own schema namespace. For an RPC operation (its parts name types), the body is an operation
  element in the service's target namespace, wrapping one placeholder per part.

**Deliberately minimal, and worth understanding before you use it.** Types are *not* expanded from
the schema: each part becomes a commented placeholder naming its element or type
(`<!-- body: element GetOrder — fill in from the schema -->`). Generating a full instance document
from XML Schema — with imports, restrictions, choices, and substitution groups — is a different
product, and a fabricated body would look authoritative while being wrong. This gets a working SOAP
request about ninety percent written; you fill in the payload.

An imported document or schema (`wsdl:import`, `xsd:import`, `xsd:include`) is **named in a
warning, never fetched** — this reads only the file you name and touches no network. If operations
seem missing, import the file the warning names as well.

## Import a `.http` file (VS Code / JetBrains)

```powershell
certapi import http .\api.http
certapi import http .\api.http --into "orders" --workspace .\suite.json
```

Reads standard `###` request blocks, `@variable = value` declarations (filled in where they are used,
also when one is built from another; any other `{{name}}` stays, for an environment to set), methods
including WebDAV's, URLs, headers, `Basic`, `Digest` and `Bearer` credentials, and bodies. A body the file
names — `< ./body.json`, or `<@ ./body.json` to fill in its variables — is read from beside the `.http`
file; one outside that folder is not read, and a warning names it. A path, `GET /items`, goes to the server
its `Host` header names, over https for port 443 or 8443 and over http otherwise. Scripts (`< {% … %}`,
`> {% … %}`), saved responses (`<> …`), and a block that is no HTTP request
are named in a warning.

## Export as code snippets

Generate a ready-to-run client snippet from any saved request on the command line:

```powershell
certapi export code curl "Orders/Create order" --env Staging
certapi export code powershell "Orders/Create order" -o call.ps1
certapi export code python "Orders/Create order"
certapi export code csharp "Orders/Create order"
```

The snippet sends what `run` sends; see [Copy the request as code](07-Building-Requests.md#copy-the-request-as-code)
for what it carries and what it names instead.

## Export as OpenAPI

Export your collections (or a folder) as an OpenAPI document — useful for sharing the shape of an
API (application programming interface) or seeding another tool:

```powershell
certapi export openapi -o api.json                 # everything
certapi export openapi "petstore" -o petstore.json # one folder
```

Auth is exported as a **security scheme** description only — **never the secrets**.

Requests may go to several hosts: an operation whose host is not the document's gets a `servers` entry
of its own. A `{{variable}}` in a path becomes a declared `{parameter}`. OpenAPI holds one operation per
method and path, so a second request with the same two is left out, and the command names it in a
warning.

## Export a whole workspace

Bundle your collections, chains, environments and settings into a portable file:

```powershell
certapi export workspace -o team-setup.json
```

Hand it to a teammate (or check it into source control) and they point any command at it with
`--workspace team-setup.json`. To edit it as text, or to merge it into a live workspace, turn it into a
[folder workspace](32-Git-Workspaces-and-Cassettes.md) first:

```powershell
certapi workspace export-dir .\team-setup --workspace team-setup.json
certapi workspace import-dir .\team-setup
```

Secrets — captured tokens and cookies, a saved request's auth secret, **a saved proxy password**,
any variable marked **secret**, history response bodies, credential response headers in history,
and known-good snapshots — are **stripped by default**, since an exported workspace is a file people
end up emailing to each other. So are credentials typed straight into a request, wherever the
workspace keeps it: the value of a credential header (`Authorization`, `Cookie`, `X-Api-Key`,
…), of a credential query parameter (`api_key=`, `access_token=`, …) in the address or the query
rows, of a password or secret field in a JSON, XML, form or multipart body, and a `user:password@` in a
request, proxy or saved base address. The name stays and the value goes. A value that only refers
to a variable (`Bearer {{token}}`, `api_key={{apiKey}}`) is kept, since the variable is where the
secret lives. The rest of the export is unaffected: a secret variable keeps its key
and its flag, just not its value, and a history entry keeps its method, URL, status and header
names. Add `--include-secrets` to keep them instead:

```powershell
certapi export workspace -o team-setup.json --include-secrets
```

Auth values, secret variables, tokens, cookies, and stored responses are written encrypted for the
current Windows user, as in the live workspace: a recipient on another machine or signed in as someone
else can't read them. Credentials you typed into a header, an address, a query parameter, or a body are
**plain text** in the file, and anyone who gets it can read them. `certapi` says on stderr how many
there are. To keep one out of every file, put it into a secret variable and write `{{name}}` in the
request.

## Export to markdown notes (Obsidian, Logseq, a docs repo)

Turn the workspace into a folder of linked markdown notes — one per saved request, plus
environments and chains:

```powershell
certapi export markdown -o C:\Users\me\Vault --index
```

**An Obsidian vault is just a folder of markdown files.** There is no plugin to install and no
service to authenticate against, so `-o` can point straight at a vault — and the same output works
just as well in Logseq, Foam, a git-backed documentation repository, or a plain wiki.

Each request note carries YAML (YAML Ain't Markup Language) frontmatter (`method`, `host`, `url`,
`auth`, `lastStatus`, `lastChecked`) that Obsidian's properties view and Dataview both read, then
the request itself: headers, body, assertions and captures. Notes link to each other with
`[[wikilinks]]` — a request links to its collection and to any chain that uses it, and a chain
links to each of its steps — so the export is a browsable graph rather than a pile of files.

```
Vault/
  certapi/                    <- --into, default "certapi"
    index.md                  <- --index
    Orders/
      Get orders.md
    environments/
      Staging.md
    chains/
      Login then fetch.md
```

**Secrets are redacted by default, and the default matters more here than anywhere else.** Vaults
sync — Obsidian Sync, iCloud, OneDrive, git — so a note written into one is more likely to leave
your machine than any other file this tool writes. Credential header values, saved auth secrets and
variables marked secret are all replaced with *(redacted)*; the header *name* stays, because "this
request sends a bearer token" is exactly what a catalogue should record. `--include-secrets`
overrides it, and says so on stderr.

**Re-exporting overwrites the same notes in place** — filenames are derived from names, so you get
`Get orders.md` again rather than `Get orders 2.md`. Two names that would give one file are told
apart by their folder or a number, as in `Get orders (2).md`. That also means a generated note you edited by
hand is overwritten, which is why the tree lives in its own subfolder; change it with
`--into <name>` if `certapi` clashes with something in your vault.

## Where imports go

Imports land in the live workspace, or in the file you name with `--workspace`, so `certapi run`
can run them straight away. See
[Collections & Workspaces](10-Collections-and-History.md).

Next: [Mock Server](18-Mock-Server.md).
