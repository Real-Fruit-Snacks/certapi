# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.2.0] - 2026-12-28

Fixes for the parts that fewer people use: cassettes, the MCP server, folder workspaces, the gateway and the proxy. Three things may need a look: a wrong name or value in `certapi.config.json` now stops the program, options that had no effect are refused, and `workspace import-dir` no longer takes over certificate pins by itself.

### Security

- An unknown field or a value of the wrong type in `certapi.config.json` is an error that names it. A misspelled `safeMode` used to leave writes enabled, and a `token` written as a number left the gateway open. Field names may be in any case. Two profiles whose names differ only in case are refused as well.
- `workspace import-dir` names the certificate pins of a folder and leaves them out unless you add `--trust-pins`. It used to trust them without asking. `--replace` keeps your own pins and your own setting for certificate errors. A warning names every request, new ones too, that would send a saved secret, your client certificate or an environment variable to another host, also when only a variable or the environment changed, accept any certificate or use another proxy.
- `mcp --print-config` keeps `--safe-mode`, `--config`, `--profile` and the other global options in what it writes, and refuses a `--proxy-header` that holds a credential.
- `mcp --audit-log` refuses a call that it can't log, logs calls whose arguments are refused, and withholds an answer whose entry could not be written or that a `--redact-regex` takes too long over. `graphql_introspect` no longer passes on a header that asks for another HTTP method.
- Safe mode also looks at headers from `cassette replay -H`, `map`, `ws`, `signalr`, `cors` on a WebSocket and the configuration profile, at the headers an HMAC signature adds, and at headers whose name is a variable.
- Cassettes, HAR files and drift snapshots no longer keep credentials from bodies in UTF-16, Latin-1 and other charsets, from bodies compressed more than once, from binary WebSocket frames, or from inside an object or list that a secret field holds. When a body is not text, `cassette record`, `batch --cassette` and `serve --record` say that they could not look for credentials in it.
- A password in the address of a `$ref` in a JSON body is hidden in notes, exports and recordings. A folder workspace moves it from the tracked file to `.env.local`.
- `serve --record` and `mitm` redact passwords in bodies that are not UTF-8 text, such as a form with a file in it. `mitm` unpacks compressed request bodies for that and leaves out one it can't read. `send --har` looks inside multipart fields and files that hold JSON or XML.
- `send --frames`, `--trace-verbose`, `map --json`, `run --md`, `run --junit`, `export openapi`, `crawl --json`, run reports and shadow drift hid credentials in most places, and now also a token that is split over several HTTP/2 frames or cut at the end of a long value, cookie values, a key in a request's name, and names written with escapes or brackets (`access%5Ftoken=`, `user[token]=`, `token[current]=`).
- `mcp --redact-pii` and `--redact-regex` also look at numbers in JSON, and at bodies in another charset, compressed bodies and files in a form, which used to go out whole as base64. A body that can't be read whole as text, or that unpacks to more than `--max-body`, is left out, and a note says so.
- `inspect` shows only the lengths of the values in a private key. The password of a proxy from `HTTP_PROXY` or `HTTPS_PROXY` no longer appears in error messages.
- `doctor` no longer sends a proxy password unencrypted to an `https://` proxy. It says that it can't test such a proxy.
- `signalr` leaves API key headers behind when the hub sends the client to another site, and `cors` a cookie. `cors` treats names under `co.uk`, `github.io` and similar suffixes as separate sites.
- The gateway no longer passes on `Proxy-Connection` or the headers that `Connection` names. A caller can't name one there that the gateway sets itself, such as the key of a site.
- Response headers and reason phrases have a `?` for each control character when they are printed, so a server can't write over the terminal with them. Files and JSON have them as they came.
- `audit` says when it could not check TLS 1.0 and 1.1, for example behind a proxy or on a computer that has them switched off (`CERTAPI-TLS-007`). It used to count that as refused. A server that agrees to an old version before it asks for a client certificate is reported.

### Changed

- Options that had no effect are refused: `token --for` without `--save`, `send --gql-variables` without `--graphql`, `--windows-password` without `--windows-user`, `--har-include-secrets` without `--har`, `cors --suggest` with `--diff`, `cassette --html-report` outside `diff`, `diff-env --json` with `--github-annotations`, `--sni` with `--http3`, a certificate for `mqtt://` or `ws://` brokers, and stray words after `pki issue`, `list` and `serve`.
- More commands exit 1 when they could not do their work: `audit` without an answer, `cors --audit` with requests that got none, `crawl` with pages it could not read, `send --capture` when the value is not in the answer, `send --wire-file` and `trace --out` when a file could not be written, `daemon` when the daemon does not answer, and `serve` when its cookie jar could not be written.
- `audit`, `guard`, `map` and `tui` use the proxy, CA files and certificate of the configuration profile, and all but `guard` its headers. A typed `--token` wins over a header of the profile. Every command with `--workspace` starts from the workspace that the profile names.
- A `schema` assertion fails when its schema is a list, a text or a number. It used to pass.
- An unknown command gets one line, with a suggestion when a command is close to it.

### Fixed

- `trust remove --ca` and `--spki` remove the pin they name. They used to remove every pin of the host.
- A folder workspace brings back every request method, address and variable name. One unusual method used to make the folder unreadable.
- A variable as the method of a saved request is filled in by `run`, chains, `bench`, `diff-env`, `export code`, `tui` and the MCP tools. Its value has to be a method that HTTP or an extension of it defines, so that no secret is sent or printed as one.
- `tui` sends a saved request with its variables, sign-in, certificate and transport settings, as `run` does, and lists two with the same path apart.
- `run --data` stops at a quote that is never closed and at a JSON item that is not an object. It used to run fewer rows.
- JSON in Latin-1 with an accent in a field name no longer ends `send`, `run` and the MCP tools with an error after the request was sent.
- `run` goes on with the next request when the file for a body can't be read.
- `--assert` compares a value as typed, runs of spaces included. `send -w` leaves backslashes in values alone.
- A pasted cURL command keeps emoji written as `\ud83d\ude00`, and line breaks in its cmd form no longer gain a space.
- `--aws-sigv4` reads the region and service from the names of OpenSearch, dualstack, FIPS, dashed S3 and private endpoints, and asks for them when the name does not say. A signed `Content-MD5` header (`--hmac-set`) is sent.
- `diff-env --openapi` no longer reports HEAD, 204, 205 and 304 answers as breaking for having no body. It follows paths given as a `$ref` and names what it can't compare. `TRACE` is sent only with `--include-mutations`.
- The OpenAPI import follows such paths too, imports `TRACE` operations and names everything it leaves out. An imported WSDL whose namespace has a `&` in it gives a valid request.
- `export openapi --from-har` keeps the slash at the end of a path, `export sdk` keeps methods such as PROPFIND and PURGE, and `export markdown` writes a note for every environment and chain. It used to hang on two requests with the same long name.
- HAR files name HTTP/2 and HTTP/3 correctly. `twin` replays a recorded event stream with its recorded status.
- gRPC calls work through `serve --h2-listener`. A `--routes` file whose `upstream` has a path gets a note that the path is not used.
- `certs --inspect` and `--inspect-file` work with `--expiring-within` and `--fail`, and find the certificates of a PEM bundle behind a long preamble. JA4S is right for servers that ask for a second ClientHello.
- `inspect` and `token inspect` read a token whose times are out of range or in milliseconds, and `token` and `signalr` an answer whose charset .NET does not know, such as `utf8`. A cookie file with an expiry too large for a date can be read.
- `doctor` gives up on a proxy that never answers and takes a tunnel as open only on status 200. `daemon stop`, `status` and `start` no longer wait for ever.
- `cors --diff` no longer calls two addresses that did not answer identical. `cors --audit` on a WebSocket grades look-alike origins as it does for HTTP.
- `trace --out` keeps an earlier capture until there is something to put in its place.
- `call` takes options before the document and the operation. `fuzz --match` and `--hide` take `2xx` and refuse what is not a status code.
- `bench --raw-engine` uses a `Host` header over HTTP/2.
- The mock server and the local test server close a WebSocket message over 16 MB with code 1009.

## [4.1.0] - 2026-12-25

`certapi update` now checks where a file was built before it replaces anything. `certapi.exe` is 19.93 MiB.

### Security

- `certapi update` also checks the build provenance of every file: a signed statement that a release workflow of this repository made it. Someone who could edit a release could have replaced a file together with its checksum. Without a valid statement nothing is replaced. If GitHub can't be reached, or its answer can't be read, the message says that instead and tells you what to do. Releases before 4.0.0 have no such statement, and a note says so when you ask for one of them.

### Changed

- `certapi.exe` is about 68 KB smaller. The text of the HTML report and of the completion scripts is stored compressed, and a part of .NET that only outside diagnostic tools use is left out.
- The SBOM of a release also lists the .NET runtime inside `certapi.exe` and `msquic.dll`, with versions and hashes, so a scanner can match their security advisories.
- The project page and the online handbook load one background image, as WebP. A first visit to the page is 1.3 MB smaller, and the offline handbook is 1.8 MB instead of 3.4 MB.

## [4.0.1] - 2026-12-24

Bug fixes. `certapi.exe` is 19.99 MiB and as fast as in 4.0.0.

### Changed

- HTML reports are about 54 KB smaller. The fonts inside hold only the weights and letters a report uses.

### Fixed

- `mitm` could write more exchanges than its limit of 10,000 into a HAR, OpenAPI or collection export when responses were still arriving as the proxy stopped. They now take the place of the oldest exchanges, and the warning counts those as left out.
- Variables in the form bodies of imported Postman, Insomnia and Bruno requests, and of a cURL command with `--data-urlencode`, are percent-encoded when they are filled in, so a password with a `+` or `&` in it arrives as it is. The importers write them as `{{urlencode:name}}`, which works anywhere a variable does. The variables in the query of a Postman request whose address is text only are encoded too. Import a collection again to get this.
- `?wsdl` in an imported address that also has a variable in it is sent as `?wsdl`. It used to be sent as `?wsdl=`.
- `token --client-auth basic` encodes special characters in the client id and secret, as RFC 6749 asks. `--client-auth basic-raw` sends them as they are.
- `bench` and `diff-env` count a request whose connection the server dropped as failed. The request used to be sent again without a word, so a server that loses connections looked healthy.
- `bench --streams` keeps to the number of HTTP/2 streams the server allows. The streams above it used to be counted as network failures.
- `send --watch` and `send --all-ips` save the cookies they receive to `--cookie-jar`, and give the verdict of `--origin`. `--all-ips` uses the addresses of `--resolve` when it names the host.
- `send -G --data-file` puts the file's text into the address. It used to send it as a body.
- `call` refuses a path parameter whose `{{variable}}` is empty. It used to send a request to another path.
- `mcp --record-cassette` records the requests of `run_chain`, `diff_known_good`, `diff_env`, `sse_read` and `cors_check` too, and all of them as they were sent.
- `mcp --dry-run` shows saved requests and chains with their variables filled in. Secrets are shown as `REDACTED`.
- `mcp` sends progress notes while a tool works. They used to arrive together with its result.
- `mcp --summarize-above` returns a body whole when its summary would be larger.
- The MCP tool `cert_health` goes through an `http://` proxy given with `--proxy`, and checks `--pinnedpubkey`.
- `pki serve` answers an OCSP request about several certificates for each of them.
- `ws` reports the close codes 1012, 1013 and 1014, which used to become 1006. `serve --allow-upgrade` passes them on as 1001 or 1011, with the original code in the reason.
- `ws --expect` sends the rest of its piped input before it ends. It leaves an input that is still arriving two seconds later, and says so.
- `serve` notices sooner that a caller has left.
- `cassette`, `twin` and `export sdk --from-openapi` refuse a file of another kind, such as a HAR file. It used to count as an empty one.
- `trace --replay-events` refuses a file without trace events in it.
- `twin`, `mitm`, `pki serve`, `mcp --http`, `guard --listen-port` and `serve --h2-listener` name the port that is taken and the option that changes it.
- `guard --targets` says which target has no `url`, and that a file holds no list of targets.
- `pki issue --days` past the end of the CA says how many days the CA can give.
- `tls`, `doctor --http3` and `certs --health` say in words why a certificate is not trusted, as `send` does. `tls` says nothing about the trust of a server that never answered.

## [4.0.0] - 2026-12-24

CertAPI is now a command-line tool only. There is one Windows build, `certapi.exe`. It is a little over
a third of the size of the one in 3.3.2, and four to seven times faster to start and send a request.

### Removed

- The desktop app, `ApiTester.App.exe`. The terminal workbench (`certapi tui`) stays.
- Studio: `certapi ui` and `certapi-studio.cmd`. `run`, `doctor`, `audit`, `bench`, `certs --health`, `diff-env` and `cassette diff` still write HTML reports with `--html-report`. Studio's history files, `state.history.wal` and `state.history.idx`, are no longer read and can be deleted.
- The gRPC client: `certapi grpc`, the MCP tools `grpc_list` and `grpc_call`, and `mcp --protoset`. `serve --h2-listener` still forwards gRPC calls, and `certapi export proto` still infers a `.proto` file from captured traffic.
- `.proto` files as a source for typed clients: `export sdk --from-proto` and `--proto-path`, and `inline_proto` in the MCP tool `export_sdk`. OpenAPI, HAR and cassette sources stay.
- The Obsidian plugin and its handbook chapter. `certapi wiki export --obsidian` stays.
- The offline dev kit.
- The separate ReadyToRun, Native AOT and desktop zips. `certapi-<version>-win-x64.zip` replaces all three.

### Changed

- `certapi.exe` is a Native AOT build with every command, `browse` included. It is 19.97 MiB; the one in 3.3.2 was 54.9 MiB.
- Commands start sooner. On the machine used for timing, `certapi --version` went from 47 ms to 8 ms, listing certificates from 59 ms to 11 ms, a plain HTTP request from 115 ms to 17 ms, and an HTTPS request with a client certificate file from 163 ms to 41 ms. An HTTPS request through a running daemon (`send --warm`) went from 103 ms to 9 ms.
- `certapi import openapi` saves only the parts of a response schema that the schema check reads, and at most 32 KB for each request. Where a schema is larger, the parts furthest from the response are left out and accept any value. Importing Stripe's API description went from 11.4 s to 0.35 s, and the workspace it writes from 564 MB to 15 MB.
- Commands read and decrypt only the parts of the workspace they use. A known-good response is decrypted when `--diff known-good` asks for it.
- `serve --h2-listener` answers an HTTP/1.1 client's requests over one connection. It used to close the connection after every response.
- `crawl` shares its connections between pages. It used to open one for each page.
- `run` no longer holds every response body in memory until the end.
- `serve` closes its connection to a site when the caller left in the middle of a response. It used to read the rest first, which kept one of the site's connections busy.
- `import wsdl` skips a document type definition in the file. It used to read it.
- `certapi.exe` no longer opens the diagnostics pipe that `dotnet-trace` and `dotnet-counters` attach to. `--trace` and `certapi connections` do not use it.
- If `ApiTester.App.exe` sits beside a 3.x `certapi.exe`, that copy refuses to update to a release without a desktop app. Run `certapi update --no-app` once. Plain `certapi update` works after that. Close and delete `ApiTester.App.exe`: if it is open while certapi saves a change to the workspace, it overwrites that change when it closes.
- `certapi send --env <name> --capture` saves the value in that environment. It used to go into the workspace's active one.
- `workspace import-dir` without `--replace` merges folder by folder, request by request, and variable by variable, and keeps your own secrets where the folder leaves them out. It used to replace a whole top-level folder or environment, with everything only you had in it.
- `workspace export-dir` refuses to write over another workspace or to delete files that were added to the folder by hand, and `--strip-secrets` refuses to delete an `.env.local`. Add `--force` to do it anyway. What an export deletes, because the source no longer has it, is named.
- A `certapi.config.json` found by walking up from the working directory is named in a note when it switches off certificate checks, sets a proxy, adds trusted CA certificates or uses environment variables: it can come with a repository that somebody else wrote. `-q` leaves the note out, and `--no-config` the file.
- `serve --h2-listener` sends only gRPC calls to an `http://` site over HTTP/2. Everything else goes over HTTP/1.1, which such a site can be expected to speak; add `--http2` for one that speaks only HTTP/2.

### Fixed

- `--http3` works again. The 3.3.2 builds were made with HTTP/3 switched off, so every such request failed with "unable to establish HTTP/3 connection".
- `--trace`, `--timing`, the `-w` times and `certapi connections` work in the Native AOT build. In the 3.3.2 one they reported that nothing had reached the network, or printed zeros.
- A send that could not open the saved workspace, because another program had the file open, could replace it with an almost empty one when it saved a captured value or token. It now waits up to a second for the file, and saves nothing if it still cannot read it.
- Saving a folder workspace keeps the files you wrote by hand: their names, their place, their comments, and the order of variables. It used to rename and rewrite them, and delete `.env` files in subfolders.
- In a folder workspace, what a `.http` or `.env` file says is what certapi sends. A value typed over a placeholder, an edited address or body, and a line that was added or moved used to be ignored, or to get another line's secret, because the stored copy in `.env.local` was used by its position. Secrets are matched by name now, and a file that is on another Git branch keeps its own.
- `run`, `workspace status`, and the other commands name the secrets a folder workspace lacks, for example in a fresh clone. The placeholder used to be left out without a word.
- A password in a JSON body that is sent as a form, which is what `curl -d` does, and one in an XML body are left out of folder workspaces, exports, and notes. They used to be written there in plain text.
- `export workspace --include-secrets` says how many credentials in the file are plain text. It used to say that all of them were encrypted, which was not true of those typed into headers, addresses, parameters, and bodies.
- `batch` reports every request it sent. After `--fail-fast`, a malformed line, or Ctrl+C, those that were on their way used to be missing from the output and the counts. It also ends at once now when its input stays open.
- `batch --cassette` records whole exchanges, adds them to an existing cassette, and saves them when the batch stops early. It used to cut bodies at 256 KB, damage text that was not UTF-8, replace the file, and save nothing after an early stop.
- An addition that would take a cassette past 64 MiB is refused. The file could never be opened again after one.
- A `batch` object with a body and no method is sent as a POST. It used to be a GET. Names a request does not have are warned about.
- The first line of `--debug` and `--log-file` names only the command. For `ws`, `sse`, `token`, and similar commands it could hold a token or a password from the URL.
- `call` sends every value of a list parameter, the way the document says, and forms and XML as the type the document gives. It used to send only the last value, and forms as JSON. It also uses a server set on a path or an operation, as `import openapi` and `cors --from-openapi` do now, sends the form fields of Swagger 2 documents, and accepts `--data-raw`, `-XPUT`, and `-I`.
- `--md`, `--junit`, and `--html-report` leave out cookies, keys, and tokens that a failed assertion found.
- Piped input that starts with a byte-order mark works in `batch`, `fuzz` and `graphql`, also with the two marks Windows PowerShell 5.1 writes after the usual UTF-8 profile line.
- `fuzz` fills in `{{variables}}` in wordlist paths, and `fuzz` and `bench` accept `--strict-vars`.
- `--no-env-proxy` works. The request still went through the proxy the environment names.
- `send --warm` takes the route it would take without `--warm`. When the daemon was started with other proxy variables, or the upload is over about 50 MB, the request is sent directly and a note says so. Large responses come through the daemon now.
- `daemon stop` returns once the daemon is gone. A `daemon start` right after it could leave none running.
- `--revocation` also works for servers that are trusted through `--ca-file` or a pin. A revoked certificate was accepted there. When nobody could answer, a note says so.
- `-C` leaves the partial file alone when the server does not continue the download, and exits 1. It used to write the error page into the file.
- `run --parallel` keeps every request in the HAR file, in the order of the run. It could crash or lose entries, and lose tokens.
- When a client certificate is not sent because the server asks for other issuers, a note says so. So does one about a `.pfx` file whose intermediate certificate Windows does not have.
- `-F` sends names and file names with accents or in other scripts as UTF-8, as curl does.
- An assertion on a variable without a value fails and names the variable.
- `send --capture`, `token --save` and `run --record` exit 1 when the value could not be saved. They used to report success. `token --save` checks that it can save before it asks for a token.
- `--no-proxy` works with a profile that has a proxy user.
- `--data-urlencode` encodes the value of a `{{variable}}`.
- Responses in ISO-8859-1, Windows-1252, and UTF-16 are read as such by assertions, captures, `--pretty`, and `--select`.
- `--resolve`, `--connect-to`, `--noproxy`, and `--all-ips` match host names that are not written in ASCII.
- Notes, logs, and token expiry times have the right dates on a Windows with a Thai, Arabic, or Persian calendar.
- `pki revoke` refuses a `--reason` that does not exist. It used to record "unspecified".
- `pki issue` commands that run at the same time take turns, so every issued certificate is in the ledger and can be revoked. They used to overwrite each other's entries.
- Secrets that this Windows user cannot decrypt are no longer lost on a save. In a folder workspace they stay in `.env.local`; for a workspace file, the previous file is kept as a `.bak`. A damaged `.env.local` stops the save instead of being replaced.
- A `.http` file in a folder workspace with a second `###` request is refused with its line number. The second request used to be sent as part of the first one's body.
- `workspace import-dir` refuses a folder that is not a folder workspace, and `import curl` refuses text that is not a curl command. Both used to report success.
- `audit --fail-on` exits 1 when the endpoint did not answer.
- Dates and numbers look the same whatever region Windows is set to. Some used a comma for the decimal point, or the year of another calendar.
- `send -q`, `send -s` and `curl -sS` print why a request failed.
- `mqtt`, `ws`, `signalr` and `sse` no longer wait forever for a server that accepts the connection and never answers. The TLS handshake, and the protocol's own one, end after 30 seconds of silence with exit code 1. `sse` gives the response headers 300 seconds, because some servers send them only with the first event; `--answer-timeout` changes that. `mqtt --seconds` exits 1 when the broker never accepted the session, and `--connect-timeout` covers the TLS handshake of `mqtts://`.
- `ws`, `signalr`, `mqtt` and `graphql subscribe` exit 1 and say why when the server ends the connection with an error. So does `ws` when the server closes before `--expect` is met. All of them used to exit 0.
- `sse` and `graphql subscribe` report an answer that is not an event stream, such as a login page, and `graphql query` one that is not a GraphQL response. They used to exit 0.
- `sse`, `ws`, `mqtt`, `signalr`, `graphql subscribe` and `send --watch` end when the program that reads their output has gone, as in `| head`. They used to run on for nobody.
- `mqtt` uses `--proxy`. It used to connect directly without saying so. `mqtt://` and `mqtts://` need an `http://` proxy and refuse any other; `wss://` goes through any.
- A user and password in an address (`https://user:password@host/`) sign in with Basic, as with curl, in every command that sends (`serve` refuses such an address). They were dropped without a word. `sse`, `ws`, `signalr`, `mqtt` and `browse` no longer print them.
- `signalr` keeps `--access-token`, `Authorization` and `Cookie` for the hub they were given for. A hub that hands the client on to another host got them sent there too.
- `mitm --export-collection` and `--export-openapi` keep the address of every site in the traffic. All requests used to get the address of the first one.
- A cassette holds a form upload (`send -F … --cassette`) as it was sent. It held no body, and a replay sent an empty request and passed.
- `graphql subscribe` honours `--resolve`, `--connect-to`, `--interface`, `--unix-socket`, `--named-pipe`, `-4`, `-6` and `--sni`. It used to ignore them.
- `connections` accepts servers pinned with `certapi trust add`.
- `signalr --on` filters the output of `--json` too, `ws` and `mqtt --publish` leave out the byte-order mark Windows PowerShell puts in front of piped text, and `ws` ends within 5 seconds when the server does not answer its close.
- An untrusted server certificate is explained, by every command that connects: expired, issued for another name, self-signed or from an unknown issuer, with the command that shows it and what to do about it. A server that drops the connection because it got no client certificate is reported as that.
- `--wire`, `--wire-file` and `--frames` work for `http://` addresses. They used to show nothing.
- `{{variables}}` in assertions are filled in, for `run`, `send --assert` and `send --until`.
- `certapi run` finds a saved request whose name contains slashes, such as one made by `import curl`.
- `-o /dev/null` and `-D /dev/null` discard the output on Windows. `-w` is read when it is quoted inside a whole curl command.
- `certapi serve` keeps running when a client with large headers disconnects early. So do the `/metrics` page of `guard`, the `pki` server and `twin`.
- `serve --h2-listener` and `bench --raw-engine --http2` read Huffman-coded headers, which Node, browsers and most other HTTP/2 programs send.
- A response whose `Content-Encoding` is wrong keeps its status, and the error says so. `fuzz` no longer hides such pages.
- `mitm` decodes previews of `deflate` bodies.
- `mitm` passes event streams, WebSockets, and transfers of any size through as they arrive. It used to hold back event streams, close WebSockets, and answer 502 to downloads over 32 MB. The HAR says when a response broke off or was larger than 32 MB.
- `mcp --http` answers `ping`, listings and cancellations while a tool runs, and ends a call that is cancelled or whose client has gone. One slow call used to block every other client until it finished.
- Two saved requests with the same name no longer appear twice in the MCP server's resource list.
- `serve` no longer sends one caller's cookies along with another caller's request, also with `--shadow`. With `--cookie-jar`, each cookie is sent once.
- `serve` signs in to sites and proxies that use Windows authentication when the 401 or 407 comes with a page, which it usually does.
- `serve` ends the caller's response when the site breaks off, closes its connection to the site within about two seconds after the caller has left, and forwards the body of a GET request.
- `serve` sends 204 and 304 without chunked framing, and answers HTTP/1.0 callers when the site sends a chunked response. They used to get a 502.
- `serve --h2-listener`: cancelling one request no longer breaks the others on the connection, and a site's `headers` from `--routes` are sent.
- `serve --print-pac` says that the script needs a real proxy, such as `certapi mitm`.
- `mitm --system-proxy` puts the Windows proxy setting back when its window is closed, and the next `mitm` repairs what a killed one left behind.
- `mitm` exports and `serve --record` are written when the console window is closed, and `mitm` keeps an earlier capture when it cannot start.
- `mock` and `mitm` keep answering while text is selected in their window or nobody reads their output.
- `mock` sends no body with 204, 304, 1xx and HEAD.
- `browse --user-data <dir>` keeps cookies between runs. It replaces `--profile`, which never could. `browse` also reports an unusable TEMP folder at once and keeps to `--timeout`.
- The `serve` log and the output of `cors`, `bench`, `proxy` and `crawl` show credentials in addresses as `REDACTED`.
- A query that is part of a saved request's address is sent, together with the parameter rows. It used to be dropped. Parameters of an address with a `#fragment` are placed before the fragment; they never reached the server.
- `import curl` saves the request that curl makes: `-d @file`, `-T`, `--digest`, `--ntlm`, `--url-query`, and `;type=` and `;filename=` in `-F` were misread. What a saved request cannot hold, such as a proxy, is named in a warning, and a missing body file stops the import.
- `import curl` refuses the path of a file. It used to save it as the address of a request.
- `import postman` brings requests over as Postman sends them. It ignored path variables, encoded query values twice, and replaced a Content-Type that was set by hand. Scripts are named in a warning.
- `import insomnia` translates variables inside environments and keeps inherited variables, path parameters, queries and folder settings. WebSocket and gRPC requests are named in a warning.
- `import bruno` fills in path parameters with similar names correctly, and carries headers and variables of the collection and its folders into the requests.
- `import http` resolves variables that are built from others, reads the body from a `< file` beside the `.http` file, and leaves response scripts out of the body. What it does not import is named.
- `import har`, `run <file.har>` and `--diff-har` send recorded form fields, binary bodies and multipart bodies again. They used to send an empty body and could report a pass. An entry whose body is missing from the archive fails.
- `--har` records the body of `-F` requests, with secret fields redacted.
- `certapi curl` uses credentials in the URL, reads `;type=`, `;filename=` and `<file` in `-F`, adds the file name to a folder address with `-T`, and sends the bytes of a `-d @file` as they are.
- `send -F` accepts `;filename=` to set the name a file is sent under.
- A saved request with the content type "(none)" is sent without a Content-Type. It used to be sent as text/plain.
- `export code` writes snippets that run. A client certificate no longer breaks the curl and Python code. Form parts, Digest, Windows and AWS sign-in, the proxy, the HTTP version and the timeout are carried over or named in a warning. PowerShell files are written so that Windows PowerShell 5.1 reads text outside ASCII correctly.
- `export sdk` clients use the API's own field names, enum values, arrays and 64-bit numbers, and support Swagger 2 bodies, form fields and server addresses.
- `export openapi` keeps the server of every request, declares path parameters, counts what it really wrote and names what it left out. It no longer writes `user:password@` or secret query values into the server address.
- `doctor` fails, with the reason, on a certificate that `send` would refuse, and honours `--ca-file`, `--insecure` and `certapi trust`. It used to exit 0. It also fails when the server gives no HTTP answer, says when a client certificate is missing, and hides keys in URLs.
- Schema checks no longer reject valid amounts, such as 294169.09 for `multipleOf: 0.01`, and tell large whole numbers apart.
- `map` reports a start page that cannot be read, exits 1 and leaves existing files alone. Path parts that a script fills in become variables, and scripts and links written without quotes are found.
- `certs --inspect-file` says whether a password is missing or wrong, and shows a `.pfx` that has no private key.
- Exports, notes, reports and `mcp` recognize the same names of secrets, `clientSecret`, `apiToken`, `X-Auth-Key` and `sessionid` among them. A value under such a name could be written in plain text by one of them and masked by another.
- `certapi curl --debug` shows the options it was given, not their values. A password, a token or a body used to appear in the log.
- `export workspace -o` refuses to write over the workspace it exports. The exported copy, without the secrets, used to replace it.
- `--cookie-jar` keeps the cookies of commands that run at the same time, and `send` and `run` exit 1 when the jar could not be saved. They used to report success.
- Two `mcp` servers can write to one `--audit-log`. Each used to number its own entries, and `--verify-audit` then called the log tampered with.
- Folders that OneDrive keeps in the cloud can be exported to. They were refused as links.
- A `.env`, `.http` or `.chain.json` file in a folder workspace that is not UTF-8 is refused with its name. Its accented letters used to be replaced, and saved that way.
- `token` masks a key in the address it says it is asking.
- `import curl` leaves out what the shell does around a pasted command: a pipe, a redirection, a comment, the next command. `curl … | jq .` used to be saved as a request to `.`, and two pasted commands became one request with the cookies of the first and the address of the second. `certapi curl` gives the reason when it refuses such a text.
- `curl` and `import curl` read an address without a scheme as `http://`, as curl does.
- `import openapi` and `call` fill in the defaults of the variables in a server address. When the document names no host, the imported requests start with `{{baseUrl}}`, and a note says so. They used to be saved with an address that could not be sent.
- `export sdk` from recorded traffic types a list by all of its items and an operation by all of its recordings, so a client reads the answers it was made from. From an OpenAPI document it writes schemas that are put together with `allOf`, and says which ones it leaves without a type.
- `export sdk` clients return the bytes of a PDF, an image or another file. They used to decode it as text, which damaged it.
- `export code powershell` sends cookies with Windows PowerShell 5.1, which leaves a Cookie header out without a word, and says when a header needs PowerShell 7.
- `audit --sarif` gives each result a relative path, which GitHub code scanning needs, and keeps the address beside it.
- `crawl` no longer reports a broken link for an image that is written into the page, and `map` follows links with `&amp;` in them to the right address.
- A request put before others in a folder workspace is run before them. It could be given the same place as the one after it and run in the order of the file names.
- `workspace import-dir` keeps two chains, or two environments, that have the same name. One of them was dropped.
- `certFile`, `keyFile`, and `workspace` in a configuration file are relative to that file, as `caFile` was. They used to be looked for in the folder certapi was started in, so a profile worked from one folder only.
- `config path` and `config profiles` work when the default profile needs an environment variable that is not set.
- `fuzz --safe-mode` sends nothing that writes: a wordlist that names such a method is refused, and the built-in list goes without them. It sent them all.
- `fuzz` shows and saves what it found when Ctrl+C ends it, and exits 1. Everything used to be lost, with exit code 0.
- `fuzz -o` writes the method of an endpoint that was found with another one than GET, so that the next run asks the same way.
- `fuzz` and `crawl --mirror` exit 1 when a result could not be saved. They only warned.
- `mqtt --publish` sends each piped line as it arrives. It used to wait for the end of the input, and did not heed `--seconds` or Ctrl+C until then.
- Two certapi commands in one pipeline no longer switch the console's code page under each other, which damaged accents and could leave the console changed. The code page is not touched any more.
- A second Ctrl+C ends `curl -d @-` while it waits for input.
- `daemon start` works when the TEMP folder does not exist, and gives the reason when it fails.
- `import openapi` adds the schema check for an answer the document describes by reference or under `*/*`, which is what some generators write.
- `import wsdl` puts an RPC operation in the namespace its binding gives. The server refused the request otherwise.
- `diff-env` shows the method of an operation without a name once.
- `trust add --from-url --ca` no longer calls a certificate self-signed when the server only left its issuer out.
- `run <file.har>` sends a recorded redirect and the request it led to once each. It used to follow the redirect and send the second request twice; `-L` still follows.
- HAR files hold the headers and body of each redirect, the time each request started, and the time its body took. Credentials in a `Location` header are left out of them.
- `send --diff <file.har>` compares a redirected answer with the recorded answer at the end of the redirects. It used to compare it with the redirect.
- `--pac` works with a script on disk, as a path or a `file:` address. It always failed.
- `ws` and `graphql subscribe` offer a sub-protocol given with `-H "Sec-WebSocket-Protocol: …"`. The connection used to fail when the server accepted it.
- When a server does not speak the HTTP version you asked for, the error says so. It used to blame a missing or refused client certificate.
- With `--ca-file`, a certificate from that CA that has expired or is not meant for servers is refused for that reason. The message also said that its issuer was not trusted.
- `--timeout` on `send`, `curl`, and `call`, and `--connect-timeout`, take decimals such as `1.5`.
- Header text outside ASCII is sent as UTF-8, as curl does. Such a request used to be refused, and `bench` and `fuzz --raw-engine` sent question marks.
- `--timing` and `-w` count the time the body took to arrive. They stopped at the headers.
- `--named-pipe` reports a pipe that does not exist at once. It used to wait for the whole time limit.
- When a `--har` file cannot be written, the results, reports, and assertions still come out, and the exit code is 1.
- A body too large for a JSON string is left out of `--har` and `send --json` with a note. The command used to fail.
- Commands that run at the same time can share one `--log-file`. Only the first one could write to it.
- `twin` answers only programs on this machine. A web page or another host name gets a 403 or 421; before, any page open in a browser could read and change its data.
- `twin --har` answers by method, path, and query, in the order they were recorded, and with the recorded headers. It used to give one answer for every query.
- `twin` keeps the type the specification gives an id, and a new item never takes the place of one that is there.
- `guard` gives up on a target that does not answer after 10 to 30 seconds, says when a webhook fails and when it works again, and gives each target a series of its own in `/metrics`. One silent server used to stop every check.
- `guard` and `pki serve` answer a HEAD request without a body.
- `mitm` answers a site whose certificate it does not trust, or one that never finishes the handshake, with a 502 that gives the reason. The connection used to close without a word.
- `mitm --export-har` keeps request bodies, with passwords and tokens masked, so `run <file.har>` can send them again. It keeps up to about 128 MB of bodies and notes the ones it leaves out.
- `mitm` passes header text and addresses outside ASCII on as they came.
- `mitm` makes a missing folder for its export files, refuses a file it cannot write before it starts, and exits 1 when a save fails.
- Certificates from `mock --tls` and `pki issue` name their issuer's key, which Python 3.13 and other strict clients need. The certificate of `mock --tls` is made anew once, so a pin on the old one has to be renewed.
- `mock --routes` no longer lists built-in routes that it does not serve.
- `--safe-mode` and `mcp --read-only` refuse a `GET` with a header such as `X-HTTP-Method-Override: DELETE`, which many servers treat as the method it names.
- `mcp --deny-path` also covers a path with `;parameters` in it.
- Response headers outside ASCII are shown and saved as the text the server sent. They came out as `Ã«` and the like.
- `curl -f` leaves the body of a failed response out, as curl does; `--fail-with-body` prints it. A switch given twice, as in `curl -s -sS`, is accepted.
- `doctor`, `tls`, and `audit` always see whether a server asks for a client certificate. After an earlier connection to the same server in the same run, they could report that it did not.
- `mqtt --publish` no longer fails when the broker closes the connection just as the piped input ends.
- `serve` passes cookies, file names, and other header text outside ASCII on byte for byte, and an address such as `/café` as `/caf%C3%A9`. Such a request used to fail with a 502 or arrive with question marks.
- `serve --h2-listener` answers `/_certapi/health` and `/_certapi/routes` itself, writes a log line for each request and the health line each minute, looks for renewed certificates, and answers a request over `--max-requests` with 503 at once, as the default listener does.
- `serve --h2-listener` answers a site that does not reply in time with 504, and an HTTP/1.0 caller without chunks in the body. Trailers after an early 413 or 503 no longer end the connection for the other requests on it.
- The help and the handbook say that `serve --h2-listener` refuses a request body over 64 MB unless `--max-body` is given.
- `serve --rewrite-location` puts the site's mount in front of a redirect to a path alone, such as `/login`. The browser used to end up at another site or a 404.
- `serve` refuses an upstream or shadow address, or a saved website, with `user:password@` in it. The password used to show in the startup table and in `/_certapi/routes`.
- `serve --record`, `--shadow-diff`, and `--shadow-export-suite` make a missing folder and refuse a file that cannot be written before the gateway starts. A recording that cannot be written at the end is kept in the temporary folder, and the exit code is 1. It used to be lost, with exit code 0.
- `serve --token` accepts `bearer` in any case.
- `serve --help` and the handbook say that `--cors` without a value admits only pages on this machine.
- **Text files that are not UTF-8 are refused, with the file and the line, instead of being sent with damaged letters.** Windows PowerShell 5.1's `Set-Content` writes such files; `batch`, `graphql`, `import`, `call`, `cors`, `diff-env`, `mock`, `twin`, `guard --targets`, `certs --target @file`, `serve --routes`, `browse --script` and others turned each accent in them into a replacement character. Text piped into `batch`, `graphql` and `ws` is checked the same way.
- `fuzz` asks for a wordlist line that is not UTF-8 with the bytes it has (`/caf%E9`), not with a replacement character.
- `mqtt --publish` sends piped lines that are not UTF-8 byte for byte.
- Text typed or pasted at a console keeps every character, whatever the code page: a euro sign reaches `ws` as a euro sign, and `curl -d @-` sends typed text as UTF-8.
- `-D -` prints the status line and headers to stdout, as curl does, instead of writing a file named `-`.
- `certapi curl` puts the headers of `-I` and `-i` into the `-o` file, as curl does, so `-I -o /dev/null -w '%{http_code}'` prints the status code alone.
- `-b <file>` reads the jar that `--cookie-jar` (and `certapi curl -c`) writes; its cookies were left out without a word. A file with no cookie in it that can be read gives a warning.
- `certapi curl -H "Accept-Encoding:"` leaves that header out.
- PowerShell completion inserts names with accents correctly at any code page, and `token --grant` completes `code` too.
- `certapi --version`, `help`, `completion` and `wiki` work in a folder whose configuration file is broken.
- `token inspect` reads an unsigned token, which ends in a dot; `inspect` says so when a file it was given is not there.
- `schema` assertions and `--openapi` checks look at `dependentRequired`, `dependentSchemas`, `dependencies`, `propertyNames`, `additionalItems`, `minContains`, `maxContains`, `unevaluatedProperties` and `unevaluatedItems`; a schema that used one of them passed whatever it said. `minLength` and `maxLength` count characters as the specification does.
- `mock --har`, `serve --replay` and `twin` answer with a recorded compressed body so that clients can read it; many arrived with a `Content-Encoding` that did not match the body, or without the one they needed.
- `mitm` says how many exchanges its HAR file holds and warns when older ones were left out; it counted all of them although only the last 10,000 were written.
- `mitm` closes a tunnel on which nothing is sent for 30 seconds; such tunnels could use up every place and block the proxy.
- `guard` sees a renewed certificate at the next probe; it could go on reporting the old one.
- `mock` routes with `"then": "reset"` really reset the connection.
- `mock` leaves out a route's own `Content-Length` and `Transfer-Encoding`, with a warning when they are wrong; both versions were sent, and clients rejected the answer.
- `mock` says so the first time it closes a connection because 256 are open.
- The warm daemon stops a request when the command that asked for it is gone.
- `crawl --mirror` gives every page a file of its own; pages with long names, or names that differ only in case, overwrote each other.
- **`fuzz --save-collection` and `map --collection` save no path that reads an environment variable.** A wordlist line or a page with `{{env:NAME}}` in an address made `run` send that variable to the server.
- `serve --record` redacts credentials in compressed bodies too. A body whose encoding cannot be read here is left out of the recording, with the reason, when it is of a kind that holds credentials.
- `browse` closes its browser and deletes its temporary folder when it is stopped while the browser starts.
- `tui` draws properly in a classic console window; it printed raw escape codes there.
- `twin`, `mcp --http` and `mitm` get a refusal across while the client is still sending; it could be lost in a reset connection.
- `serve` follows `--connect-to`, `--interface`, `--unix-socket`, `--named-pipe` and `--proxy-header`, for WebSockets and `--h2-listener` too; it accepted them and connected to the original address.
- `serve` checks `--pinnedpubkey`; it relayed to a server with any key.
- `serve --http2-prior-knowledge` speaks HTTP/2 to `http://` sites, and `--pac` decides for WebSockets too; both were ignored.
- `serve` refuses options that cannot apply to it, such as `--http3`, `-L`, `--compressed`, or `--retry-on` without `--retry`; it accepted them without a word.
- When `serve` cannot reach a site, the 502 says why, for example that the certificate's issuer is not trusted; it said "see inner exception".
- A HEAD request that `serve` answers itself gets a proper answer; the connection was reset.
- `serve --allow-upgrade` tells the client the sub-protocol the upstream chose; it always named the first one offered.
- `serve --h2-listener` delivers a refusal to a caller that is still sending, and answers `Expect: 100-continue`; the refusal could be lost, and uploads waited.
- `serve --replay` applies the browser options and the response header rules to recorded answers; it ignored them.
- `serve --shadow` reports say how many exchanges they leave out, and drop identical ones first; older ones were dropped without a word, drifted ones included.
- `serve --record` keeps an event stream whichever side ended it, and leaves out a body that broke off, with a note; the stream could be missing, and the part of a body that had arrived was recorded as the whole answer.
- `doctor`, also as an MCP tool, follows the routing options; it diagnosed another connection than the one `send` makes.
- `doctor --check-revocation` gives the right answer for a private CA named with `--ca-file`; it said the status was unknown.
- A POST, PUT, PATCH or DELETE without a body is sent once; it could go out four times when the server closed the connection without answering.
- `graphql subscribe` over SSE follows redirects only on the same origin, or from http to https on the same host, and honours `--no-redirect`, `--max-redirs` and `--show-redirects`; it took the headers, the body and the client certificate to any host.
- A typed `Host` header no longer changes the name in the TLS handshake or the certificate check through a proxy, over HTTP/3, or in `sse`, `ws` and `graphql subscribe`; it replaced the address's own name there.
- A typed `Host` header is dropped when a redirect leads to another origin; the new server was asked for the old name.
- A redirect address that ends in `%20` is followed as given; the space was lost.
- `certapi curl -L -X POST` keeps the method after a 301, 302 or 303 and drops the body, as curl does; it went on with GET.
- `token --grant code` waits for the real sign-in redirect; any first connection to the port ended the wait.
- `mqtt --count` exits 1 when the broker disconnects before that many messages; it exited 0.
- `batch` and `diff-env` accept a pinned certificate on a host reached by a redirect; the pin was ignored when the first host had none.
- A connection that an HTTP/1.0 server is about to close is not used again; the next request could fail.
- Header assertions see every value of a header, and headers are shown as the server sent them; only the first value was checked, and lists were taken apart.
- **A HAR file has the passwords, tokens and keys in request bodies redacted, also in a body sent from a file.** Only `access_token` and `password` at the top of a typed JSON body were left out.
- Headers such as `Ocp-Apim-Subscription-Key`, `X-Functions-Key`, `X-JWT` and `X-PIN` count as credentials everywhere; their values were shown in files and reports.
- `config show` hides every header that counts as a credential, and the password of a proxy written without `http://`; some were shown.
- `token --debug` logs the server's answer without its tokens; it logged the raw answer.
- `run --json`, `fuzz`, `connections`, `crawl --json` and `--show-redirects` show addresses without their passwords and keys; they showed them in full. (`crawl --json` keeps the query as it is.)
- `run --diff-har`, `send --diff` and the MCP tool `diff_known_good` show credential headers as `[redacted]`; they printed the live value. A value that the recording left out no longer counts as a difference.
- A locked `.env.local` is waited for, and then stops the command with exit code 3; the request was sent without its secrets.
- Two commands that reach one workspace by different paths, or from different logon sessions, no longer overwrite each other's values.
- Commands that run at the same time on a folder workspace with an empty collection no longer fail.
- A folder workspace keeps the CRLF line ends of a body, and says so when it cannot; they became LF.
- A cookie jar can be read while another command saves it; the read could fail.
- `cassette diff` compares exchanges with the same method, path and query, and lists added and missing ones; it went by position, so one extra request made everything after it differ, and recordings of different addresses could count as identical.
- `cassette replay` works with a browser's HAR file: it names and leaves out entries that are not http(s), drops the pseudo-headers of HTTP/2, and compares a recorded redirect with the redirect; it stopped, or reported differences that were none.
- Saving a cassette waits a moment when another program has the file open; the save failed.
- OpenAPI checks follow a `$ref` to any place in the document, and a warning names one that leads nowhere; a correct answer failed the check.
- A required property marked `writeOnly`, such as a password, is no longer demanded of an answer, and `twin` leaves it out of the answers it makes up.
- `export sdk` gives each schema that is referenced by its place in the document a type of its own; two of them could end up as one.
- `--starttls` reads SMTP and FTP greetings of several lines and LDAP answers in several pieces; it reported that the server refused TLS.
- `certs --inspect-file` uses the other certificates in the file to build the chain; it reported an incomplete chain.
- Imported requests keep query escapes that are not UTF-8, such as `%E9`; they were sent as `%25E9`.
- curl snippets follow redirects (`-L`, `--max-redirs`) when the request does; they stopped at the redirect.
- `--cert-password`, `--key-file` and `--cert-pin` without a certificate are refused; the request went out without one, and nothing said so.
- `crawl` asks for a link that ends in `%20` as it is written, and shows addresses as they are sent; the space was lost.
- `graphql query` and `graphql introspect` honour `--show-redirects`, and `graphql subscribe` refuses `--http2` and `--http3`, which a subscription cannot use; they were ignored.
- After a redirect to another origin, a HAR file lists the request there without the credentials that were not sent to it; a replay sent them.
- `token inspect` says so when a file holds more certificates than the one it shows.
- The times that `guard` prints say that they are UTC.
- `--proxy-header` reaches the proxy for `http://` URLs too, on the request itself; it was sent only in the CONNECT for `https://`.
- `serve --shadow` and `browse` send a DELETE or another changing request without a body once, as `send` does.
- `serve` and `browse` pass on response headers as the site wrote them; lists were taken apart, and dates and addresses rewritten.
- A Content-Type typed with `-H`, or sent by a caller of `serve`, goes out without a body as well; it was dropped without a word.
- `mqtt`, `signalr` and `graphql subscribe` name the time limit when it runs out before there is a connection; they said "The operation was canceled."
- The certificate files of `serve --tls` are replaced even when another program has them open for a moment; that ended in an error or a new certificate.
- `import har`, `import openapi` and `import wsdl` leave out a request that holds `{{env:NAME}}`, and the other imports keep it, each with a warning. `call` and `diff-env --openapi` refuse such an operation. Before, running one sent the value of that environment variable to the server the file names, without a word.
- Compressed bodies are kept in a cassette as text, without the credentials in them. Before, they were kept as bytes with the credentials inside, also in what `cassette show` and `cassette export-har` gave out, and `export sdk --from-har` typed them as binary.
- `cassette replay --base-url` and `cassette diff` count a redirect to the recorded host as the same when it leads to the new host. Before, it was reported as a change.
- `twin` answers schemas built with `allOf`, `oneOf` or `anyOf`, and lists without a `type`. Before, it answered `{}`.
- `export sdk` makes `readOnly` properties optional in the types a request sends. Before, the client demanded them from the caller.
- A request in a `.http` file without a name is named after its method and path. Before, the name included the query, which can hold a key.
- `bench --raw-engine --http2` sends a request again on a new connection when the server ends the old one just before it. Before, such a request could be counted as a network error.
- `--wire`, `--wire-file` and `--trace-verbose` hide the values of credential headers on HTTP/2 connections, and in the header lists that .NET writes into its trace events. They were shown there in plain text.
- A proxy given with `--proxy` no longer gets the user name and password that a profile or a saved request holds for a different proxy.
- An issuer pin (`trust add --ca`) refuses a server certificate that has expired or is meant for clients only. Pins of a certificate or a key are as before.
- Passwords in a multipart body that is saved as text, and in a JSON body that starts with a byte-order mark or a `)]}'` line, are left out of folder workspaces, exports and HAR files. So is a password in the address that an ordinary environment variable holds.
- `twin --diff-out`, `serve --shadow-diff` and the HTML report of `run --diff-har` leave out passwords and tokens where a whole object, list or body differs.
- `ws --expect 0` exits 1 and says how many lines went out when the connection ends before the input does. `signalr` exits 1 when the hub closes with a call unanswered, and `signalr --count` prints no more events than it was asked for.
- `mitm` leaves out a response body in an encoding it does not read, such as zstd, and says so in the HAR. It used to record the compressed bytes as text. Text in ISO-8859-1 or Windows-1252 is recorded correctly, and `--host` refuses a pattern that can never match.
- `fuzz` keeps the client certificate and credential headers for the server of the base URL. A full URL on a line of the wordlist got them too.
- `import postman`, `import insomnia` and `import bruno` add to an environment of the same name. They used to replace it, along with your own variables and secrets in it.
- The MCP server's `diff_env` no longer fills in environment variables of this machine in the paths an agent gives it.
- Tab completion in Bash takes the names of saved requests and environments as plain text. A name with `$(...)` in it was run as a command. Names with spaces and quotes complete now, and so do the severities of `audit --fail-on`.
- An AWS or HMAC signature covers the `Host` header you typed. It covered the address's own host instead, so a private endpoint reached by its own address answered that the signature did not match. A signed `x-amz-` header given twice is signed as it is sent.
- A redirect to another origin goes without every header that carries a credential, such as `X-Api-Key`; only `Authorization`, `Cookie`, `Proxy-Authorization` and `Host` stayed behind before. From `http` to the `https` address of the same host a key header still goes along.
- `token --grant device` accepts a pinned certificate only for the host it was pinned for. A pin for the device host also counted for the token host.
- An `Authorization` header typed with `-H` wins over `-u` and `--bearer`, as in curl. Both went out in one header that no server accepts.
- A stored token or a profile's `Authorization` header no longer takes the place of `--digest`, Windows authentication, `--aws-sigv4` or an HMAC signature in that header.
- A certificate file typed with `--cert-file` or `-E` is opened without the `certPassword` and `keyFile` that belong to the profile's own `certFile`.
- `send` with a cassette or a `-D` file that cannot be written prints everything else, checks the assertions and exits 1. It stopped with exit 3, which means that nothing was sent, or lost the answer. A missing folder for `-D` or `-o` is refused before sending.
- `send --watch` and `--all-ips` refuse options about a single response, such as `--assert`, `-o` and `-w`, which were silently left out, and `--all-ips` keeps to `-4` or `-6`.
- `send -G -d @file` puts the file's text into the address, not the name of the file.
- `certapi curl` reads `--retry-delay` in seconds and retries 408 and 500 as well, as curl does.
- `call` refuses a path parameter that is empty, `.` or `..`, which called another address, such as the whole collection. It checks no body after `HEAD`, 204 and 304.
- HAR files have every field HAR 1.2 requires, so browser tools open them. Files from earlier versions are still read.
- `send --warm --trace` prints the trace, `token` takes an empty `access_token` as a failure, and `token --safe-mode inspect` works.
- `audit` judges the address it is given and names where it redirects to; it reported on the target of the redirect. Something that is not a web address is refused.
- `guard` checks the first answer when a status of 300 to 399 is expected, and reports the certificate that expires first on the way through redirects. Targets from a file without limits of their own get the typed `--slo-ms` and `--cert-warn-days`.
- `cors` says that nothing was checked, and exits 1, when a request needs no preflight and was not sent. It said that the request was allowed.
- `tls --pinnedpubkey` reports a server whose key is not one of the pins; the option had no effect.
- `mock --har`, `serve --replay` and `twin` find a recorded request whose address has encoded characters, and leave out recorded requests that got no answer.
- `twin` answers as the specification describes with `2XX`, `default`, other JSON types and examples, and refuses a file of another kind, an empty cassette and a `--diff-out` it cannot write at the start.
- `map` resolves relative addresses against a page's `<base href>`.
- `serve --cors` takes an origin as a browser writes it (a path is dropped, capitals and a default port are fine) and refuses a wildcard; such values matched no page. `--no-cors` and `--no-browser` work with a profile that sets other CORS options, and `--vhost` names a suffix that is not a host name.
- `serve` keeps the `#fragment` of a redirect it rewrites, compares compressed answers of a shadowed site by their content, and its HTTP/2 listener no longer refuses a caller that keeps to the announced number of streams.
- `pki` files end with a line break, so they can be joined into one, and revoking a certificate again without a reason keeps the reason it has.
- MCP: `export_sdk` returns a client that works when redaction is on, `diff_known_good` and `security_audit` are no longer announced as read-only, and `callsInLastMinute` counts without `--rate-limit`.
- `mcp --http` gives each client a session of its own. All shared one, so a client that ended its session ended it for the others.
- `mock --har` and `twin --har` send recorded text in the charset that its `Content-Type` names. `mock` also sends and reads header characters outside ASCII, and a route's header given as a list is sent once for each value.
- `mitm` notes in the recording that a picture or another body that is not text was not kept.
- `config show` and the start table of `serve` name the settings they left out (`maxConnections`, `maxRequests`, `connectionLifetime`, `retry`, `rewriteBody`, a site's `sni`, and beside `--browser` the origins of `--cors`).
- A cookie whose value has a comma is kept and sent back whole. It was cut into two, and a session could break by it.
- An `Authorization` header typed with `-H` wins over `--bearer` and `--basic` in `batch`, `bench`, `browse`, `crawl`, `fuzz` and `graphql` as well.
- Errors about files that are not valid JSON (imports, configurations, workspaces, routes, cassettes, data files, `.env.local`) no longer repeat the file's text, which could hold secrets.
- `import openapi` turns the path parameter `{id}` into the variable `{{id}}`, and names the parameters, bodies and credentials it leaves out.
- `import har`, `run <file.har>` and `--diff-har` leave out WebSocket and `data:` entries with a warning; those made the run fail.
- Imported addresses without `http://` get it, a path in an `.http` file goes to the server its `Host` header names, `?wsdl` stays `?wsdl`, and `import curl` keeps a `{{variable}}` in `--data-urlencode`.
- Importing a collection whose folder name exists already gives a warning, and `export openapi` refuses a name that two folders have.
- `bench`, `crawl`, `mqtt --publish` and `cassette replay` say what was left out when Ctrl+C ends them early, and exit 1. `crawl` also says when `--max-pages` left pages out.
- `bench` and `fuzz` with `--raw-engine` send a `POST` once; it could go out twice when the server closed the connection.
- `cassette record` with several `--url` keeps what it recorded when a later request fails, and checks every address first.
- `browse --script` prints the error a script ends with and exits 1; it printed `null` and exited 0.
- `graphql query --select` shows the server's errors, `graphql introspect --sdl` writes nested lists and default values as they are, and accents are printed as the server wrote them.
- `sse` and `graphql subscribe` show an event at once when its lines end with a carriage return only.
- `mqtt --count` prints no more messages than asked for.
- `crawl` reads a page in its own charset, and a `robots.txt` that starts with a byte-order mark.
- `--safe-mode` refuses method-override headers in `browse`, `crawl`, `diff-env`, `graphql` and `sse` too.
- The warning about a secret missing in `.env.local` says what is sent in its place, and exported Python, C# and PowerShell snippets handle header text outside ASCII or say that they cannot.
- `diff-env` puts `1` for a `{{variable}}` without a value in the path of a saved `GET` or `HEAD` request, as it does for a path parameter of an OpenAPI document. Both servers answered the name in braces with the same error, and that counted as parity.

## [3.3.2] - 2026-12-21

### Fixed

- The Windows request tabs now keep the Add button in one place. At the minimum window size you can read and edit a full row without scrolling past the instructions.
- Studio keeps its toolbar and actions in place across all ten views. The Obsidian sidebar and response tabs support the arrow keys, Home and End.
- Switching handbook tasks, stepping through a troubleshooting question and copying examples no longer resize the surrounding controls. Copy feedback is announced in place.
- The project page and screenshots use the current Afterglow artwork. The README and connection diagram include still versions for reduced motion.

## [3.3.1] - 2026-12-18

### Fixed

- **Obsidian Plugin Security, Runbook Approvals, and Redaction**:
  - Bound whole-note Runbook mutation and insecure-TLS approvals to the resolved method, URL, proxy, and client certificate; deferred confirmation of unresolved `{{var}}` placeholders until runtime resolution; blocked volatile capture population when assertions fail; and scoped session captures per note while ensuring `Certapi: Clear Volatile Session Captures` clears all per-note buckets.
  - Prevented CLI error messages from leaking expanded secret `-H` headers into runbook verification callouts, validated GraphQL JSON envelopes cleanly on non-GraphQL HTTP 200 HTML responses and null error items, enforced `diff-env` exit/comparison checks, and prevented Markdown callout/fence breakout via response timing fields.
  - Replaced regex-based JSON redaction with a lossless token scanner that preserves large integer precision, redacts shadowed duplicate keys, handles UTF-8 BOM/Unicode whitespace, validates exact-decimal/exponent numeric Luhn PANs under PII redaction, and scrubs nested credentials across URLs, `#fragments`, `?`-chained query keys, and free-text proxies in bounded linear time without destination spoofing.
  - Tightened `.gitignore` `**` glob matching in Vault Sync Guard and enforced vault path containment (rejecting symlinks and NTFS junctions) on Explorer collection exports.
- **Obsidian Plugin Interactive UI & Live Rendering**:
  - Updated the Concentric Seal SVG to follow Obsidian Dark (`LX 263`) / Light (`LX 512`) theme toggles live with wider stroke hit targets on every stage ring.
  - Fixed Explorer History labels for GraphQL runs (`GQL OK` / `GQL ERR`), removed duplicate method prefixes in `certapi-diff` tables, kept inline search inputs paired with action buttons in modals, rendered MCP `--print-config` output below host buttons, and kept compact table cells legible and horizontally scrollable on narrow 420px panes (`certapi-health` and `certapi-cassette`).
  - Added monotonic generation guards in Live Triage (including follow-up probes and `setContext`) and `QuickDoctorModal` to discard superseded slow probes, and preserved rendered response header URLs during in-flight `Copy cURL` clicks and cancelled confirmation modals.
- **Offline Handbook Export (`certapi wiki export`)**:
  - Added symlink/reparse-point and hard-link overwrite defenses during `certapi wiki export` and hardened `ExportCommand` file-write containment.

### Changed

- Bumped project and Obsidian plugin versions to `3.3.1`.

## [3.3.0] - 2026-12-18

### Added

- **Obsidian Desktop Plugin (`certapi-3.3.0-obsidian-plugin.zip`)**:
  - Added a desktop-only (`isDesktopOnly: true`), zero-npm-dependency Obsidian plugin under `obsidian-plugin/` bundled deterministically via `tools/build-obsidian-plugin.py` and packaged into every release (`SHA256SUMS.txt` and SLSA-attested).
  - Added seven live executable Markdown code blocks (`certapi` with dual YAML and `.http` syntax, `certapi-doctor` with an interactive native-SVG Cyclorama Dawn concentric seal, `certapi-health`, `certapi-audit`, `certapi-diff`, `certapi-inspect`, and `certapi-cassette`) with manual-click network defaults, opt-in auto-run for offline inspect and read-only health blocks, default `--safe-mode`, Cancel-focused mutation confirmation modals, redacted Markdown writeback, and Vault Sync Guard scanning for unignored `.env.local` or private key files.
  - Added YAML frontmatter context binding (`certapi_cert`, `certapi_base_url`, `certapi_store`, `certapi_workspace`, `certapi_env`, `certapi_safe_mode`, `certapi_vars`), volatile in-memory cross-block capture chaining, and the whole-note Runbook Runner with dynamic mutation/insecure-TLS confirmation and redacted verification callout stamping.
  - Added the four-tab Certapi Explorer sidebar (Windows store & PKCS#11 certificates, bound `.http` workspaces, ephemeral session history, and local 10-panel CertAPI Studio launcher), the live auto-advancing mTLS Failure Triage Tree view, right-click editor actions (secret-scrubbed cURL conversion, offline token/cert inspection, URL doctor probe), typed SDK export modal, vault-scoped loopback MCP Control Center, and read-only `obsidian://certapi?...` URI deep links.
  - Added Cyclorama Dawn `LX 263` / `LX 512` plugin styling with an optional Settings toggle to blend card surfaces with the active Obsidian theme.
- **Offline Handbook CLI (`certapi wiki`) & Chapter 36**:
  - Added `certapi wiki list|read|search|export <dir> [--obsidian] [--overwrite] [--limit <n>] [--json]` backed by the embedded handbook resources in `ApiTester.Core` (with `--obsidian` rewriting prose chapter links to `[[wikilinks]]`, escaping table pipes, preserving code fences/inline code, rejecting symlink/junction targets, stamping YAML frontmatter, and emitting `00-MOC-Certapi-Handbook.md`).
  - Added `wiki/36-Obsidian-Plugin.md` and updated `wiki/00-Table-of-Contents.md`, `wiki/02-Installation.md`, `wiki/21-CLI-Reference.md`, `docs/wiki/`, `docs/llms*.txt`, `docs/index.html`, and `README.md`.

### Changed

- Paired the CertAPI shield artwork with an engraved certificate and gold seal across the project cover and landing page.
- Kept shortcut labels together and chapter headings visible on narrow handbook viewports.

## [3.2.0] - 2026-12-14

### Changed

- The Windows app and Studio share the shield icon, clearer controls and matching dark and light themes. The desktop header keeps the certificate picker and status visible in smaller windows.
- The project page shows the desktop shortcuts and compares two recorded requests with and without a client certificate.
- The handbook, Studio and HTML reports carry their own fonts and artwork. The single-file handbook works offline.
- The release workflow now stages verified downloads for the maintainer to publish.

### Fixed

- Destructive confirmation dialogs start on Cancel and identify the affected item.
- Text and form options stay readable in the dark theme. The body editor has room for an editable line at the minimum window size.
- The active request tab stays in view when you resize the window or enter a long path.
- Test rows and network details fit in shorter windows. Existing status labels update with the theme.
- The handbook fits narrow screens and supports keyboard navigation between chapters.

## [3.1.0] - 2026-12-11

### Added
- **Cyclorama Dawn Web Handbook & Air-Gapped Single-File Edition (`tools/build-wiki.py`)**:
  - Added a zero-dependency Python stdlib handbook compiler emitting `docs/wiki/` (36 full chapters, instant `Ctrl+K` / `/` full-text search, responsive chapter sidebar, right-rail scrollspy TOC, `.rfs-code-card` syntax highlighting with Copy, and `LX 263` Dark default / `LX 512` Light toggle).
  - Added an **Interactive Visual CLI Command Builder** (`docs/wiki/builder.html`, covering 12 workflows with task-scoped output formats, PowerShell single-quoting, and inline flag breakdowns) and an **Interactive mTLS Failure Triage Tree** (`docs/wiki/triage.html`, stepping from 400 No SSL Cert, TLS inspection proxies, Proxy 407, handshake resets, CORS failures, and expired certs to exact diagnostic commands).
  - Added `--single-file` air-gapped HTML5 handbook packaging (`certapi-3.1.0-handbook.html`, strict SHA-256 hash-locked CSP, zero external requests, verified internal section anchors) alongside `certapi-3.1.0-wiki.zip` in `scripts/package-release.ps1` and `.github/workflows/release.yml`, plus CI drift checking (`tools/build-wiki.py --check`).
  - Generated AI-native documentation indexes (`docs/llms.txt` and `docs/llms-full.txt`) and embedded all 37 `wiki/*.md` chapters into `ApiTester.Core` (`EmbeddedWiki.cs`) for offline querying.
- **Complete v2/v3 Narrative Handbook Chapters & Executable Docs Verification**:
  - Added chapters `29-Certapi-Studio.md` through `35-High-Throughput-Batch-Bench-and-SDKs.md` and refreshed `00-Table-of-Contents.md`, `02-Installation.md`, `20-MCP-Server.md`, `21-CLI-Reference.md`, `wiki/README.md`, `README.md`, and `docs/index.html`.
  - Added `WikiExecutableDocsTests` validating every `certapi ...` command and option across `wiki/*.md`, `docs/USAGE.md`, `docs/index.html`, and `tools/wiki_assets/wiki.js` against the live CLI parser, plus executing canonical offline and loopback handbook examples on both Windows and Linux.
- **MCP Server Expansion (`certapi mcp`)**:
  - Added MCP prompt runbooks (`prompts/list`, `prompts/get` — 6 prompts), URI resource templates (`resources/templates/list` — 3 templates), and argument autocomplete (`completion/complete`) across both handshake-era (`2024-11-05..2025-11-25`) and stateless `2026-07-28` protocol revisions.
  - Added 3 tools (`security_audit`, `wiki_search`, `session_summary` — 27 tools total) and 4 live/offline resources (`certapi://session/policy`, `certapi://session/stats`, `certapi://certs/health`, `certapi://wiki/index`, `certapi://wiki/{slug}`).
  - Added runaway-agent circuit breakers (`--max-calls`, `--rate-limit`, `--budget-bytes`) and zero-socket `--dry-run` previews across HTTP, gRPC, WebSocket, SSE, CORS, doctor, revocation, drift, chain, and security audit tools.
  - Added tamper-evident SHA-256 hash-chained JSONL audit logging (`--audit-log`, offline `--verify-audit`, hashed arguments, policy-block `allowed: false` and summarized DLP `redacted: true` tracking) and active-DLP-redacted cassette recording (`--record-cassette`).
  - Added zero-admin loopback-only Streamable HTTP transport (`--http <port>`, `--http-token` / `CERTAPI_MCP_TOKEN`, `127.0.0.1` `TcpListener`, fixed-time Bearer auth, strict `Host`/`Origin` checks, `Mcp-Session-Id` validation and `DELETE /mcp` rotation, JSON + SSE responses, connection caps, and write timeouts) plus `notifications/progress` for `_meta.progressToken`.
  - Expanded `--print-config` to 7 MCP hosts (`claude`, `vscode`, `cursor`, `windsurf`, `zed`, `antigravity`, and AOT-safe `codex` TOML, plus HTTP config output and hardened case-insensitive/bundled/`-E`/proxy-userinfo secret refusal), and added `--preset safe` and `--self-check`.

### Changed
- Bumped project versions to `3.1.0` across `ApiTester.Core`, `ApiTester.Grpc`, `ApiTester.Cli`, and `ApiTester.App`.
- Updated `.github/workflows/ci.yml` and `.github/workflows/links.yml` to check handbook drift, single-file anchor integrity, and `docs/wiki/*.html` links.

## [3.0.0] - 2026-12-11

### Added
- **Certapi Studio (`certapi ui` / `certapi-studio.cmd`)**:
  - Upgraded the embedded Cyclorama Dawn v2.3.2 loopback workbench (bundled directly inside the `< 25 MiB` Native AOT `certapi.exe`) into a 10-panel Studio: **Request** (with searchable, paginated `WorkspaceWal.SearchIndex` history), **Doctor** (live dark/light `DoctorSealSvg` rendered cleanly under strict CSP + one-click HTML report export), **Audit**, **Bench** (supporting `--pipeline` and `--streams` with live HDR latency histogram SVG buckets), **Chains** (visual step viewer + runner with secret redaction), **Inspect** (offline JWT/SAML/X.509/CRL/OCSP/ASN.1/SPNEGO/NTLM/OIDC decoder), **Cert Health** (fleet expiry & trust radar), **GraphQL** (`__schema` SDL browser + query runner), **Diff Env** (side-by-side contract drift viewer with cross-origin workspace secret stripping), and **PKI Lab**.
  - Added authenticated Studio JSON endpoints (`/api/workspace/history`, `/api/report/html` returning JSON `{ fileName, html }` for client-side Blob download without same-origin HTML under `/api`, `/api/chains`, `/api/chains/run`, `/api/inspect`, `/api/certs/health`, `/api/graphql/introspect`, `/api/graphql/query`, `/api/diff-env`) enforcing Host/Origin/Sec-Fetch-Site/HttpOnly Cookie + CSRF binding, concurrency gates, DoS caps, and `--safe-mode`.
  - Added dedicated `certapi-studio.cmd` shim (`certapi.exe ui --webview %*`) and 5 new multi-call `.cmd` shims (`inspect`, `workspace`, `cassette`, `diff-env`, `graphql` — 21 shims total) in `scripts/package-release.ps1`.
- **Corporate Read-Only Safe Mode (`--safe-mode`) & Supply-Chain Trust**:
  - Added global `--safe-mode` (and `certapi.config.json` `"safeMode": true`, monotonically enforced with no override flag) across CLI commands, `batch`, `mcp`, `diff-env`, `graphql`, and Certapi Studio — permitting read-only `GET`/`HEAD`/`OPTIONS` and verified read-only GraphQL queries while refusing mutating HTTP methods, protocol writes, active security probes, and host trust/proxy/PKI/binary changes with exit code `2` (or HTTP `403` in Studio).
  - Added CycloneDX 1.5 SBOM generation (`tools/generate-sbom.ps1`, emitting `certapi-<version>.cdx.json`), WinGet 1.9 portable manifest generation (`tools/generate-winget.ps1`), and post-publish GitHub SLSA build provenance attestation workflow (`.github/workflows/attest-release.yml`).
- **Ticket-Ready Self-Contained HTML Reports (`--html-report`) & Parametric Diagnostic Seal**:
  - Added pure-C# `DoctorSealSvg` (zero `<style>` / `style=` attributes, strict CSP compatible) and `HtmlReportBuilder` with static SHA-256 hash-locked CSP, automatic secret redaction across every rendered field, dark (`LX 263`) default with opt-in light (`LX 512`) toggle, print styling, and client-side filtering — wired into `doctor`, `run`, `bench`, `audit`, `certs --health`, `cassette diff`, `diff-env`, and Certapi Studio.
- **Offline Auth & PKI Inspector (`certapi inspect`) & Fleet Certificate Health Radar (`certapi certs --health`)**:
  - Added 100% offline `certapi inspect` (`AuthTokenInspector`) decoding JWT/JWS, SAML 2.0 (raw XML, HTTP-POST Base64, and bounded-inflation HTTP-Redirect URL+Deflate with DTD-prohibited `XmlReader`), X.509/CRL/OCSP/ASN.1 PEM and DER trees, SPNEGO/NTLM (redacting offline-crackable NTLMv2 responses), and OIDC discovery JSON.
  - Added `certapi certs --health` (`CertHealthRadar`) auditing local certificate store entries and remote TLS endpoints concurrently for expiry thresholds (`--warn-days`, `--fail-days`), trust chains, and optional revocation with text, JSON, Prometheus (`--prometheus`), and HTML (`--html-report`) output.
- **Git-Native Plain-Text Folder Workspaces (`certapi workspace`)**:
  - Added `FolderWorkspace` and `WorkspaceStore` abstraction allowing `--workspace <dir>` across CLI commands and Certapi Studio alongside legacy `state.json`, storing human-readable `.http` requests, `.env` non-secret variables, and `.gitignore`-protected `.env.local` secrets (`certapi workspace init | export-dir | import-dir | status`).
- **Time-Travel Session Cassettes (`certapi cassette`) & Cross-Platform Digital Twin**:
  - Added redacted `.certsnap` session cassettes (`CassetteArchive`) supporting `record` (from HAR or live URLs), `inspect`, `replay` (with `--diff` and `--fail-on-diff`), `diff` (`--html-report`), and `export-har`, plus `--cassette` recording on `send` and `batch`.
  - Migrated `DigitalTwinServer` to cross-platform `TcpListener` (no Windows `HttpListener` URLACL dependencies) and added `--cassette` playback support in `certapi twin`.
- **Cross-Environment Contract Drift Radar (`certapi diff-env`)**:
  - Added `EnvironmentDriftRunner` and `certapi diff-env` comparing two environments (base URLs, workspace collections, or OpenAPI 3.x specs with local `$ref` schema validation) across status codes, JSON structure/type changes, CORS parity, TLS downgrade, and latency regressions — safe methods only by default (`--include-mutations` opt-in), with `--json`, `--junit`, `--github-annotations`, and `--html-report` outputs.
- **DLP-Safe Enterprise MCP Gateway v2 & Typed mTLS SDK Generator**:
  - Upgraded `certapi mcp` with `McpDlpPolicy`: `--read-only`, iterative-DP canonicalized `--allow-path`/`--deny-path` globs (blocking `%2f`/`%5c`/`..` traversal), central pre-LLM PII & custom non-backtracking regex redaction (`--redact-pii`, `--redact-regex`) across tools, resources, and notifications, `--summarize-above` bounded LRU response caching (`McpResponseCache` + `query_response`), launch-pinned `--cassette`/`--openapi`, and 8 new work-safe tools (`inspect_auth`, `cert_health`, `diff_env`, `graphql_introspect`, `graphql_query`, `export_sdk`, `cassette_inspect`, `query_response`).
  - Added zero-dependency `SdkSchemaModel`, `SdkGenerator` (`csharp`, `typescript`, `python` with strict identifier sanitization and code-injection escaping), and `ProtoSdkAdapter` wired into `certapi export sdk`.
- **First-Class GraphQL CLI (`certapi graphql`), Zero-Schema `.proto` Inferrer & Cross-Platform Portable `net10.0` Build**:
  - Added `certapi graphql` supporting `introspect` (`--sdl`), `query` (`--variables`, `--operation`, `--select`), and `subscribe` over RFC `graphql-transport-ws` (with `ping`/`pong` and clean `complete` teardown) and GraphQL-over-SSE.
  - Added `ProtoSchemaInferrer` wired into `certapi export proto` inferring valid `proto3` schemas from raw protobuf/gRPC-Web captures (HAR, cassette, or binary) verified to round-trip through `ProtoSourceCompiler`.
  - Added `-p:CertapiPortable=true` (`net10.0`, 45 CLI commands + Certapi Studio, omitting WebView2 `browse`) with portable non-Windows `WarmDaemonClient` socket probing, isolated cross-process lockfiles, and a `Build & test (Linux)` CI job on `ubuntu-latest`.

### Changed
- Bumped project versions to `3.0.0` across `ApiTester.Core`, `ApiTester.Grpc`, `ApiTester.Cli`, and `ApiTester.App`.
- Expanded `WorkspaceWal` with `SearchIndex(query, offset, limit)` and `HdrHistogram` with `ToLinearBuckets(buckets)`.
- Updated `README.md`, `docs/index.html`, `docs/USAGE.md`, `wiki/README.md`, `wiki/02-Installation.md`, `wiki/21-CLI-Reference.md`, and in-app `HelpWindow` for all 46 R2R / 45 Native AOT & portable Linux commands.

## [2.1.3] - 2026-12-10

### Fixed
- `run`, `fuzz --save-collection`, `token --save`, `trust add`, `trust remove` and `import` apply their change to the workspace as it is when they save, read and written under the workspace lock, as `send --capture` does since 2.1.2. Before, a command that ran for a while saved the copy it loaded at the start and undid any pin, token or edit another certapi process saved meanwhile.
- The test suite no longer leaves a test CA in the user's Intermediate Certification Authorities store on every run. Windows copies the intermediates a TLS server sends into that store; hundreds of them made certificate chain building fail.

### Changed
- `scripts/verify-brand.py` (from rfs-brand v2.5.0), the brand check to run before a push, is in the repository, and CI runs it.
- The Release workflow publishes the same files a release built by hand has: the Native AOT, ReadyToRun and desktop zips beside the two exes, `msquic.dll`, the wordlist, the source as `certapi-<version>-src.tar.gz`, the dev kit, the Scoop manifest and `SHA256SUMS.txt`. It builds them with `scripts/package-release.ps1`. The dev-kit workflow takes `ref` and `upload` inputs when run by hand.
- The help for `fuzz --raw-engine`, `send --dry-run` and `serve --h2-listener` describes the 2.1.2 limits and masking, and the wiki covers them along with UTF-16 HAR files and deeply nested XML.

## [2.1.2] - 2026-12-10

### Security
- `serve --h2-listener` refuses cross-site browser requests (a cross-site `Origin`, or `Sec-Fetch-Site: cross-site` on anything but a top-level navigation) with 403 on both HTTP/2 and HTTP/1.1, as the default gateway already did. Before, a web page could have the listener forward a form POST with the user's client certificate.
- The HTTP/2 listener ends a connection that sends more than 64 `CONTINUATION` frames in one header block (`GOAWAY ENHANCE_YOUR_CALM`).
- `export workspace` now also strips credentials typed straight into requests, in tabs, history and collections: credential header values (`Authorization`, `Cookie`, `X-Api-Key`, ...), credential query values in the address or the query rows, password and secret fields in JSON, form and multipart bodies, and a `user:password@` in a request, proxy or saved base address. A value that only refers to a variable (`Bearer {{token}}`, `api_key={{apiKey}}`) is kept.
- URL redaction (exports, Markdown notes, logs, the history index) covers tokens in the fragment (`#access_token=...`, `#/callback?access_token=...`) and presigned S3 and GCS links and Azure API Management keys (`X-Amz-Signature`, `X-Amz-Credential`, `X-Amz-Security-Token`, `X-Goog-Signature`, `X-Goog-Credential`, `subscription-key`).
- `export markdown` redacts request and folder names that carry a query secret.
- `--debug` and `--log-file` mask every credential header in `send` and `grpc`, not only `Authorization`, and mask the whole value: a `Cookie` header with several cookies no longer shows the first one. `send --dry-run` and the desktop network view mask the same headers, and `--dry-run` redacts credential query values in the address.
- The HTTP/2 wire log hides every credential header, not only four names.
- Published binaries no longer carry the path of the folder they were built in.

### Fixed
- `fuzz --raw-engine` keeps at most 32 MiB of a compressed response body (beyond that it reports the length on the wire), decodes at most 256 MiB, and stops decoding when the probe times out. Before, a hostile server could make it buffer gigabytes.
- A deeply nested XML response is shown as it came instead of being indented into a body thousands of times its size.
- Saving `state.json` retries for up to 2 s while another process is reading it, instead of failing. The desktop app keeps its unsaved history log when a save fails.
- `send --capture` re-reads the workspace under the workspace lock before saving the capture, so a change another process saved during the request is kept.
- A history entry written by a crashed process and followed by a later one is recovered, and reading the history stays fast when a crash left torn bytes in the log.
- HAR files saved as UTF-16 (the default of Windows PowerShell 5.1's `>` and `Out-File`) load again.
- The release zips no longer carry debug symbols (the Native AOT `certapi.pdb` alone is about 90 MB), and the R2R zip has the 15 `certapi-*.cmd` shims the AOT zip has.
- Clearer wording for a response body over 2 GB.

### Changed
- CI publishes the Native AOT build with warnings as errors and runs it.
- `wiki/02-Installation.md` lists the release files as published, and `wiki/17-Import-and-Export.md` lists what an export strips.

## [2.1.1] - 2026-12-09

### Fixed
- Isolated `MoonshotPhaseElevenTests` from ambient `HTTP_PROXY`/`NO_PROXY` environment variables so the offline dev-kit test suite passes cleanly when `127.0.0.1` is listed in `NO_PROXY`.

## [2.1.0] - 2026-12-09

### Added
- **Single-Process Streaming mTLS Batch Runner (`certapi batch`)**:
  - New `certapi batch [file|-]` command and `BatchRunner` engine executing hundreds or thousands of requests in one process over a single shared HTTP/mTLS connection pool and certificate lookup (auto-detecting plain URLs or NDJSON input lines; `-c/--concurrency`, `-H/--header`, `--bearer`, `--json`/`--ndjson` output, `--ordered`, `--fail-fast`, `--max-body`, `--stats` HDR latency summary, `--include-secrets`, `--timeout`, `--workspace`, plus full `--cert`/`--cert-file`/`--ca-file`/proxy/TLS flags).
  - Measured at `35.8 ms` for 100 loopback requests (`-c 16`) versus `3,959.5 ms` for 100 sequential `certapi send` spawns (`110.6×` faster), with streaming `stdin` consumption, bounded channel backpressure, and `certapi-batch.cmd` multi-call shim support (15 shims total).
- **HTTP/1.1 Pipelining (`bench --pipeline`), SIMD Header Scanning, H2 Frame Coalescing & `mock --fast`**:
  - Added RFC 9112 HTTP/1.1 pipelined batching (`--pipeline <1..64>`) on `RawHttpBenchWorker` (`RawHttpBenchClient.cs`), paired with SIMD `\r\n\r\n` header scanning (`ReadOnlySpan<byte>.IndexOf`), `SearchValues<char>` token scanning, pooled unlinked `CancellationTokenSource` reuse, per-response timeout refresh, and mid-pipeline `Connection: close` replay.
  - Coalesced HTTP/2 frame header + payload writes into a single socket write in `RawHttp2BenchWorker`, eliminated redundant per-stream `WINDOW_UPDATE` frames on `DATA` `END_STREAM`, and pooled unlinked per-stream `CancellationTokenSource` instances.
  - Added opt-in `certapi mock --fast` zero-allocation loopback responder for `/ok` and `/ping` (strict RFC 9110 request-line/header framing, anti-Slowloris deadline guard, default JSON echo unchanged when `--fast` is omitted).
  - Measured against `certapi mock --fast` (`-c 16`): `708,912 req/s` (`p50 0.26 ms`, `p99 0.90 ms`) with `--pipeline 16`, `42,866 req/s` with `--raw-engine`, versus `29,435 req/s` on standard `SocketsHttpHandler` (`24.1×` speedup).
- **Live O(1) `WorkspaceWal` History Persistence & Cross-Process `WalLock`**:
  - Wired `LocalUiServer` (`certapi ui`) to persist live request history via O(1) append-only `WorkspaceWal` (`state.history.wal` / `state.history.idx`) with zero DPAPI/full-`state.json` rewrites on every send, merging WAL and legacy history entries on `GET /api/workspace` and clearing both atomically on `DELETE /api/workspace/history`.
  - Added cross-process `Local\CertApiTester.WalLock.<hash>` synchronization, shared `FileShare.ReadWrite | FileShare.Delete` opens, in-process `(KnownIdxBytes, KnownCount)` hysteresis compaction watermarks, and off-UI-thread WAL clearing in `MainWindow` on clear/replace.
  - Measured `1.81 ms/op` on `WorkspaceWal.AppendAndMaintain` versus `38.94 ms/op` on full `state.json` `LoadFrom`+`SaveTo` across 100 writes on a 200-entry workspace (`21.5×` faster).
- **Raw-Socket Endpoint Fuzzer (`fuzz --raw-engine`), Single-Pass Streaming `HarReader` & Streaming XML Formatter**:
  - Added `RawHttpProbeClient` (origin-keyed pooled HTTP/1.1 + TLS 1.2/1.3 ALPN raw socket prober supporting `--sni`, `Transfer-Encoding: chunked`, and gzip/deflate/brotli response length measurement) and wired `certapi fuzz --raw-engine` (`1.40×` faster end-to-end on a 1,000-path sweep including startup).
  - Replaced DOM-backed HAR parsing with single-pass streaming `HarReader.Parse(Stream)` and `HarReader.ParseFile(string)` across all CLI and desktop HAR callers (`1.64×` faster and `70.9%` less managed allocation on a 14.5 MB / 4,000-entry archive).
  - Replaced `XDocument.Parse` in `ResponseFormatter.TryXml` with streaming `XmlReader → XmlWriter` indentation (`DtdProcessing.Prohibit`, `XmlResolver = null`, `MaxCharactersFromEntities = 1024`, streaming UTF-8 fallback for declared-encoding mismatches), cutting allocation by `55.0%` on a 3.05 MB XML payload.

### Changed
- Added `DrainBodyAsync` byte counting and bounded keep-alive tail draining in `ApiClient.ReadCappedAsync` so capped requests keep pooled connections reusable and record accurate total transfer elapsed time.
- Standardized CLI disk HAR callers (`import`, `run`, `cors`, `mock`, `serve`, `export`) to map malformed archives (`HarFormatException`) and file I/O errors to exit code `3`.
- Updated `AuditCommand` SARIF tool version to track `CliApp.ProductVersion` dynamically, bumped package version to `2.1.0`, and updated `scripts/package-release.ps1` with `certapi-batch.cmd` (15 multi-call shims).
- Updated `README.md`, `docs/index.html`, `docs/USAGE.md`, `wiki/14-Endpoint-Discovery.md`, `wiki/18-Mock-Server.md`, `wiki/21-CLI-Reference.md`, and in-app `HelpWindow` for all 41 R2R / 40 Native AOT (`19.9 MiB`) commands.

## [2.0.0] - 2026-12-09

### Added
- **Built-in `.proto` Compiler & Schemaless Protobuf Wire Decoder**:
  - Zero-dependency pure-C# `.proto` lexer, parser, and `FileDescriptorSet` compiler supporting `proto2`/`proto3`, `import` + `--proto-path`, nested messages, enums, maps, `oneof`, well-known types, and `service`/`rpc` streaming definitions (`certapi grpc list|call --proto <file.proto> --proto-path <dir>` — no external `protoc` binary required).
  - Schemaless protobuf / `application/grpc-web` / `application/grpc-web-text` binary wire decoder (`ProtobufWireDecoder`) integrated into `certapi grpc call --wire` / `--grpc-web` (`GrpcCaller`) and `certapi mitm` (`MitmProxy`).
- **Passive JA3/JA4/JA4S TLS Fingerprinting & Active Post-Quantum `X25519MLKEM768` Probes**:
  - Passive TLS record-layer observer (`TlsWireFingerprint`) capturing ClientHello/ServerHello bytes to compute MD5 JA3, FoxIO JA4, and JA4S fingerprints plus GREASE/ALPN/SNI details, wired into `certapi tls --ja4` and `certapi doctor --ja4`.
  - Active hybrid Post-Quantum TLS 1.3 ClientHello probe offering `X25519MLKEM768` (`0x11ec`) and `X25519` (`0x001d`) to detect server PQ key-exchange negotiation (`--ja4`, `certapi audit --probe-pq` with SARIF 2.1.0 finding `CERTAPI-TLS-005`).
- **Multiplexed HTTP/2 Raw Bench, Async Canary Traffic Shadowing & Native QUIC/HTTP/3 Probes**:
  - Zero-allocation multiplexed HTTP/2 raw socket worker (`RawHttp2BenchWorker`) with per-connection `H2Connection` state, RFC 9113 §6.9 bidirectional connection/stream flow-control windows, and `GOAWAY` rollover, wired into `certapi bench --streams <n>`.
  - Asynchronous non-blocking canary traffic shadowing (`TrafficShadowEngine`) with bounded channel drop accounting, SSRF authority guards, and `MarkdownSecrets`-redacted JSON diff reports (`--shadow-diff`) + runnable `AppState` suite exports (`--shadow-export-suite`) on `certapi serve --shadow <url>`, alongside live upstream diffing on `certapi twin --diff <upstream-url>` (`--diff-out`, `--diff-ignore`).
  - Native QUIC/HTTP/3 TLS handshake inspection (`--http3`) in `certapi tls` and `certapi doctor` with full `ChainPems`, revocation checking, and clock-skew diagnostics.
- **Direct PKCS#11 Cryptoki `C_Sign` & Zero-Proxy Windows ETW Kernel TLS Tracer**:
  - Direct PKCS#11 v2.40/v3.0 dynamic P/Invoke signer (`Pkcs11Signer`) supporting Windows x64 `Pack=1` 32-bit `CK_ULONG` and Unix LP64 `nuint` ABIs, non-extractable RSA & ECDSA (P-256/P-384/P-521) signing, `CKF_PROTECTED_AUTH_PATH`, and PIN zeroization, wired into `certapi token --pkcs11-module` (`private_key_jwt`), `certapi pki` (leaf, CRL, and `POST`/`GET /ocsp` signing), and `certapi certs --providers --pkcs11-module`.
  - Zero-proxy Windows ETW TLS tracer (`certapi trace`) subscribing to kernel `Schannel`, `Microsoft-Windows-Schannel-Events`, `.NET System.Net.Security`, and optional `Microsoft-Windows-CAPI2` via `advapi32.dll`/`tdh.dll` (with `lsass.exe` `CallerProcessId` attribution and offline `--replay-events <file.jsonl>` replay).
- **Embedded Cyclorama Dawn Local Web Workbench (`certapi ui`)**:
  - Loopback-only (`127.0.0.1`) embedded web workbench bundled directly into the `19.6 MiB` Native AOT `certapi.exe` (zero external CDN calls, self-hosted Cyclorama Dawn v2.3.2 fonts/CSS/SVG sprite, dark LX 263 default + light LX 512 toggle, `--webview` chromeless Edge/Chrome app mode).
  - Hardened against DNS rebinding and cross-site attacks via strict `Host`/`Origin`/`Sec-Fetch-Site` validation, `OPTIONS` 403 with zero CORS/PNA headers, strict external-JS CSP, one-time bootstrap token → port-scoped `HttpOnly; SameSite=Strict` cookie + `X-Certapi-Token` CSRF binding, and cross-process named-mutex `AppState` locking (`RunWithStateLock` + `FileShare.Delete` shared reads).

### Changed
- Added `certapi-trace.cmd` and `certapi-ui.cmd` multi-call shims (14 total `.cmd` shims), standalone asset staging/hashing, and Scoop `checkver`/`autoupdate` metadata to `scripts/package-release.ps1` and `CliApp.ResolveMultiCallArgs`.
- Rewrote `docs/index.html`, `README.md`, and `HelpWindow` store copy in plain English ("your Windows Personal certificate store (Current User or Local Machine)") and updated `docs/USAGE.md`, `wiki/README.md`, `wiki/21-CLI-Reference.md`, and in-app `HelpWindow` for all 40 commands.
- Hardened `AppState.WriteCloneTo` and `AppState.LoadFrom`/`PeekFrom` with cross-process named-mutex synchronization (`Local\CertApiTester.StateLock.<hash>`) and `FileShare.Read | FileShare.Delete` shared opens so `certapi`, `certapi ui`, and `ApiTester.App.exe` safely share `state.json`.

## [1.104.0] - 2026-12-08

### Added
- **Native AOT CLI & Multi-Call Packaging**:
  - `ApiTester.Cli` compiles cleanly to a single ~18 MiB Native AOT `certapi.exe` (`-p:CertapiAot=true`, 37 commands; `certapi browse`/WebView2 stays in the standard R2R build) with zero trim/AOT warnings, alongside trimmed ReadyToRun publishing (`~47.5 MiB`).
  - Multi-call binary dispatch (`certapi-mitm`, `certapi-daemon`, `certapi-serve`, `certapi-pki`, `certapi-tui`, `certapi-guard`, `certapi-twin`, `certapi-audit`, `certapi-map`, `certapi-bench`, `certapi-mock`, `certapi-grpc`) and unified release packager (`scripts/package-release.ps1`) emitting ZIP-safe `.cmd` shims, `SHA256SUMS.txt`, and Scoop manifest `certapi.json`.
- **High-Throughput Benchmarking & Warm Background Daemon**:
  - Fixed-memory `HdrHistogram` (~152 KB per histogram regardless of sample count) replacing unbounded latency lists in `certapi bench`, plus a zero-allocation pooled raw HTTP/1.1 socket engine (`bench --raw-engine`).
  - `certapi daemon` (`start | status | stop`, paired with `certapi send --warm`) keeping warm mTLS connections and Windows certificate lookups hot across invocations over user-scoped ACL'd named pipes.
  - Crash-safe binary `CWAL` write-ahead log and `.history.idx` index engine (`WorkspaceWal`) in `ApiTester.Core`, plus streaming `Utf8JsonReader` / zero-copy `IBufferWriter<byte>` pipelines across JSON, SSE, WebSocket, and gRPC framing.
- **HTTP/2 + gRPC Gateway (`serve --h2-listener`)**:
  - Native ALPN `h2`/`http/1.1` and `h2c` loopback gateway listener with RFC 9113 connection & stream flow control, `HEADERS`/`CONTINUATION` splitting, HPACK encoding/decoding, DNS-rebinding `Host`/`:authority` enforcement, idle connection reaping, and end-to-end `grpc-status`/`grpc-message` trailer preservation.
- **Local Enterprise PKI Lab (`certapi pki`)**:
  - One-command `pki init | issue | revoke | list | serve` lab generating Root CA → Intermediate CA → Leaf chains with escaped X.500 DNs, encrypted PKCS#8 keys (`--password`), Root + Issuing CRLs (`/root-crl.der`, `/crl.der`, `/crl.pem`), live signed RFC 6960 OCSP responder (`/ocsp`) compatible with Windows `X509Chain` online revocation, RFC 7030 PKCS#7 EST `/.well-known/est/cacerts`, and minimal RFC 8555 ACME endpoints.
- **API & mTLS Security Auditor (`certapi audit`)**:
  - Active and passive checks for plaintext HTTP, TLS 1.0/1.1 downgrade, certificate expiry, missing HSTS / `X-Content-Type-Options`, unauthenticated mTLS bypass, HTTP `TRACE`, CORS reflection (canary-verified), JWT `alg=none`/signature stripping/expiry, and BOLA/IDOR identity-swap diffs (`--swap-token`, `--swap-cert`), exporting GitHub Code Scanning **SARIF 2.1.0** (`--sarif`) with credential redaction.
- **Terminal Workbench (`certapi tui`)**:
  - Zero-dependency VT100/ANSI full-screen workbench styled in Cyclorama Dawn with double-buffered cell-diff rendering, split request composer, Pretty/Raw/Headers/Diagnostics response tabs, scrollable `Ctrl+K` fuzzy certificate and collection picker, and `--once` non-TTY snapshots.
- **Continuous Posture Guard (`certapi guard`)**:
  - Continuous endpoint health, HDR latency SLO, and TLS certificate expiry monitor exposing strict Prometheus 0.0.4 `/metrics`, JSON `/health`, and state-transition webhook alerts (`--webhook`).
- **Stateful Offline Digital Twin (`certapi twin`)**:
  - Synthesizes an in-memory stateful CRUD mock server from OpenAPI 3.0/3.1 / Swagger 2.0 JSON and/or HAR 1.2 recordings with `$ref` and OpenAPI 3.1 nullable schema synthesis, static/HAR precedence, HAR latency replay (`--replay-latency`), and deterministic chaos faults (`--chaos-rate`, `--chaos-status`, `--seed`).
- **Transparent mTLS Interceptor (`certapi mitm`)**:
  - Explicit loopback HTTP/HTTPS `CONNECT` proxy with dynamic per-host leaf certificate minting (sending full Root → Intermediate → Leaf chains in `--ca-dir` mode + `--export-ca`), live TLS `CertificateRequest` CA-hint client-certificate auto-matching, wildcard `--host` passthrough tunneling, strict HTTP/1.1 framing, secret-redacted capture, reversible per-user WinINET system proxy toggle (`--system-proxy`), and HAR 1.2 / OpenAPI 3.1 / `AppState` collection export.
- **Autonomous Legacy-Portal Reverse Engineer (`certapi map`)**:
  - Crawls authenticated portals strictly within their same-origin boundary (blocking off-origin redirects, protocol-relative URLs, and unsafe GET/logout/delete links + `--exclude`), extracts REST/GraphQL/WebSocket/SignalR endpoints from HTML and JS bundles, infers OpenAPI 3.1 JSON Schemas via read-only GET probing, and writes OpenAPI 3.1 specs, runnable `AppState` collections, and Obsidian/Markdown docs with Mermaid diagrams.
- **Cross-Platform Hardware PKI Registry (`certs --providers`)**:
  - `ICertificateProvider` abstraction and `CertificateProviderRegistry` probing Windows Certificate Store (CNG/CAPI/smart cards), PKCS#11 modules (YubiKey PIV, OpenSC, SoftHSM2), macOS Keychain, and hardware TPM 2.0 readiness.

### Changed
- Optimized WPF desktop cold startup with skeleton-first window rendering, deferred non-critical initialization, virtualized response viewing, and `UseNls` globalization trimming.
- Updated `CompletionCommand.TakesValue` so command-local boolean flags (such as `pki issue --client-auth`) take precedence over cross-command choice tables.
- Updated `README.md`, `docs/USAGE.md`, `wiki/21-CLI-Reference.md`, and the GitHub Pages site (`docs/`) to cover all new commands, flags, and Cyclorama Dawn v2.3.2 dark-default / light-opt-in theming.
- Clamped default leaf certificate validity windows in `SelfSignedCertificateFactory` to issuer bounds and routed `SendCommand` transport environment lookups through `CliServices.Environment`.

## [1.103.1] - 2026-11-22

### Changed
- Updated in-app `F1` help (`HelpWindow`) to cover the Tools menu (Benchmark, gRPC, Doctor, Cert Inspector, Smart-Card PIN), `certapi cors`, full MCP toolset, `.http`/Postman/Insomnia/WSDL imports, Bash/Zsh completions, and `Ctrl+K`/`Ctrl+F` shortcuts.
- Synced `README.md`, GitHub Pages (`docs/index.html`), and wiki pages (`05`, `11`, `17`, `20`, `21`, `22`, `23`, `28`) with all `1.102.0`–`1.103.0` features.

## [1.103.0] - 2026-11-22

### Added
- **Fetch spec & browser CORS accuracy**:
  - Forbidden browser method checks (`CONNECT`, `TRACE`, `TRACK`) and forbidden method-override headers (`X-HTTP-Method*`, `Access-Control-Request-Private-Network`), blocked before any network call as `fetch()` does.
  - Fetch 1,024-byte combined safelisted request-header cap and inverted `Range` bound detection (`bytes=100-50`).
  - Cross-site `Set-Cookie` validation under `--credentials` (`SameSite=None`, `Secure`, and third-party `Partitioned`/CHIPS notes, with same-site awareness).
  - Response inspection for `Cross-Origin-Resource-Policy` (CORP), `Cross-Origin-Embedder-Policy` (COEP), `Cross-Origin-Opener-Policy` (COOP), and `Timing-Allow-Origin`.
  - Preflight `Vary` completeness notes (`Access-Control-Request-Method`, `Access-Control-Request-Headers`), trailing-slash `Access-Control-Allow-Origin` hint, Safari 10-minute cap note, and proper `Access-Control-Max-Age <= 0` ("disables preflight caching") reporting.
- **Expanded `certapi cors --audit` probes & findings**:
  - Port look-alike (`:8443`/`:8444`), userinfo (`@`), underscore (`_.`), and encoded backtick (`%60.`) bypass probes, plus `http://localhost` / `http://localhost:3000` dev-origin checks against non-local targets.
  - Findings for dynamic `Access-Control-Allow-Origin` without `Vary: Origin`, credentialed preflight reflection, and (with `--preflight-without-cert`) unauthenticated mTLS preflight rejection.
- **CLI CORS workflows & `--suggest` expansion**:
  - `certapi cors --diff <other-url>` to compare CORS verdicts, preflight/response headers, and readable headers across two endpoints.
  - `certapi cors --from-openapi <spec.json> [--base-url <url>]` to sweep every operation in an OpenAPI 3.x / Swagger 2.0 JSON spec.
  - `--max-age <seconds>` for `--suggest`, `"suggestion"` included in `--json` output, and 8 new config targets (`apim`, `yarp`, `cloudflare`, `caddy`, `traefik`, `apache`, `fastapi`, `go`) with shell tab completion.
  - `cors <origin> exposes <Header>` / `!exposes <Header>` assertions, multi-origin CORS assertion probing on `GET`/`HEAD` (catches reflecting servers), and `certapi run --origin <o> --cors-preflight`.
- **Desktop `CorsWindow` & MCP `cors_check` parity**:
  - Desktop `CorsWindow` adds multi-method matrix input, editable request headers, **Preflight only**, **From HAR…** inspection, all 14 `--suggest` frameworks, automatic Private Network Access notice, and **Copy**, **Copy Fix**, and **JSON…** export buttons.
  - MCP `cors_check` adds `ws://`/`wss://` WebSocket origin checks & audits, `origins`/`methods` matrix arrays, `preflightOnly`, `preflightWithoutCert`, `suggest`/`maxAge`, and `diffUrl`.
- **Mock server `--cors-fault` additions**: `star-with-credentials`, `null-origin`, `missing-expose`, `bad-methods`, `bad-headers`, `preflight-no-pna`, and `preflight-require-cert` (plus tab completion).

## [1.102.0] - 2026-11-21

### Added
- **CLI `send` scripting & polling flags**:
  - `--select <path>` (with `--raw`) extracts a JSON value directly by dotted/indexed path without needing `jq`, exiting 1 if the path is missing or the body is not JSON.
  - `--until <expr>` (with `--interval <seconds>` and `--max-wait <seconds>`) polls an endpoint over pooled connections until an assertion expression passes; `--watch <seconds>` repeats a request until Ctrl+C.
  - `--dry-run` resolves variables, profile defaults, certificate, headers, and proxy routing and prints the request (with `Authorization` masked) without touching the network.
  - `-D, --dump-header <file>` writes the response status line and headers to a file, and `--max-size <bytes>` fails if a response exceeds a byte budget.
- **Offline JWT inspector**: `certapi token inspect [<jwt-or-origin>] [--workspace <file>] [--json]` decodes JWT header, claims, scopes, roles, issuer, audiences, and expiry completely offline; in the desktop app, clicking the session token chip adds **Inspect JWT claims…**.
- **Deep X.509 certificate inspector & store filters**:
  - `certapi certs --inspect <thumb|subject>` and `--inspect-file <path>` (with `--cert-password`, `--key-file`, and `--check-revocation`) print SHA-1/SHA-256 thumbprints, serial, SANs, EKUs, key algorithm/size, CNG/hardware/smart-card provider detection, and chain status.
  - `certapi certs --valid-only`, `--client-auth-only`, and `--expiring-within <days> [--fail]` filter the store and support CI certificate-expiry checks.
- **Suite orchestration (`run`)**: `--fail-fast`, `--parallel <n>`, `--filter <glob>`, and `--repeat <n>` for faster, targeted CI collection runs.
- **Load testing upgrades (`bench`)**: `--rate <rps>` constant-arrival-rate pacing, `--threshold <expr>` / `--max-error-rate <v>` SLO gates (e.g. `p99 < 250ms`, `error-rate <= 1%`, `rps >= 50`), `--histogram` ASCII latency distribution, and `--csv <file>` per-sample export.
- **VS Code / JetBrains `.http` importer**: `certapi import http <file>` and **Import ▾ → Import .http file…** (plus Postman, Insomnia v4, and WSDL imports directly from the desktop app's Import menu).
- **Code snippet export CLI**: `certapi export code <curl|powershell|python|csharp> <Collection/Request> [-o <file>] [--env <name>]` generates ready-to-run client code from saved requests.
- **Diagnostics & gateway additions**:
  - `certapi doctor --server-cert-out <file.pem>`, `--chain-out <file.pem>`, and `--check-revocation`.
  - `certapi serve --print-pac` prints a `FindProxyForURL` PAC script for configured upstreams/allowlist, and `/_certapi/status` reports per-site certificate expiry countdowns.
  - `certapi completion bash` and `certapi completion zsh` join PowerShell tab completion.
- **New MCP tools**: `doctor`, `inspect_cert`, `inspect_token`, and `diff_known_good` join the MCP server's toolset.
- **Desktop app tools & productivity**:
  - **Tools ▾** menu with **Connection Doctor…**, **Benchmark current request…**, **gRPC Client…**, **Inspect selected certificate…**, **Unlock smart-card PIN…**, and **Quick Jump (`Ctrl+K`)** command palette across tabs, collections, environments, and tools (plus `Ctrl+F` to focus response search).

### Changed
- **Performance & memory optimizations across CLI, Core, gRPC, and Desktop**:
  - Fast 40-hex thumbprint lookup in `CliCert`, lazy `ApiClient` instantiation, single-pass global option parsing, and selective workspace decryption (`AppState.LoadLightFrom`) so `certapi send` skips decrypting History/Collections bodies when read-only.
  - Streaming `AppState.PeekTheme` and `NeedsSecretUpgrade` via `Utf8JsonReader` + `ArrayPool`, structural `AppState` cloning (`SnapshotForSave` / `SaveSnapshotTo`) instead of JSON round-trips, pinned DPAPI entropy and `ArrayPool` buffers in `DpapiSecretProtector`, and background non-blocking workspace saves in the desktop app.
  - Offloaded response formatting and diagnostics onto background threads in `MainWindow`, lazy `ResponseView.Raw(byte[], out bool)` slicing for multi-MB bodies, virtualized `HistoryList` / `CollectionsTree` / `NetworkList`, coalesced Network UI updates, cached `HelpWindow` sections, and pre-sized `SyntaxHighlighter` / `Bench` hot paths (`DiscardBody` pooled drain in `ApiClient`).
  - Single-pass assertion evaluation in `RequestRunner`, memoized certificate lookups in `run` and chain runs, and batched gRPC reflection descriptor loading (`DescriptorPool.LoadServicesAsync`).

## [1.101.0] - 2026-11-15

### Added
- `serve --retry <n>`: the gateway sends a request to the upstream again when the connection fails
  or the answer is a `--retry-on` status (429, 502, 503, 504 by default), with `send`'s backoff and
  `Retry-After` honoured. Every attempt and every wait shares `--timeout`, so a caller never waits
  longer than it would have; when the time or the attempts run out, the last answer is relayed.
  Only `GET`, `HEAD`, `OPTIONS`, `PUT` and `DELETE` unless `--retry-unsafe`; a body up to 1 MB goes
  again whole, a larger one only when the connection failed before any of it was sent. The request
  line says `(3 attempts)`. A profile's `serve` section takes `retry`; the top-level `retry` (for
  `send`) still does not apply to the gateway. Before, `--retry` was accepted and ignored here.
- `serve --http2`: HTTP/2 is offered to https sites, so many requests share one connection and one
  certificate handshake; a site without it answers in HTTP/1.1. Plain http sites and sites with
  Windows sign-in stay on HTTP/1.1. The request line ends `HTTP/2` when it was used.
- `serve` looks for a renewal of each client certificate every 5 minutes (the store query again, or
  the file when it changed) and presents one it finds from the next connection on, without a
  restart; requests under way finish on the old one. A certificate named by thumbprint is not
  renewed this way.
- `serve` warns about a client certificate's expiry while it runs, not only at the start: daily
  within 14 days of it, hourly once it has passed. `/_certapi/health` lists each certificate
  presented with its `notAfter` and `daysLeft`.
- `serve --connection-lifetime <seconds>` (default 600, profile key `connectionLifetime`): a
  connection to a site is replaced after this long, once the request on it is done. Before, a site
  in steady use kept its connections for as long as the gateway ran, so a site that moved (a DNS
  failover, a load balancer's new members) was not followed until a restart. `0` keeps the old
  behaviour.

### Changed
- When several certificates match `--cert` and all are one subject from one issuer (a renewal next
  to the certificate it replaced), every command now uses the newest — valid now, made for client
  authentication, latest expiry — and a note says which. Before, it stopped with "be more specific",
  so a renewal in the store stopped `serve` (and every script) from starting until `--cert` was
  changed. Matches from different issuers still need `--cert-issuer` or `--cert-serial`.

## [1.100.2] - 2026-11-15

### Security
- The mock's certificate authority is now limited to what the mock needs: `localhost`,
  `127.0.0.0/8` and `::1`, the mock's own subject names, and TLS server and client
  authentication (a critical X.509 name constraint and an extended key usage). Since 1.100.0 its
  key is kept between starts, and the docs suggest trusting `mock-ca.cer`, so before, anything able
  to read that key as you could have made a certificate for any site, a signed program or a signed
  e-mail that your machine would accept. An authority
  kept by 1.100.0 or 1.100.1 is replaced on the next start: trust the new `mock-ca.cer` once, and
  remove the old one (`certutil -user -delstore Root <old thumbprint>`).

### Fixed
- A response whose `Content-Length` claimed more than it sent no longer reserved that much memory
  up front: the buffer starts at 4 MB and grows as the bytes arrive. Before, a server claiming
  1.9 GB and sending ten bytes cost 1.9 GB, and under a memory limit failed with
  `OutOfMemoryException`. A body larger than the 2 GB that can be held in memory now says so.
- `mock`: on a kept-alive connection the 10-second idle limit applied to the whole next request,
  so an upload that took longer than that to arrive was dropped. It now applies only to waiting
  for the request to begin; once it has, the request has 30 seconds from then, as a first one
  has from the connection.
- A value starting with a dash after a long option that takes one (`--user-agent -ok`,
  `--query -debug=1`) was split as a curl bundle (`-o k`, `-d ebug=1`). It is now the option's
  value, on every command and in `certapi curl`; after a switch (`--include -sS`) or an option
  whose value is optional (`--cors -sS`) a bundle is still a bundle.
- `certapi curl` joined `--data-urlencode` parts after all the `-d` parts; they are now joined in
  the order they were given, as curl does, in the body and with `-G` in the query. Beside
  `--data-binary` they are still refused.
- Two mocks starting at the same moment in one `--cert-dir` could each make a new authority and
  leave one's key beside the other's `mock-ca.cer`. They now take turns.
- `ApiClient` with an infinite request timeout timed the response body out at once.
- `selftest` left the keys it made ahead undisposed when making a certificate failed.
- `tls` says the server kept the connection open for *at least* half a second, as it waits up
  to 1.5 s on a slow link.

## [1.100.1] - 2026-11-14

### Fixed
- `certapi curl` and `import curl` kept a pasted command's Windows paths intact only inside
  quotes: unquoted, a path such as `-E certs\me.pfx` or `--cacert C:\certs\ca.cer` lost its
  backslashes, as bash would drop them. A backslash before an ordinary character is now kept;
  before a space, a quote, `$` or another shell character it still escapes it, so a bash command
  reads as it did.

## [1.100.0] - 2026-11-14

### Added
- `certapi curl`: paste a curl command and it runs with curl's meaning, through `send` — the
  Windows certificate store, `--timing`, `--assert` and the rest still apply, and can be added to
  the pasted line. Redirects are followed only with `-L`, `-d` is a form body and several are
  joined with `&`, `-d @file` drops line breaks, `--json <data>` sends JSON, `-v` turns on
  `--debug`, `-c` saves cookies, and `-E`/`--cert` takes a file, `file:password`, or curl's
  Windows `CurrentUser\MY\<thumbprint>`. One quoted argument is split as a shell would, browser
  "Copy as cURL" (bash or cmd) included.
- `send` reads more of curl's own spellings: bundled switches (`-sSL`, `-sk`), values attached to
  their letter (`-XPOST`, `-HAccept:x`, `-d{}`), `-L`/`--location`, `--compressed`, `-S`, `-#`,
  `-e`/`--referer`, `--data-raw` (a literal body), `--data-binary`, `-T`/`--upload-file` (PUT),
  `-G`/`--get` (data into the query), `-O`/`--remote-name`, `--url`, `-m`, `--fail-with-body`,
  `--oauth2-bearer`, `--tlsv1.2`/`--tlsv1.3` and `-E <file[:password]>`. Most of these were refused
  with a hint before. `-L`, `--compressed`, `--tlsv1.x` and `-E` work on every command that has
  the option they stand for. curl's `--json <data>` is refused with what to use, since certapi's
  `--json` prints an envelope.
- `mock --tls` and `--mtls` keep their certificates in `--cert-dir` and use them again on the next
  start, so `mock-ca.cer` is trusted once and `mock-client.pfx` stays the same. The private keys
  are kept encrypted to the Windows account (DPAPI). New ones are made when the kept ones are
  missing or near expiry, or with the new `--new-certs`; a `--tls-mode` certificate is still made
  each time. Starting `mock --mtls` is quicker for it (on Windows, 270 ms → 165 ms).

### Changed
- `certapi.exe` takes its culture data from Windows (NLS) instead of loading ICU, about 10 ms
  sooner on every command that prints a number or a date (`send` 111 → 102 ms, `certs`
  85 → 75 ms). What it prints is the same.
- A refused connection to this machine is reported at once instead of after two seconds. Windows
  retries a refused connect twice, so every send to a local server that was down took 2 s (a
  20-request `run` against one: 41 s), and so did every new connection to `http://localhost:<port>`
  when the server listened on 127.0.0.1 only, since `localhost` is tried as `::1` first. The
  retries are now turned off for loopback addresses only — a real network keeps them, since a SYN
  can be lost there — and only while nothing listens on the port: Windows refuses the same way
  when a server's queue of waiting connections is full, so a refusal from a port something does
  listen on is retried as before, and a busy local server still takes every connection. `send`,
  `run`, `curl`, `doctor`, `tls`, the streams, `grpc`, `serve` and a proxy on this machine all get
  it.
- `tls` no longer waits a fixed 400 ms after every TLS 1.3 handshake. A server that asked for no
  certificate is given two round trips and a margin to ask late (50 ms to a nearby one: 692 ms →
  391 ms); one that asked is given half a second to refuse the certificate, since that is when a
  refusal shows (see Fixed).
- `selftest` and a `mock` making new certificates generate their RSA keys in parallel.
- `send --har`, `run --json` and `certs --json` write their JSON without the reflection serializer,
  which spent 30–60 ms building metadata first; the output is byte for byte the same.
- Every command starts a little sooner: the `--help` check no longer builds an expression per
  option when no `-h`/`--help` was typed, and a URL, header or body with no `{{` skips variable
  resolution, and with it the one-time set-up of every generated expression.
- `mock` checks its kept certificates by their signature instead of building a chain.
- `send --json` writes its envelope directly instead of through the reflection serializer, about
  50 ms sooner on Windows (201 ms → 147 ms against a local server). The text is the same, byte
  for byte; `mcp`'s send tool gets the same saving.
- `--debug` lines say when they happened: `debug: [+0.059s] …`, counted from the start of the
  process, so a slow step shows as a gap. The first line names the version and runtime, and new
  lines say how long the workspace and the certificate store took to read. `--log-file` lines carry
  the same offset.
- Large responses use about half the memory: the body is read once, into an array of its own size,
  instead of being buffered and then copied (a 286 MB download: 689 MB peak → 341 MB, and about
  twice as fast). The time reported and the request timeout still include the body.
- The app's Pretty view formats a JSON body over 4 MB too, for as much as it shows, instead of
  showing it unformatted; it reads only as far as it formats, so a 28 MB body costs the app 65 ms
  rather than the second it took to format all of it.
- The app's Pretty view shows the first 128 K characters of a large body (was 512 K): laying out
  512 K characters of coloured text held the window for about 0.9 s. Raw still shows the first
  1 MB, and Copy and Save… take all of it.
- Text output to a file or a pipe is no longer slowed by .NET's 256-byte console buffer, which on
  Windows made every 256 bytes a separate system call: `--pretty` and `--json` on a 28 MB body
  took 11 s and 9 s when redirected. Redirected stdout now has a 64 KB buffer, still flushed after
  every write, so `sse`, `ws`, a server's log and MCP replies still appear as they happen.
- `--pretty` on a large JSON body writes the formatted text as it goes instead of building it in
  memory first (28 MB of JSON: 431 MB peak → 87 MB). The output is byte-for-byte the same.
- Faster start-up: `certapi.exe` and the app are published ReadyToRun and no longer compressed.
  On Windows x64, `certapi send` to a local server went from 240 ms to 134 ms and its peak memory
  from 89 MB to 46 MB; the app's window is ready in 0.73 s instead of 1.0 s, using 131 MB instead
  of 225 MB. The downloads are larger for it: about 95 MB and 160 MB.
- `mock` keeps connections alive between requests, so `bench` against it measures requests
  rather than handshakes. `--no-keep-alive` answers `Connection: close` as before.
- Requests through a proxy reuse their connection: the CONNECT tunnel and its TLS handshake are
  made once per site instead of once per request, so a suite, `bench` or the app behind a
  corporate proxy no longer pays a tunnel and a handshake for every call. HTTP/3 connections are
  pooled the same way. Each response still reports the server certificate it was sent over.
- A large workspace loads faster on every command-line run: it is read with a serializer generated
  at build time instead of reflection (`send` with a 2 MB workspace: 170 ms → 130 ms). The file
  written is byte-for-byte the same.
- `mock` sends each response without waiting on Nagle's algorithm, which could hold the body of
  every response on a kept-alive connection for a delayed ACK (about 40 ms behind a proxy).
- The regular expressions used on every request (`{{variables}}`, URL rewriting, log redaction and
  others) are generated at build time instead of compiled at start-up.

### Fixed
- `tls` said "client certificate not requested" for a server that requires one, when no `--cert`
  was given — the ordinary case for a Windows server, which sends its certificate request with no
  list of issuers. It now counts the request either way, and says when the server ends the
  connection just after the handshake: `refused … it requires a client certificate`, or with
  `--cert`, `refused … it did not accept the certificate sent` (exit 1). A client finishes its
  side of the handshake before the server judges its certificate, so this is where an mTLS
  refusal shows.
- `ws -m … --expect 1` no longer waits for ever when stdin is a pipe nobody closes (a CI step, a
  scheduled task, a parent script): piped lines are sent as they arrive instead of being read to
  the end before connecting.
- `mock` listens on `::1` as well as `127.0.0.1`. `localhost` resolves to `::1` first on Windows,
  and the refused connection there cost about two seconds before every new connection to
  `https://localhost:<port>` — the name the mock's certificate is for. The certificate now names
  `127.0.0.1` and `::1` too, so `https://127.0.0.1` passes a trust check against `mock-ca.cer`.
- `bench` no longer claims connections were pooled and reused when the server answered
  `Connection: close`; it says how many responses closed their connection (`closedByServer` in
  `--json`).
- `--help` for `browse`, `call`, `cors`, `crawl`, `mock`, `mqtt`, `signalr` and `tls` now ends with
  the global options line like every other command. `crawl --help` lists the certificate and
  transport options in full instead of pointing at `send`, and `mqtt --help` lists `--workspace`.

## [1.99.0] - 2026-11-14

CORS, checked the way a browser checks it. `cors` now follows redirects hop by hop, checks Private
Network Access, grades a loose policy with `--audit` (WebSockets too), judges a whole browser
capture with `--from-har`, and prints the server fix with `--suggest`. Suites, `doctor` and the app
can check CORS as they go. `mock` and `serve` can answer with a strict, a public or a deliberately
broken CORS policy. Nothing that worked before needs changing.

### Added
- `cors --audit`: probes for the CORS mistakes that let another site read an API's answers — any
  origin reflected, `null` trusted, look-alike domains that pass a substring or regular-expression
  check, plain http trusted, every subdomain trusted, preflights that grant anything — graded high
  to info, high when credentials are allowed too. Only GET and OPTIONS are sent; exit 1 on a high
  or medium finding.
- `cors --private-network`: checks Private Network Access (`Access-Control-Request-Private-Network`
  on the preflight, `Access-Control-Allow-Private-Network` in the answer). A public page calling a
  private or loopback address is pointed out either way. `mock --cors` grants it.
- `cors` follows redirects as a browser does: each hop CORS-checked, a new preflight where needed,
  POST to GET on 301/302/303, `Authorization` dropped across origins, and `Origin: null` after a
  cross-origin redirect. `--max-redirs` and `--no-redirect` apply; the hops are reported.
- `cors` takes several `--origin` and `-X` values (repeated or comma-separated) and prints a table.
- A `cors <origin> allowed|credentials|blocked` assertion for `send --assert`, saved requests and
  `run`, and a **CORS** target on the app's Tests tab. The request is sent with that `Origin`.
- `doctor --origin <o>`: a final cors stage.
- The app's Diagnostics view shows the CORS verdict for a request sent with an `Origin` header.
- `mcp` `cors_check`: `audit` and `privateNetwork` arguments; redirects are followed with every
  hop checked against the allowlist.
- `cors --from-har <file>`: every cross-origin request in a browser capture, judged from the
  recorded preflight and response; `--origin` judges them as if from another page, `--live`
  re-checks each against the server now.
- `run --origin <o>` (and `--cors-credentials`): a CORS check on every request of a suite, in its
  table, JUnit and markdown reports. Nothing is written to the collection.
- `cors --suggest [<framework>]`: the server configuration that grants what was checked, as an
  allow-list, for ASP.NET Core, nginx, Express, Spring, IIS and AWS API Gateway.
- `cors --preflight-without-cert`: sends the preflight without the client certificate, as the Fetch
  standard does, to catch a server that demands the certificate in the TLS handshake.
- WebSockets: `cors ws(s)://… --origin` tries a handshake from each origin; `--audit` grades
  cross-site WebSocket hijacking (any origin, null, look-alikes, plain http accepted). `ws --origin`
  sends an `Origin` header.
- The app: a **CORS…** button opens a full check of the current request — preflight, redirects,
  audit, WebSocket origins, and the fix for a chosen server.
- `mock --cors-headers`, `--cors-methods`, `--cors-expose` and `--cors-max-age`: a fixed CORS policy
  instead of granting whatever a preflight asks. `--cors-star` answers `*` without credentials.
- `mock --cors-fault`: deliberately broken CORS — `double-origin`, `preflight-401`,
  `preflight-redirect`, `preflight-only`, `no-vary`.
- A `--routes` route can carry its own `"cors"` policy (`false`, `true`, or an object), replacing
  `--cors` for that route.
- `serve --cors-methods` and `--cors-no-credentials`, and profile keys `corsHeaders`, `corsExpose`,
  `corsMethods`, `corsMaxAge` and `corsCredentials`.
- `serve --cors` logs, once per site, when it replaces an upstream's own CORS headers.

## [1.98.0] - 2026-11-13

More ways to reach a service with a client certificate: seven new commands (`call`, `tls`,
`crawl`, `browse`, `signalr`, `mqtt`, `cors`), more of curl on `send`, connection routing options,
gRPC-Web, and OAuth clients that authenticate with the certificate instead of a secret. Nothing
that worked before needs changing; the **Changed** list covers the few curl options that used to
be refused and now work.

### Added
- `run --junit <file>`: the results as JUnit XML for a CI test report (Azure DevOps, GitLab,
  Jenkins, GitHub reporters). One test case per request, grouped by folder; failed assertions are
  failures with what arrived instead, a request with no answer is an error, and skipped chain steps
  are skipped. URLs are redacted.
- JSON Schema assertions: `body <path> schema <schema>` (or `@file`), and a `schema` operator on
  the app's Tests tab. A built-in, offline checker covers the common keywords, local `$ref` and
  OpenAPI 3.0's `nullable`; a failure names where and why.
- `import openapi` writes a status assertion and, where the response has a JSON schema, a schema
  assertion for each operation, so an imported collection is a contract test.
- `import bruno`: a Bruno collection folder, a single `.bru` file, or Bruno's JSON export. Folders,
  seq order, params, headers, bodies, auth (with `inherit` resolved) and environments come across;
  `assert` lines become assertions and post-response variables become captures where they map.
- Digest authentication: the **Digest** auth type, `send --digest -u user:pass`, and Digest from
  Postman, Insomnia and Bruno imports. Only the request's own origin is answered, and never a Basic
  challenge.
- AWS Signature v4: the **AWS Signature v4** auth type, `send --aws-sigv4 aws:amz[:region[:service]]`
  (curl's spelling) with the key from `-u` or the `AWS_*` environment variables, and AWS auth from
  Postman (`awsv4`), Insomnia (`iam`) and Bruno imports. Region and service are read from an AWS host
  when left out; only the origin named is signed.
- HMAC request signing: the **HMAC signature** auth type and `send --hmac`. **Template** signing
  builds the string to sign from placeholders (`{method}`, `{path}`, `{timestamp}`, `{nonce}`,
  `{bodySha256}`, `{header:Name}`, …), puts the signature in the header you name as hex, base64 or
  base64url, and can send timestamp and nonce headers it signs too. **HTTP Message Signatures**
  (RFC 9421, `hmac-sha256`) and the older **HTTP Signatures** draft are built in. Only the origin
  named is signed.
- `mcp`: `ws_exchange` and `sse_read` tools. Each opens a WebSocket or event stream on an allowed
  host with the pinned certificate, gathers what arrives until a count, a time (never past
  `--timeout`) or the end, and returns it; `--max-body` bounds the total.
- `mcp --print-config <claude|vscode|cursor>`: prints the host configuration block for the options
  given, with file paths made absolute, and exits. Secrets are refused rather than written out.
- `mcp --allow-any`: allow every host on purpose. Without `--allow` or `--allow-any`, the start-up
  line still warns.
- `serve --allow-framing [<origins>]`: let pages be framed by this machine's pages or the origins
  listed. `X-Frame-Options` and CSP `frame-ancestors` are replaced. Not part of `--browser`.
- `serve --open [<path>]`: open the browser at the first site once the gateway is listening.
- `certapi call <spec> <operationId>`: calls one OpenAPI operation by name, with each `--param`
  placed where the document puts it (path, query, header, cookie), then checks the status and the
  body against the document's schema. A missing required parameter stops the call; `--list` lists
  the operations; every `send` option applies.
- `certapi tls <host[:port]>`: a TLS handshake with any service (HTTPS, LDAPS, a database, a
  broker; `--starttls` for SMTP, IMAP, POP3, FTP, LDAP and PostgreSQL) and what it showed:
  protocol, cipher, ALPN, the chain with each key's SHA-256, trust, and whether a client
  certificate was asked for, with the issuers it accepts.
- `certapi crawl <url>`: walks a site's links with the client certificate and reports each page and
  resource, with broken links listed and exit 1 when there are any. Scope, depth, include/exclude,
  `robots.txt`, parallelism and `--mirror <dir>` for an offline copy.
- `certapi browse <url>`: renders a page in WebView2 with every request sent by certapi with the
  client certificate, then saves a screenshot (`--full-page` too), a PDF, the rendered DOM, or the
  result of `--script`. `--wait-for <selector>` waits for a single-page app; headers go to the
  page's own origin only.
- `certapi signalr <hub-url>`: negotiates (following an Azure SignalR redirect), does the JSON hub
  handshake over a WebSocket with the certificate, calls methods (`--invoke`, `--send`, `--stream`)
  and prints the events the hub sends (`--on`, `--count`, `--seconds`).
- `certapi mqtt <broker-url>`: an MQTT 3.1.1 / 5.0 client over `mqtts://` or `wss://` that presents
  the client certificate; subscribe, publish (QoS 0 or 1, retained), and the broker's reason when it
  refuses a connection or a subscription.
- `grpc --grpc-web` and `--grpc-web-text`: gRPC-Web for services behind Envoy, grpcwebproxy,
  `UseGrpcWeb` or a Connect server. Unary and server-streaming methods; needs `--protoset`.
- `token --client-auth private_key_jwt`: an RFC 7523 client assertion signed by the certificate's
  key (RS256, ES256/384/512) instead of a secret, as Entra ID's certificate credentials expect;
  `--assertion-aud` sets the audience. `--client-auth tls_client_auth` (RFC 8705) lets the
  handshake authenticate the client. A token bound to the certificate (`cnf.x5t#S256`) is reported.
- `token --grant code`: browser sign-in with PKCE from the command line, the redirect caught on
  loopback; `--authorize-url`, `--redirect-port`, `--no-browser`.
- `send` takes more of curl: `-b`/`--cookie` (a string or a Netscape cookie file),
  `--data-urlencode`, `-w`/`--write-out` with curl's variables, `-r`/`--range`, `-C`/`--continue-at`
  to resume a download, and `--max-filesize`.
- `certapi cors <url> --origin <o>`: checks a URL the way a browser checks a cross-origin request.
  Says whether a preflight is needed and why, sends it as a browser does (no cookies or
  `Authorization`), sends the request with `Origin` (GET and HEAD only, unless `--actual`), and
  lists each CORS rule that passed or failed, the verdict (exit 0 or 1) and the headers a script
  could read. `--credentials` applies the stricter rules.
- `send --origin <o>`: sends the `Origin` header and says on stderr whether a page on that origin
  could read the response, with and without credentials.
- `mock --cors [<origins>]`: the mock answers preflights and sets CORS headers like a server with a
  policy; an origin not listed gets a 403 preflight and no CORS headers.
- `serve --cors-headers` and `--cors-expose`: fixed lists for `Access-Control-Allow-Headers` and
  `Access-Control-Expose-Headers` instead of echoing and exposing everything.
- `mcp`: a `cors_check` tool, the same check for an agent, on allowed hosts only.
- Transport options: `--connect-to` (send a host's connections elsewhere, port included),
  `--interface` (a local address or adapter to send from), `--unix-socket` and `--named-pipe` (the
  Docker engine API, among others), `--pinnedpubkey` (curl's public-key pins, checked as well as
  the chain), `--proxy-header` (headers for the proxy's `CONNECT` only) and
  `--http2-prior-knowledge` (h2c).

### Changed
- `serve` always drops response headers that would leave lasting state on the gateway's own
  origin: `Strict-Transport-Security` (it ignores ports, so it pinned `localhost` to https for every
  local tool), `Alt-Svc`, `NEL`, `Report-To`, `Reporting-Endpoints`, `Public-Key-Pins` and
  `Expect-CT`. Without `--vhost`, where every site shares one origin, `Service-Worker-Allowed` and
  `Clear-Site-Data` are dropped too.
- `serve` over plaintext removes a CSP's `upgrade-insecure-requests` and `block-all-mixed-content`,
  which sent the page's own requests to an https port nothing answers, and drops a cookie's
  `Partitioned` attribute, which needs `Secure`.
- `serve --rewrite-location` also rewrites the URLs in `Link` and `Content-Location`.
- `-b`, `--cookie`, `--data-urlencode` and `-w`/`--write-out` are no longer refused as curl habits
  with another meaning: they now do what curl does.
- `certapi.exe` carries the WebView2 loader inside it, for `browse`.

## [1.97.0] - 2026-11-13

Fixes from a security audit of `certapi mcp` and `certapi serve`, and a move to .NET 10: .NET 9
reached end of support on 2026-11-10 and gets no more security fixes. Some defaults are stricter;
the **Changed** list says what a working setup may notice.

### Security
- `mcp`: the `vars` argument of `run_saved` and `run_chain` can no longer change a saved request's
  scheme, host or port. An agent could send a saved request, with its saved bearer token, API key,
  password or Windows sign-in, to a host of its choosing whenever `--allow` was missing or listed
  more than one host. A saved request whose host only comes from `vars` is refused too.
- `mcp`: a host refusal names the host only. It used to quote the resolved URL, which could hold a
  secret variable's value.
- `mcp`: a `Host` header that differs from the URL's host, and gRPC `host` metadata, are refused,
  so a request cannot reach another name on a shared front end through the allow-list.
- `mcp`: a `certapi.config.json` found by walking up from the working directory is no longer read.
  An MCP host picks that directory, and a profile there could turn off certificate checks or add a
  proxy. `--config`, `CERTAPI_CONFIG` and the per-user file still apply; the start-up line names
  the file and what it changes, and `--insecure` prints its own warning.
- `serve`: a WebSocket upgrade presents its site's own certificate, trust, revocation and Windows
  sign-in settings. It used the gateway's defaults, so a site set to verify its server was not
  verified for WebSockets under `--insecure`.
- `serve`: `--cors` with no list (and so `--browser`) answers only pages on this machine
  (`localhost`, `*.localhost`, loopback). It echoed any origin with credentials and answered the
  Private Network Access question, so any web page could use the client certificate.
- `serve`: requests and WebSocket upgrades from an origin the gateway does not accept, and
  cross-site browser requests that are not page loads, are refused with 403 before anything is
  forwarded. Only preflights were refused before.
- `serve`: a loopback-only gateway answers 421 to a `Host` that is not a loopback address,
  `localhost` or a `*.localhost` name, which stops DNS rebinding.
- `serve`: an empty `--token` is a usage error. It satisfied the token requirement for anyone who
  sent an empty header.
- `serve`: `--windows-auth` cannot be combined with `--allow *`; a wildcard entry prints a warning.
- `serve`: a dynamic target whose host is a configured site connects as that site.
- `serve --record` redacts credential fields in JSON and form bodies, sent and received, and
  credential query values in `Location` and the redirect address.
- `serve --tls`: `netsh` is started from System32 by full path; the gateway's key file moves out of
  the roaming profile and is encrypted for the Windows user; `--tls-untrust` also removes the copy
  bound in `LocalMachine\My`.
- Header values with CR, LF or NUL are refused everywhere a request is built (`send`, `run`, `mcp`,
  `serve` header rules, routes files and profiles). They were written as extra header lines.
- `mock`: a scenario's `bodyFile` must stay inside the scenario's folder; request bodies over 16 MB,
  requests that take over 30 seconds to arrive, and more than 256 connections at once are dropped.

### Fixed
- `mcp` no longer exits on a JSON-RPC batch, a line that is not an object, or an unpaired surrogate
  escape. A batch is answered with an array; a malformed message gets a JSON-RPC error.
- `mcp` keeps reading while a tool runs: `ping` and listings are answered at once,
  `notifications/cancelled` stops the call, and closing stdin ends the process within a few seconds.
- `mcp` checks tool arguments against each tool's schema and reports a wrong type or an unknown
  argument as a tool error that names the field.
- `mcp`: an unknown tool is JSON-RPC error `-32602`; a request with an `id` and a `notifications/`
  method gets `-32601`; an `id` that is not a string or an integer, or a missing `"jsonrpc":"2.0"`,
  is `-32600`; a byte-order mark before the first line is ignored.
- `serve`: a WebSocket upgrade the upstream (or its proxy) refuses now reaches the browser as a
  close with code 1011 and the reason on Windows too; http.sys could drop the frame and reset the
  connection instead.

### Added
- `mcp` speaks MCP revision 2026-07-28 alongside the handshake revisions (now through 2025-11-25):
  `server/discover`, the per-request `_meta` protocol version, `-32022` for an unsupported version,
  `resultType`, `ttlMs` and `cacheScope`, per-request log levels, `resources/templates/list`.
- `mcp --max-body <size>` (default 1 MB): a tool result carries at most this much of a response
  body, marked `"truncated": true`. The rest is never read.

### Changed
- Built on .NET 10 (LTS, supported to November 2028). The self-contained downloads bundle .NET
  runtime 10.0.15; building from source needs the .NET 10 SDK, 10.0.404 or later.
- The mutation-testing tool is Stryker.NET 5.1.0, the first release that runs on .NET 10.
- A `--noproxy` range with host bits set (`10.0.0.5/8`) is still refused on .NET 10, which would
  otherwise read it as `10.0.0.0/8`.
- `mcp --allow` takes a bare host name or IP address; an empty value, a scheme, port, path,
  wildcard or comma stops the launch.
- `mcp` writes its notes to stderr as well as sending them as log notifications.
- `serve --cors` without a list no longer answers public origins: list them, e.g.
  `--cors https://app.example`.

## [1.96.3] - 2026-11-06

`certapi doctor` now agrees with `send` about hosts that `NO_PROXY` lists. The desktop app has no
doctor, so it works as 1.96.2 did, built with the same .NET runtime (9.0.22); only the version it
reports has changed.

### Fixed
- `certapi doctor` goes direct to a host that `NO_PROXY` lists when `HTTPS_PROXY` is set, as
  `send` does. It asked .NET's proxy for those variables which proxy the host would use, and that
  proxy names itself for every host and leaves `NO_PROXY` to a second question doctor never asked.
  So with `--noproxy` naming other hosts, which replaces `NO_PROXY` for certapi's own list, doctor
  tunnelled through the proxy to a host `send` reached directly. Its proxy line there now reads
  `DIRECT (NO_PROXY bypasses this host)`.

### Changed
- The dev kit's CI check runs the tests with the internet cut off as well. For the tests,
  `NO_PROXY` also lists the reserved names some of them give servers on the machine, such as
  `site.test` and `api.example.com`.

## [1.96.2] - 2026-11-05

A dev kit for building certapi with no network, in this release and every one after it. The
command line and the desktop app are 1.96.1's code, built again with the same .NET runtime
(9.0.22); only the version they report has changed.

### Added
- **`certapi-1.96.2-dev-windows-x64.zip`, the dev kit.** It unzips to the source at the tag and
  `offline\`: every NuGet package that the solution, the self-contained publish and the local
  Stryker.NET tool restore (the .NET 9.0.22 runtime packs among them), the wheels for the seal's
  generator, the licence of each, and `setup.ps1`, which checks the toolchain, makes the kit the
  only package source and restores everything from it with no network. The .NET SDK and Python
  are not in it; `offline\README.md` names the exact versions and links their offline installers.
  CI builds the kit on every push and runs the setup, the build, the tests, the publish and the
  seal check from it with no package source but the kit and, for all but the tests, the internet
  cut off; the release does the same on the tag before it publishes anything.

### Changed
- `SHA256SUMS.txt` lists every file in the release, now with the source zip, the dev kit and the
  Scoop manifest.

## [1.96.1] - 2026-11-05

A new picture for the README and the project page. The command line and the desktop app are
1.96.0's code, built again with the same .NET runtime (9.0.22); only the version they report has
changed.

### Changed
- **The project page and the README open with a seal drawn from a real `certapi doctor` run** against
  client.badssl.com: one engraved ring per stage, with the certificate (200 OK) and without it (400).
  `docs/art/make-seal.py` draws it from the transcripts beside it, CI fails when the drawing is out of
  date, and a links workflow checks the README, the handbook and the page every month.

## [1.96.0] - 2026-10-29

The command line and the desktop app ask far less of a remote desktop (a VDI, Citrix, RDP) and of
the security software running on it, the gateway keeps a record of its load, and the released exes
carry the newest .NET 9 runtime.

### Security
- **The exes bundle .NET runtime 9.0.22**, which fixes CVE-2026-111497, CVE-2026-70197 and
  CVE-2026-114148. 1.95.0 was built with 9.0.21. `global.json` keeps the build on a .NET 9 SDK
  (9.0.320 or later), so a newer SDK on the build machine cannot choose an older 9.0 runtime. The
  release workflow stops when the runtime it would bundle is older than the newest 9.0 patch, and
  CI warns about it on every push.

### Changed
- **`serve` keeps answering while its console window is busy.** The request log is written by a
  background thread, so no request waits for the console. Before, a click in a classic console
  window (a QuickEdit selection) held every write, and with it the gateway and every page relayed
  through it. Now:
  - QuickEdit is off while the gateway runs and back on when it stops, even when stdin is
    redirected.
  - A console window shows at most 20 request lines a second and counts the rest
    (`… and 140 more requests in that second`). Warnings, 5xx answers and failed requests have
    a limit of their own, 100 a second, so ordinary traffic does not crowd them out. `2> file`
    and `--log-file` keep every line.
  - Lines the console cannot take are counted and reported, not waited for. The log has a thread
    of its own, so busy request handlers cannot delay it.
  - Each request starts on the thread pool instead of the thread that accepts connections, so a
    slow proxy lookup for one no longer delays accepting the next.
- **The gateway bounds what it asks of the machine.** On a managed work machine every
  connection it opens goes through the security software under the network stack, and some of
  what it did leaned on parts of Windows that every program shares:
  - At most 16 connections per site at once for requests (`--max-connections`, or
    `maxConnections` in a profile's `serve` section); a request past that waits for one to come
    free, within `--timeout`. Each WebSocket has a connection of its own. Before, many requests at
    once (a page over HTTP/2 with `--tls`, several tabs, a script) got a connection each, each with
    its own TLS handshake.
  - At most 256 requests at once, WebSockets included (`--max-requests`, `maxRequests`); one more
    is answered `503` with `Retry-After: 1`. `/_certapi/` and CORS preflights reach no site, so
    they do not count and are always answered.
  - An address that fails 5 connection attempts within 30 seconds is left alone for 10 seconds;
    its requests get `502` saying so. Then one attempt is let through as a trial (another if it
    runs past the connect limit below): if it fails the pause doubles, up to a minute, and a
    success ends it. Through a proxy, the proxy's address is the one watched; a site the proxy
    refuses gets the proxy's answer each time, counted among the failed connections. Before, the
    gateway dialled an unreachable host again for every request the browser retried.
  - A connect waits at most 15 seconds for the name lookup and for each address it tries, then
    moves on to the next address (`504` when none answers), unless `--connect-timeout` says
    otherwise (which, as before, bounds the TLS handshake too). Windows waits about 21 seconds an
    address, and a connect that security software holds can wait for ever.
  - With a PAC script or WPAD, the system proxy is asked once per site: a proxy answer is reused
    for five minutes, "no proxy" for 30 seconds. .NET asked before every request, each time a
    blocking call into the WinHTTP auto-proxy service the whole machine shares. A site whose
    answer is a failover list keeps .NET's own lookup, so failover keeps working.
  - With `--insecure` (or a site's `insecure`), nothing is downloaded for the server's
    certificate chain: no missing intermediate, no Automatic Root Update for a root Windows does
    not know (every internal CA `--insecure` is used for), no revocation list. On a network
    without internet each of those waited about 15 seconds per connection, for a result
    `--insecure` then ignores.
- **Requests through a proxy no longer look your user name up in lsass, on every command.** With
  the signed-in user's credentials for the proxy, .NET read the name from Windows for each request
  (to keep different users' connections apart). certapi now hands over the same credentials in a
  form that skips that.
- **A health line once a minute** while the gateway has traffic, under `-q` too: requests,
  connections (open, new, failed, paused), threads, handles, memory, and the machine's TCP
  connections, with the time. Warnings when the machine passes 10,000 TCP connections (Windows has
  about 16,000 ports for new ones), and when the gateway's connection failures, connections,
  threads, handles or memory grow past what it should need. `/_certapi/health` carries the same
  figures under `load`. Kept in a file that survives a restart
  (`2> "$env:LOCALAPPDATA\certapi-gateway.log"`), it is the record of the minutes before a
  freeze.
- **`serve -q` still prints warnings**, such as a recording or a cookie jar that could not be
  written, or `--allow *` making the gateway an open relay. It used to silence them too.
- **`serve --record` keeps at most 32 MB per body, and its bodies take at most about 128 MB of
  memory together**, counting the requests still in flight. It copies bodies as they stream
  through instead of reading each whole one first. An exchange past either limit is recorded with
  an empty body and a `comment` saying why, and the gateway says how many were left out when it
  stops. Replaying such an exchange answers with an empty body and no `Content-Encoding`. The
  recording is written to disk without first being built as one string.
- **`send` prints to a console window only what it can draw.** A binary body is not printed, and
  a text body stops after 1 MB, each with a note on stderr. `--pretty` shows the first 64 KB of a
  binary body as hex and the first 1 MB of formatted text, and prints a body over 4 MB as
  received instead of formatting it. A file, a pipe and `-o -` get every byte.
- **The desktop app shows the start of a large body.**
  - Raw shows the first 1 MB and Pretty the first 512 KB. A body over 4 MB is shown as received,
    without formatting, and the hex view covers the first 64 KB. Copy and Save… still take the
    whole body, and Find says when a match is past the part shown.
  - JSON and XML are coloured up to 64,000 characters (was 150,000). Beyond that they are shown in
    one colour, because each coloured token is laid out separately.
  - The stream and mock-server windows keep about the last 256–512 KB of their logs, and cut a
    single message over 64 KB.
  - A request, a chain run and a fuzz probe start off the UI thread. A proxy lookup that waits on
    a PAC script no longer holds the window still.
- **The app's WebView2** (the Rendered tab and Capture session) keeps its profile in
  `%LOCALAPPDATA%\CertApiTester\WebView2`. It was in an `ApiTester.App.exe.WebView2` folder beside
  the exe, which on a VDI may be a network share; that old folder can be deleted. In a remote
  session it starts with `--disable-gpu` (`CERTAPI_WEBVIEW2_GPU=1` keeps the GPU). When one of its
  processes ends or hangs, the window says which. On the Rendered tab, Reload starts it again; the
  Capture session window keeps what it captured for Finish & save.

### Fixed
- A certificate loaded from a file (`--cert-file`, a site's `certFile`) is disposed when the
  command ends, with the pooled connections that kept a copy of it. Windows imports the key of a
  .pfx or PEM into the user's profile (through the key isolation service in lsass) and deletes it
  only then, so every run left one key file behind.
- Saving the workspace re-encrypts only what changed. Each DPAPI call goes through lsass, and a
  save used to encrypt every token, cookie, credential header and known-good body again. Two
  fields holding the same value still get different encrypted forms, and values over about
  1.5 MB are encrypted afresh each time rather than kept in memory.
- Tab completion (environment and collection names) reads the workspace without decrypting its
  secrets; each Tab press decrypted every one of them. The desktop app decrypts the workspace
  once when it starts, not twice (reading the theme did it again).
- A request body sent through the gateway could not be sent a second time, which the HTTP stack
  needs when a site using Windows sign-in (`--windows-auth`, NTLM or Negotiate) answers the first
  send with 401, or when it retries on a connection the server had just closed. The gateway now
  reads a body of up to 1 MB with a declared length before forwarding it, so it can be sent
  again. Larger and chunked bodies stream through as before.

### Upgrading
- The gateway opens at most 16 connections per site at once. A site that needs more at once (a
  page holding many long-lived streams open) waits for one to come free; raise it with
  `--max-connections`.
- `send -o -` now writes the body to stdout. It used to create a file named `-`; write `-o ./-`
  for that.
- From 1.94.0, run `certapi update` twice. The 1.94.0 updater does not know about `msquic.dll`
  (needed by `--http3`); the second run, made by the new version, adds it.

## [1.95.0] - 2026-10-28

HTTP/3 works in the released exes, and the release is checked on a real Windows machine. Two
sweeps for bugs and for the accuracy of the docs: credentials kept out of exports, logs and MCP
resources, data that could be lost now kept, and Windows behaviour checked rather than assumed.

### Added
- **`tools\windows-checks.ps1`**, for checking a build on a real Windows machine: the test suite,
  then the `certapi.exe` a release ships, run alone against local test servers (console encoding,
  Windows sign-in, certificates from the store, proxy detection, doctor), and with `-Admin`,
  `-Network` or `-State` the checks that need an elevated terminal, the internet or the live
  workspace. It writes a `results.txt` to send back when something fails.
- **Binary request bodies.** A body file (`-d @file`, `--data-file`) that is not UTF-8 text is sent
  byte for byte, as `application/octet-stream` unless `--content-type` says otherwise, so an image
  or an archive can be PUT as it is. Text files (UTF-8, or UTF-16/32 with a byte-order mark) behave
  as before; a file in another legacy encoding is now sent as its bytes rather than mis-decoded.
  On `send`, a `-H "Content-Type: …"` now sets the body's type, as in curl. `bench` takes `-d @file` too, and
  `grpc` reads a message from `-d @file`.
- **The desktop app updates itself.** Help › About › **Check for updates** looks for a newer
  release; an **Update to x.y.z** button then installs it — the app, and `certapi.exe` when it sits
  in the same folder — after checking each file against the SHA-256 GitHub publishes, and restarts.
  **Check for a new release when certapi starts** (off by default, at most once a day) does the
  looking for you. The command line and the app share one implementation (`ReleaseUpdater`).
- `--har` and `serve --record` store a binary request body as base64 (`"encoding": "base64"` on
  `postData`) instead of turning it into replacement characters.

### Changed
- **Each release ships `msquic.dll`**, the QUIC library `--http3` needs, to keep beside
  `certapi.exe` and `ApiTester.App.exe`. It is in `SHA256SUMS.txt` and the Scoop manifest, and
  `certapi update` and the app's updater install it with the exes (a copy that is already current
  but has no `msquic.dll` gets just that). Without it, `--http3` is refused with a message saying
  where to put it.
- CI and release workflows use `actions/checkout@v7`, `actions/setup-dotnet@v6` and
  `actions/upload-artifact@v7`, which run on Node 24; GitHub had warned that the `@v4` versions
  were being forced off the deprecated Node 20.
- The virtual-host tests skip, with the reason, on a Windows session that cannot bind
  `http://+:<port>/` (not elevated, no URL reservation) instead of failing after a long run of
  connection retries; CI still runs them. A gateway that exits before listening now fails its test at once.
- `serve --record` replaces the HAR file with this session (the help said "append"; it never did).
- `trust add` refuses `--thumbprint` together with `--ca <t>`/`--spki <b64>` (one of them was
  silently dropped), and a bare `--ca`/`--spki` without `--from-url`. `token --client-auth` refuses
  anything but `body` or `basic`. `run <file.har>` and `--diff-har` refuse `--har`, `--md`,
  `--cookies`, `--data`, `--env`, `--var` and the other options a replay does not use.
- A second Ctrl+C ends `mcp` and `fuzz -w -`, which wait on stdin and could not be stopped before.
  Everywhere else Ctrl+C still lets the command finish its writes; `serve --record` now writes its
  file beside the old one and moves it into place, so an interrupted save never leaves half a file.
- The release workflow builds the tag it names on a manual run, and stops when a project's
  `<Version>` does not match the tag.
- `send -d`, `send --data-file` and `bench -d` imply POST unless `-X` is given, as in curl (a GET with a body was sent).
- A configuration field of the wrong JSON type (`"timeout": "60"`, `"insecure": "true"`) is an error
  naming the field; it used to be ignored without a word, leaving the default in force.
- On Windows the command line writes UTF-8 at the console, and reads it from piped input (an MCP
  client's non-ASCII input arrived mangled, and `send --pretty > file` wrote the OEM code page);
  typed input keeps the console's code page, and the code pages are put back on exit.
- A header name the HTTP stack cannot send (a space, an accent) fails the request with a message
  instead of being dropped. A URL that is not http(s) fails that one request instead of ending the
  whole run. `import openapi` says plainly that YAML must be converted to JSON first.
- `grpc call` on a streaming method reads piped stdin only; at a terminal give the messages with
  `-d`. MCP's `grpc_list` and `grpc_call` have the `--timeout` deadline. `doctor` bounds the TLS
  handshake (30 s, or `--connect-timeout` when longer) and the HTTP answer (100 s).
- `connections`, `update` and `mcp --help` list every certificate and transport option they take,
  so completion offers them.

### Security
- An issuer pin (`trust add --ca`) accepted a certificate whose signature did not verify, as long
  as it named the pinned CA, and waived a certificate issued for another name. It now needs a
  validly signed chain up to the CA and the right name.
- A followed redirect to another host was judged by the first host's pins. It is now judged by
  the pins of the host it reached.
- Windows credentials (`--windows-auth`) were offered to any host a redirect pointed at. A typed
  `Cookie` or `Proxy-Authorization` header was carried there too.
- OAuth token requests followed a 307 and replayed the client secret or password. They now stop
  and say where the redirect pointed.
- `serve --vhost --listen 127.0.0.1` answered the whole network without `--token`.
- A `--cookie-jar` round trip widened host-only cookies to every subdomain.
- Response credential headers (a login's `Set-Cookie`, token headers) were saved in the clear in
  history and known-good snapshots. They are now encrypted, and stripped by `export workspace`.
- `--wire` printed secrets that arrived in a chunk shown as hex, or split across two reads.
- HAR files, notes, wire logs and gateway recordings now share one credential-header rule, which
  covers `X-Api-Key`, `X-Auth-Token` and similar.
- OpenAPI exports wrote header and query secrets as examples. Vault notes kept credential fields
  in bodies. A doctor note for an unparseable URL put its password in the title.
- Windows integrated credentials answered a Basic or Digest challenge, sending the domain password
  base64-encoded. They now answer only Negotiate and NTLM, on `send`/`run` and through the
  gateway's `--windows-auth` alike.
- `sse` followed a redirect to another host with every typed header (`X-Api-Key`, `Cookie`) and the
  client certificate. It now follows only same-origin redirects (and http → https on the same host) and refuses the rest, naming them;
  a WebSocket handshake answered with a redirect fails instead of following it.
- MCP resources and `list_saved` published credentials typed into headers, query strings and
  request bodies. They are now withheld like the auth secret (`{{variable}}` references are kept).
- A mock scenario's `require` was not checked for a WebSocket upgrade.

### Fixed
- **Requests.**
  - A body header given as a header (`Content-Type`, `Content-Encoding`, `Content-Language`) was
    dropped by `bench`, MCP `send_request`, the gateway and the rendered view.
  - A `--pac` script that could not be fetched or run sent the request DIRECT. It now fails the send.
  - A token captured after a redirect was stored for the host the request started at.
  - `send --diff known-good` found no saved request whose URL uses `{{variables}}`.
  - `doctor` ignored `--connect-timeout` and `--tls-min`.
  - `doctor` said a server "did not ask" for a client certificate when it asked without naming
    any authority (a server that takes any certificate and decides after seeing it), and said
    the same after a failed handshake, where it cannot know.
  - `grpc` ignored the profile's proxy and revocation settings.
- **The command line.**
  - Global options before `mcp`, `ws` or `sse` made the command unknown, and `fuzz -w -` and `grpc`
    lost stdin that way.
  - Options after a bare `--` were still read.
  - `--opt=--value` was refused.
  - The NO_PROXY warning reached only the streaming commands.
  - `ws` waited for end-of-input before connecting when run at a terminal. It now sends each typed
    line. A broken connection exits 1 instead of 0.
  - MCP ran a tool for a request sent without an id.
  - `bench -n 5` without `-c` was refused.
  - `--max-body` could overflow into a 413 for every request.
  - `serve --tls` would not start after its certificate was renewed near expiry, and
    `--tls-untrust` missed a certificate it had replaced.
  - `doctor --md-vault` overwrote a note written in the same second.
  - Completion did not know some options take a value.
- **Imports and exports.**
  - Paste as cURL:
    - took the value of an option it does not use (`--cert`, `-o`, `-m`) as the URL;
    - mangled backslashes inside double quotes;
    - did not read `$'…'` or Chrome's "Copy as cURL (cmd)" format;
    - ignored `-XPUT`-style clusters, `-G`, `--json`, `-I` and `-F`.
  - Copy as code:
    - wrote curl and PowerShell that broke on `\`, `$`, `'` or backticks;
    - never set the body's content type;
    - dropped `\r`.
  - Postman and Insomnia form bodies percent-encoded `{{variables}}`, and an Insomnia URL's own
    query was dropped.
  - A HAR with two hosts lost operations of one of them.
  - OpenAPI path-level servers were never written, and a server prefix matched mid-segment.
  - A WSDL document/literal envelope wrapped the element in the operation again.
  - Two vault notes could get the same file name.
  - CSV data rows split quoted fields that contain line breaks.
  - JSON with a UTF-8 byte-order mark was not JSON to assertions, captures, diffs or the pretty view.
  - The pretty view escaped non-ASCII text.
  - Assertion numbers read `1,5` as 15.
  - Pre-release versions compared as text (`beta.10` before `beta.9`).
- **Gateway and mock.**
  - SSE blocks without data were reported as events.
  - The mock echoed only the first frame of a WebSocket message sent in pieces, did not decode
    chunked request bodies, served `bodyFile` through UTF-8, and kept every finished connection in memory.
  - Corrupt brotli turned into a 502.
  - A host with `--` in it (`xn--…`) could not be a virtual host.
  - `serve --tls` stored its certificate for HTTP.sys with a key that did not outlive the process.
  - A bench send that threw counted as 0 ms.
- **Data that could be lost.**
  - When the live workspace could not be read, `send` (and the app) started with an empty one, and
    the next save replaced the file with it. The unreadable file is now kept as
    `state.json.unreadable-<time>.bak` first (one copy per broken file, however often it is
    loaded), and you are told.
  - Cookie jars held only 20 cookies per domain (.NET's default), so a jar file was cut down on its
    next save; they now hold 180 per domain. A jar is written beside the old one and moved into
    place, a read-only one is a warning rather than an error after the request was sent, and a
    hand-edited bad one is a data error (exit 3).
  - `run --md-vault` overwrote a note written in the same second.
- **Robustness.**
  - A `"` inside an unquoted CSV field swallowed the rest of the file into it; a data file that is
    neither UTF-8 nor UTF-16 with a byte-order mark is now refused with a message (exit 3) instead
    of being read with replacement characters.
  - A HAR with `null` entries, requests or headers crashed every reader; it is now read or refused
    with a message (exit 3). A HAR entry whose method is not a method fails that entry only.
  - Postman path segments written as objects (allowed by the v2.0 schema) failed the import.
  - A mock scenario's `status` written as text, a JSON `body`, and numeric header values were
    dropped silently; they are now read (and a text status is warned about).
  - `--log-file` interleaved characters from several threads into garbage.
  - A mock server stopped accepting after one connection was reset in its backlog.
  - Progress counters on `bench` and `fuzz` could print after the final line.
- **Windows.**
  - `--http3` never worked in the released exes: the .NET runtime leaves `msquic.dll` out of a
    single-file build, and a single-file app looks for it only beside the exe, so every HTTP/3
    request failed with "unable to establish HTTP/3 connection". The release now ships it (above).
  - `--pac` passed WinHTTP two wrong flag values (they meant "keep host case" and "lowercase host").
  - `certapi proxy <url>` said DIRECT for a manual (static) system proxy, and then that the two
    engines disagreed.
  - `doctor` called any root in the machine's Trusted Root store "not a public certificate
    authority" — public roots are there too — and suggested SSL inspection for ordinary sites.
  - `serve --tls` read `netsh` output by its English labels only; on a localized Windows a
    binding already in place looked absent.
  - A certificate in both CurrentUser and LocalMachine was listed twice, making
    `--cert <thumbprint> --store LocalMachine` ambiguous.
  - An update failed while a process from the previous update (a long-running `mcp`) still ran from
    the `.old` file; leftovers are cleaned up on the next start.
  - The printed `netsh http add urlacl` command broke for a user name with a space.
- **The desktop app.**
  - A response landed on whichever tab was open when it arrived.
  - Windows authentication became "Auto" when a request was saved, copied or opened from history.
  - A body content type outside the list (`application/json;charset=UTF-8` from a browser or cURL)
    became the previous tab's type. Refresh dropped the active tab's certificate.
  - Right-clicking a nested folder opened the menu for its top-level folder, so subfolder defaults
    could not be set.
  - Switching theme showed the previous response in an empty tab or under "Waiting for response…".
  - "Remember website & certificate" learned from a failed (non-2xx) send, or from a tab pointed at
    another endpoint; the Diff tab compared a retargeted tab with its old endpoint's baseline.
  - A chain capture that created a variable could fail with a cross-thread error while the
    Environments list was bound to it.
  - An error in a window's event handler ended the app without saving. Once the main window is up,
    it now saves the workspace and shows the error instead.
  - Session capture kept tokens after Cancel, and could crash on an address it could not open or a
    double Finish.
  - Opening the rendered view twice quickly fetched every page resource twice.
  - A tab's certificate was lost when the certificate filter hid it, or when it was missing from the store.
  - An HTTP method outside the list (PURGE, PROPFIND) became the previous tab's method.
  - Installing an update could restart under a running request or an open window.
  - Chain notes appeared on the previous step's row.
  - Closing a run window let the run keep changing the workspace.
  - A window saved on a monitor to the left of the primary one reopened in the default place.
  - Middle-click did not close a tab.
  - Folder defaults lost a certificate that was not in the store.

## [1.94.0] - 2026-10-27

Easier to drive from a terminal — help, typos, curl habits, completion, timing, a starter
configuration, and an update command — and the gateway's remaining gaps closed.

### Added
- **`certapi <command> --help` and `-h`** print that command's help, the same text as
  `certapi help <command>`, for every command. They were rejected as unknown options before. Help
  is printed before the configuration is read, so it works even when the configuration is broken.
- **"Did you mean …?"** A mistyped option names the closest option the command has
  (`--insecur` → `--insecure`).
- **curl habits work.** `-k`, `-i`, `-s`/`--silent`, `-u`/`--user`, `-x`, `-U`, `-f`, `--max-time`,
  `--cacert` and `--key` are aliases wherever the option they stand for is read, and `send` gains
  `-I`/`--head` and `-A`/`--user-agent`. curl options whose meaning differs (`-L`/`--location`,
  `--compressed`, `-b`/`--cookie`, `-c`, `-G`/`--get`, `--data-urlencode`, `--data-binary`,
  `--data-raw`, `-v`/`--verbose`, `-O`/`--remote-name`, `-e`/`--referer`, `-E`, `--tlsv1.2`,
  `--tlsv1.3`, `-T`/`--upload-file`, `-w`/`--write-out`) are refused with what to use instead.
- **`send --query name=value`** (encoded, repeatable), and on `send` **`-d @file`** reads the body
  from a file, as in curl. A `User-Agent` typed with `-H` wins over `-A`.

- **Tab completion for PowerShell**: `certapi completion powershell | Out-String | Invoke-Expression`.
  Completes commands, subcommands, every option of the command being typed, HTTP methods,
  certificates in your store, profile names, environments, collections, and the fixed choices of
  options such as `--store` and `--revocation`. The script asks the binary, so it stays current.

- **`send --timing`** shows where the time went: DNS, connect, TLS, wait for the server, first
  byte, download and total, read from .NET's own networking events. With `--json` the numbers are a
  `timing` object in the envelope. curl's `-w` points here.

- **`--no-` forms for every switch a profile can turn on**: `--no-insecure`,
  `--no-revocation-strict`, and on `serve` `--no-browser`, `--no-vhost`, `--no-tls`,
  `--no-forwarded`, `--no-auto-token`, `--no-windows-auth`, `--no-cors`, `--no-cookie-jar`,
  `--no-rewrite-body`. A
  profile's switch no longer needs `--no-config` to undo for one run.

- **`certapi config init`** writes a starter configuration: one default profile, every other field
  commented out, `--cert`/`--proxy` filled in when given, `--local` for the current directory,
  `--force` to replace a file.

- **`certapi update`** replaces `certapi.exe`, and the desktop app beside it, with the latest
  GitHub release (`--version` for a specific one, `--check` to only ask). Every file is checked
  against the SHA-256 GitHub publishes for it before anything is replaced; the transport options
  (proxy, PAC, CA file) apply. Copies installed with Scoop are pointed at `scoop update`.
- **Releases carry `SHA256SUMS.txt` and a Scoop manifest** (`certapi.json`):
  `scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json`.

- **`serve --rewrite-body`**: upstream URLs written into HTML, CSS, JavaScript, JSON and XML bodies
  point back through the gateway, mapped exactly as a `Location` is (compressed bodies are
  decompressed; JSON's escaped slashes stay escaped). Profile field `rewriteBody`.
- **`serve --rewrite-location` also rewrites a `Refresh` header's URL.**
- **`serve --sni` and a site's own `"sni"`** set the server name in the gateway's handshake with
  that upstream (direct connections; through a proxy `--sni` is now refused everywhere, rather than
  silently not sent).
- **`serve --vhost --tls`**: the gateway certificate also names the suffix, every site under it,
  and each `--allow` host on its default https port, so the browser accepts them. The first such run regenerates the certificate and moves
  the binding.
- **`/_certapi/health` and `/_certapi/routes` answer on every virtual host**, not only in path form.

### Changed
- Single-letter options are now case-sensitive (`-x` is no longer read as `-X`). Long options are
  still case-insensitive.

## [1.93.0] - 2026-10-26

Reviewed the whole transport path for three networks — public, corporate (PAC, authenticating
proxy, TLS interception) and restricted (one explicit proxy, SOCKS over SSH, a private root handed
out as a file) — and fixed what the review found. Then added the flags those networks were missing.

### Security
- **A redirect that crossed the proxy boundary went out without the client certificate or any
  trust policy.** The proxy decision was made once, from the first URL. When a PAC rule said
  DIRECT (or `--noproxy` matched) and the server redirected to a host that *does* go through the
  proxy — a login redirect to an SSO host is the common shape — the hop was tunnelled by the HTTP
  stack's own TLS, which had no certificate, no `--insecure`, no pin, no revocation setting, and
  no `--ca-file`. The direct handler now carries the same certificate and the same validation on
  its own TLS options, so a hop that changes disposition is judged exactly as the first request was.
- **`serve` relayed a WebSocket upgrade to any host a caller named.** The off-host refusal that
  stops `//evil.example/x` on the HTTP path was not applied to upgrades, so a root-mounted gateway
  with `--allow-upgrade` would open `wss://evil.example/x` with the client certificate attached.
  Upgrades now resolve through the same table and the same refusal, before any socket is opened.
- **The `serve --token` secret was forwarded to every upstream and written into `--record`
  archives in the clear.** The token header is stripped before forwarding, `X-Certapi-Token` is on
  the recorder's redaction list, and the comparison is constant-time.
- **`--proxy http://user:pass@proxy:8080` ignored the credentials and then logged them.**
  `WebProxy` never reads userinfo, so the proxy was answered with Windows default credentials
  (407 on a Basic-only proxy) while the URL, password included, went to `--log-file`, `--debug` and
  the app's transport panel. Credentials are lifted out of the URL and used as `--proxy-user`
  would be; every place that prints the proxy URL redacts it.
- **`certapi config show` printed header values, including ones resolved from `${env:…}`.**
  A header whose value came from the environment, or whose name looks like a credential
  (`Authorization`, `Cookie`, anything with key/token/secret in it), now shows `(set)`. A proxy URL
  is shown without its userinfo.

### Added
- **`--ca-file <pem>`** (repeatable; profile `caFile`, a path or a list, relative to the config
  file) — trust the root(s) in a file for this run, on top of the Windows store. For the network
  whose intercepting proxy re-signs every site with a private CA that is handed out as a PEM: the
  choice used to be `--insecure` or install the root machine-wide. A chain ending in a named root
  is accepted the way a store-trusted chain is; name, expiry and revocation problems are still
  refused. Applies to `send`, `run`, `fuzz`, `bench`, `serve` (HTTP and WebSocket), `grpc`,
  `ws`, `sse`, `token`, `trust add --from-url`, and the MCP server.
- **`--tls-min 1.2|1.3`** (profile `tlsMin`) — refuse to negotiate below a TLS version.
- **`--connect-timeout <s>`** (profile `connectTimeout`) — a separate budget for the TCP connect
  and proxy tunnel, so a blackholed host fails in seconds instead of at `--timeout`.
- **`--sni <name>`** — send a different server name in the handshake (direct connections only;
  refused with a proxy, whose tunnel negotiates TLS from the URL).
- **`serve --allow <hosts>`** — one gateway for many sites. A request to
  `/_/https://host[:port]/path` is forwarded to that host with the client certificate, for any
  host on the list (exact names, `*.suffix`, or `*` — which is logged as the open relay it is).
  Anything else is 403 before a socket opens. Static `--upstream` mounts work beside it, and
  Location and cookie rewriting follow the dynamic prefix. `/_/` and `/_certapi/` are reserved.
- **`/_certapi/health`** and **`/_certapi/routes`** on the gateway: its state, mounts and allow
  list as JSON. Never forwarded; honour `--token`.
- **`serve --forwarded`** — add `X-Forwarded-For/Proto/Host` and `Via: 1.1 certapi` to forwarded
  requests, for an upstream that builds links from them. Off by default.
- **`serve --max-body <bytes>`** (k/m/g suffixes) — refuse a request body over the limit with 413.
- **Multi-step logins through the gateway.** The pieces a browser needs to complete single
  sign-on across hosts without ever leaving the certificate:
  - a 3xx `Location` to **another mount or an allowed dynamic host** comes back through the
    gateway (`/app/…`, `/_/https://app.corp/…`) instead of leaving it — a login → app → login
    hop chain stays on the gateway (`--rewrite-location`);
  - **`serve --rewrite-origin`** — `Origin` and `Referer` on a forwarded request point at the
    upstream, not at `http://127.0.0.1:<port>`, so a login form's CSRF check passes;
  - **`serve --strip-csp`** — drop `Content-Security-Policy` from responses, because a policy
    written for the upstream's origin blocks every fetch the page makes through the gateway;
  - **`serve --cookie-jar`** — keep upstream cookies on the gateway, stored against the real
    upstream URL with `Domain` intact, and send them on every forwarded request to a matching
    host. A browser stores every cookie against the gateway's one origin and so can never carry a
    `Domain=.corp` session from `login.corp` to `app.corp`; the gateway can. Memory only;
  - **`serve --auto-token`** — attach a bearer token captured earlier for the upstream's origin
    (`send --capture`, the app, a session capture) when the request carries none.
  `--rewrite-origin` and `--strip-csp` join the `--browser` bundle; `--cookie-jar` and
  `--auto-token` stay opt-in, because they make the gateway hold session state.
- **`send --cookie-jar <file>` / `run --cookie-jar <file>`** — a cookie jar on disk, loaded before
  and saved after, so a scripted multi-step login in one invocation is a logged-in session in the
  next (curl's `-b`/`-c` in one flag). Plain JSON; session cookies are kept, expired ones dropped.
- **`trust add --from-url` takes the proxy, bypass and `--ca-file` flags** `send` takes, so a pin
  can be captured from behind an explicit proxy; it refuses a URL whose host is not the host being
  pinned, and says plainly when a proxy tunnel made the certificate unobservable.
- **`serve --referer-fallback`** — an absolute path from a page the gateway served (`/static/app.js`
  from a page under `/app`) is sent, with a 307, to the same path under that page's mount, read
  from the `Referer`. Part of `--browser`.
- **`serve --windows-auth`** / **`--windows-user` + `--windows-password`** — answer an upstream's
  Negotiate/NTLM challenge on the caller's behalf, as the signed-in account or as named credentials,
  so a browser on another machine (or a script with no Windows identity) reaches an IWA-protected
  site through the gateway.
- **`--cert-pin <pin>`** / **`CERTAPI_CERT_PIN`** — unlock a smart-card or HSM key ahead of the
  provider's prompt, so a headless job is not stopped by a PIN dialog. CNG providers on Windows;
  the PIN is never stored or logged.
- **`--cert-issuer <name>`** and **`--cert-serial <hex>`** — pick a store certificate by who issued
  it or by its serial, alone or to narrow `--cert`, for the store that holds two certificates with
  the same subject.
- **`trust add --ca <thumbprint>`** and **`trust add --spki <sha256>`** — pin an issuer or a public
  key for a host instead of the leaf, so a pin survives the routine renewal that keeps the issuer
  (or the key). `trust list` shows the kind.
- **`--pac <url|file>`** — decide the proxy for each URL with a named PAC script, through WinHTTP's
  own engine, when the machine's configured PAC is not the one the job needs.
- **`--no-env-proxy`** — ignore `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from the environment and
  use the machine's proxy settings, for the shell whose stale variables point at a proxy that is
  no longer there.
- **`--offline`** — touch nothing on the network but the request itself: no revocation fetch, no
  AIA chase, no captive-portal probe, no PAC download. For the air-gapped network and for proving
  that a request needs nothing it should not.
- **`-4` / `-6`** — dial only one address family on direct connections, for the host whose AAAA
  record resolves but whose IPv6 route does not.
- **`serve --listen <address>`** — also answer on a LAN address, `0.0.0.0` or `+`, so a VM, a
  container or a teammate can use the gateway. Requires `--token`; not with `--tls`. On Windows a
  non-loopback prefix needs a one-time URL reservation, and the exact `netsh` command is printed.
- **`serve --cookie-jar [<file>]`** — the gateway jar can now be named a file: loaded at start,
  written at shutdown, always encrypted for your Windows user (DPAPI) and never in the clear, so a
  browser session the gateway established survives a restart without sitting readable on disk.
  Where the machine cannot encrypt, the file form is refused up front.
- **`serve --routes <file>`** — mounts from a JSON file, each with its own client certificate
  (`cert` from the Windows store, or `certFile` with `certPassword`/`keyFile`, relative to the
  file). One gateway in front of many upstreams that each expect a different identity; connection
  pools are kept per upstream and certificate, the WebSocket relay presents the route's certificate,
  and `/_certapi/routes` says which identity each mount carries. A certificate that cannot be found
  is a startup error naming the mount.
- **`serve --vhost [<suffix>]`** — one origin per upstream instead of one prefix each: the `/api`
  mount answers at `http://api.gw.localhost:<port>/`, the root mount at `http://gw.localhost:<port>/`,
  and an allowed dynamic host at `http://<host>.gw.localhost:<port>/` (`hr.corp--8443` for a port,
  `http--pub.corp` for plain http). Paths, cookies and origins reach the browser as the upstream
  wrote them, which is what an application that uses absolute paths or compares origins needs;
  a cross-mount redirect lands on the other host. Browsers resolve `*.localhost` to loopback by
  themselves. The wildcard prefix this needs answers only loopback callers unless `--listen` is
  given; `127.0.0.1` keeps working in path form beside it.
- **Profile `headers` reach every request.** A profile's standing headers are merged into `send`,
  `run` (collections and HAR replay) behind any name the command line or the saved request sets
  itself, so a typed `Authorization` replaces the profile's rather than doubling it.
- **`certapi doctor`** tells a skewed clock from an expired certificate (a chain whose dates are
  within tolerance of now is reported as a clock problem with the skew), names the per-path
  client-certificate shape (a 401/403 from a server that never asked for the certificate on this
  path), and speaks Negotiate/NTLM on `CONNECT` with the signed-in account instead of stopping at
  the proxy's 407.
- **`--cert-file` with a PEM that carries intermediates** says, once, which of them the Windows CA
  store does not have and prints the `certutil` command that imports them — the TLS stack builds
  the client chain from the store, so an intermediate that lives only in the file never reaches the
  server.
- **Named gateway sites.** `serve --upstream api=https://api.corp` names a site: mounted at `/api`
  and, under `--vhost`, at `api.gw.localhost`. The `/path=url` form is unchanged.
- **Per-site settings.** A `--routes` site (or a profile's `serve.sites` entry) can set `insecure`,
  `caFile`, `revocation`, `windowsAuth` / `windowsUser` / `windowsPassword` and `headers`, each
  overriding the gateway's flag for that site only; anything left out is inherited. Paths resolve
  against the file and values may be `${env:NAME}`. Sites on one host with different settings get
  separate connection pools, and the WebSocket relay connects as the site.
- **A startup table.** `serve` prints one aligned row per site — name, the URL to open (path or
  virtual-host form), upstream, the certificate it presents and what it does differently — and one
  `every site:` line for the gateway-wide settings. No secret appears in it. `/_certapi/routes`
  carries the same names and settings.
- **`serve --check`** resolves and validates every site, certificate, file and flag, prints the
  table, and exits 0 — or 2/3 with the error a real start would give. Nothing is bound, installed or
  contacted, so it runs while the port is in use and in CI.
- **A whole gateway in a profile.** A profile's `serve` section holds the gateway's settings (`port`,
  `vhost`, `browser`, `cors`, `token`, `allow`, `listen`, `cookieJar`, `autoToken`, Windows auth,
  `forwarded`, `maxBody`, `timeout`, `tls`) and its `sites`, in the `--routes` format.
  `certapi serve --profile corp` is then the whole command. Typed flags win; sites typed on the
  command line replace the profile's list and say so. `config show` lists the sites with every
  secret masked.
- **`--name=value`** is accepted for every long option, and **`--`** ends option parsing.
- **Encrypted PEM private keys** (`ENCRYPTED PRIVATE KEY`) load with `--cert-password`; a DER
  `.crt` or a `.pfx` with the wrong extension is recognised by content.

### Changed
- **`serve --timeout` now covers the wait for response headers only.** The `HttpClient` timeout
  used to apply to the whole exchange, so a Server-Sent Events stream, a long poll or a large
  download through the gateway was cut off at 100 seconds. A slow upstream is now 504 with the
  reason; a body streams for as long as it streams.
- **The gateway forwards a declared `Content-Length` as such** instead of re-framing every body as
  chunked, and sends `Content-Length: 0` on a bodiless POST/PUT — strict servers (IIS, WAFs,
  signed-upload endpoints) answered 411 or refused the chunked form.
- **The WebSocket relay reaches the upstream the way the HTTP relay does**: through the same
  proxy, bypass list, `--resolve` pins, revocation setting, pinned thumbprints and `--ca-file`
  (it used to use the system proxy and OS trust regardless of flags), and it carries the browser's
  upgrade headers — Cookie, Authorization, Origin, custom — and every offered subprotocol. A
  cookie-authenticated socket behind a login the browser completed through the gateway now works.
- **Cookie `Path` is re-rooted under a prefix mount.** `Path=/` from an upstream mounted at `/auth`
  was sent to every other mount; `Path=/app` was never sent back for `/auth/app/…`.
- **A CORS preflight is answered before the `--token` check.** A browser cannot attach a header to
  a preflight, so `--token` with `--cors` was 401 on every one.
- **`certapi proxy` compares the two engines by host and port.** WinHTTP answers `proxy:8080` or a
  `;`-separated failover list; .NET answers an absolute URL. They were compared as strings and
  disagreed on every machine with a proxy.
- **`certapi doctor`** copies the server chain while it is still alive (the chain lines and the
  TLS-interception note were silently missing on every successful handshake), writes plain-http
  requests through a proxy in absolute form, and says plainly that its staged probe cannot speak
  SOCKS instead of blaming the proxy for a refusal that never happened.
- **`trust add` normalises what it stores**: a thumbprint pasted with colons, spaces or in lower
  case becomes the 40 upper-case hex digits a certificate reports (anything else — a SHA-256
  fingerprint, `ABC123` — is refused rather than pinned uselessly); a host typed as a URL or with
  a port is reduced to the bare host, with a note, because that is what pins are looked up by.
- **Profile `insecure` is honoured by every command**, not only `send` and `connections`.
- **Help menus match what each command reads.** An audit of every command's help against the flags
  it parses found `--cert-issuer`, `--cert-serial` and `--cert-pin` missing from eight commands,
  `--insecure` from `doctor`, `--trace-include-secrets` from the global options, and `mcp`'s trust
  and network flags unlisted. `serve`'s help opens with its three usages and examples for each.
- **Global options take `--name=value`** (`--profile=corp`) like every other option; a single-value
  global given twice is refused, and nothing after `--` is read as one.
- **`serve` says when a site URL carries a path.** Only scheme, host and port are used, so
  `--upstream api=https://api.corp/v1` now prints how to reach `/v1` instead of dropping it unseen.
- **The handbook and site were brought up to date** for everything in this release; the README named
  the wrong per-user configuration path (`%APPDATA%\CertApiTester` — it is
  `%APPDATA%\certapi\config.json`).
- **List-valued options add up when repeated.** `--noproxy`, `--retry-on`, and on `serve`
  `--allow`, `--cors <origins>` and `--routes` refused a second occurrence; each now appends to its
  list (`--allow a.corp --allow "*.lab"`), the way `-H` and `--upstream` always have. Single-value
  options given twice are still a usage error.
- **IPv6 literals are pinned under one spelling.** `trust add [::1]`, `::1` and
  `https://[::1]:8443/` store and match the same host, and `--resolve` accepts a bracketed host
  and an IPv6 address.
- **`NO_PROXY` from the environment is read leniently.** An entry the parser cannot read is warned
  about once and skipped rather than failing every command in that shell; `--noproxy` on the
  command line is still refused outright.
- **The system proxy's PAC failover is kept when a bypass list is set.** Wrapping the system proxy
  to apply `--noproxy` had hidden the second proxy a PAC names; a destination the list does not
  bypass now reaches the system proxy unwrapped.
- **`--trace` redacts every credential header and URL secret in a payload.** Only the first
  credential header in a block was redacted (a `Cookie` after an `Authorization` went through),
  and URLs in events — a proxy's `user:pw@`, an `access_token=` query value — were not touched.
  Every `Authorization`/`Cookie`/`Set-Cookie`/API-key-shaped line now loses its value and keeps its
  name; `WWW-Authenticate` and `Proxy-Authenticate` stay readable. The `--verbose` request lines use
  the same URL rule.
- **A proxy that requires a client certificate is documented as unsupported** (the tunnel is
  negotiated by WinHTTP and the HTTP stack, neither of which presents one); `doctor` names it when
  it sees the shape.
- **A broken profile no longer breaks the others.** Profiles are read when resolved, so an unset
  `${env:…}` in `prod` does not stop `--profile dev`, `config profiles` or `config path`.
- `--key-file` with a `.pfx`/`.p12` is a usage error instead of being silently ignored.
- `--cert --insecure` is "option needs a value", not a certificate called `--insecure`; a
  repeated single-value option says it was repeated.

### Fixed
- `--wire` sends leaked a copy of the client certificate until the finalizer ran.
- A path-relative `Location` (`/orders/7`) was judged a departure from the gateway on a Unix
  build, where it parses as an absolute file URI.
- `serve` with the wildcard prefix (`--listen +`, `--vhost`) bound the port twice on the managed
  listener; the wildcard now stands alone.
- Repeated `Set-Cookie` and `WWW-Authenticate` headers are pinned end to end through the listener
  so a dropped or reordered value can never be reintroduced unnoticed. `Set-Cookie` leaves as three lines;
  `WWW-Authenticate` leaves as one comma-separated line (RFC 7235), which clients split into the three
  challenges — HttpListener, and http.sys on Windows, fold it.

## [1.92.3] - 2026-07-28

### Security
- **The other two places that build archives leaked the same way 1.92.2 fixed.** `serve --record`
  and the desktop application's **Export Network trace as HAR…** each construct their entries
  directly rather than through the send path's builder, so each redacted its headers and wrote the
  credential in the URL beside them — `?api_key=…` and `https://svc:pw@host/…` alike. Both now
  apply the same rule, and `--record-include-secrets` (and the app's equivalent) still keep
  everything.
  `serve --record` is the worse of the two: it exists specifically to produce an archive that goes
  somewhere else, replayed offline or handed to a teammate.

### Added
- **A test that stops a fourth archive builder repeating this.** The shape of the bug was never
  "one place got it wrong" — it was "a rule only some of the places applied", found three times
  over by inspecting each one individually. Anything that constructs a `HarRequest` must now route
  its URL through the one shared redaction, and the check fails if a new builder does not.

## [1.92.2] - 2026-07-28

### Security
- **A captured HTTP Archive redacted the `Authorization` header and then wrote the credential in
  the URL beside it.** `?api_key=…` and `https://svc:pw@host/…` were both recorded in full, in the
  entry's `url` field *and* again in its parsed `queryString` array — while the header two lines
  away was carefully replaced with `[redacted]`. An archive is the artifact this product most
  expects people to hand over: attached to tickets, replayed by a teammate, committed as a
  regression fixture.
  Both are now redacted by default, in the request URL, in every redirect hop, and in the final
  entry, with the query array **derived from the redacted URL** so the two halves of the archive
  cannot disagree about what the request was. `--har-include-secrets` keeps everything, as before.
  One trade, recorded because it is real: a replay matches on the recorded URL, so a request
  distinguished *only* by a secret query value can no longer be told from its sibling. That is what
  the escape hatch is for; the default stays "safe to hand to someone else".

### Documentation
- **What archive redaction does not cover, said plainly.** Response bodies are stored verbatim,
  because they are what a replay serves and a diff compares — so a login endpoint returning a
  token, or a server that echoes the request back, puts that value in the archive. Redacting bodies
  would make `mock --har`, `serve --replay` and `run --diff-har` useless, so the honest answer is
  to name the one place to check before sharing a capture of an authentication flow, which the CLI
  reference now does.

### Note
- The first attempt at the fix **did not work**, and the unit tests said it did.
  `FromExchangeWithRedirects` — the path every `--har` on the command line actually takes — calls
  the redacting builder and then overwrites the URL it produced, so the redaction was applied and
  undone a line later. The unit tests covered the other entry point. It was caught by capturing a
  real archive and reading it, which is now also a test.

## [1.92.1] - 2026-07-28

### Security
- **A password written into a URL reached the terminal, the JSON output, and the investigation
  note.** `https://svc:hunter2@api.internal/orders` and `--proxy http://svc:hunter2@proxy.corp:8080`
  are both ordinary ways to pass a credential, and both were echoed back verbatim: in `doctor`'s
  header line and its proxy stage, in `doctor --json`, and — worst — in the markdown note that
  `--md-vault` files into a folder built to **sync**. The same note is the one the documentation
  tells you to paste into a ticket.
  This is the query-string leak fixed in 1.89.0, in the one form that redactor missed. The rule now
  masks the password in a URL's `user:password@host` prefix wherever a URL is shown, and **keeps the
  username** — knowing a request authenticates as `svc` is useful, and only the secret half has to
  go. A username with no password is left alone, because there is nothing secret to hide and
  blanking it would lose real information.
  Two details worth recording. The redaction is deliberately string surgery rather than `Uri`
  parsing, because it runs over values a user typed — including ones that will not parse, which must
  still be redacted rather than passed through whole. And the shortcut that decided whether a line
  needed redacting at all was "does it contain a `?`", which was correct when a query string was the
  only way a credential rode in a URL and silently wrong once this form counted; it now asks whether
  the line contains a URL.

## [1.92.0] - 2026-07-28

### Security
- **A saved proxy password was written to disk in the clear, and survived an export that claimed to
  have stripped it.** It lives on a request's own `Transport` rather than beside `AuthSecret`, and
  that is exactly how it escaped both halves of the secret handling — every other credential was
  encrypted at rest and removed on export, and this one was neither.
  Two consequences, both fixed: `state.json` held it as plaintext where a captured token, an auth
  secret and a secret variable were all encrypted for the current Windows user; and
  `certapi export workspace` stripped the auth secrets, **reported on stderr what it had
  stripped**, and left the proxy password in the file — so a workspace emailed to a teammate
  carried a corporate proxy credential while its author had been told it was sanitised. Worse in
  the case where it was the *only* secret present: the summary said the workspace "contained no
  secrets to strip".
  It is now encrypted at rest and stripped on export in all three places it can live — an open tab,
  a history entry, and a saved request — and counted in the summary. The rest of the proxy settings
  (URL, user, mode) survive stripping, because they are configuration rather than credentials and
  removing them would break the request for whoever imports it.
  A workspace written before this change holds the password as plaintext, which does not look
  encrypted, so loading leaves it exactly as it is rather than dropping it: losing a user's setting
  to a migration would be a worse bug than the one being fixed.

### Fixed
- **A text response that changed without changing size said so uselessly.** `<status>OK</status>`
  becoming `<status>NO</status>` alters neither the byte count nor the line count, so the diff
  printed the identical summary on both sides — `1 lines, 19 bytes` → `1 lines, 19 bytes` — while
  claiming a change. The verdict was always right, so `--diff-fail` still failed the build; the
  message simply told the reader nothing. It now says the content differs **and names the line they
  first diverge on**, which text can do and the byte comparison cannot. This is squarely the XML and
  SOAP case, which this product imports contracts for.

## [1.91.2] - 2026-07-28

### Fixed
- **A malformed `PUSH_PROMISE` was reported as a well-formed empty one.** The frame's promised
  stream identifier is mandatory and four bytes long; a payload too short to hold it had those
  bytes parsed as though they were a header block, producing `0 field(s), 2 bytes` — which reads
  as "a valid frame that promised nothing" rather than "this frame is broken". It now says
  `(truncated)`, matching what every other frame type already did for a short payload.
- **The frame view now names the stream a `PUSH_PROMISE` promises** (`promised=4`), which is most
  of the point of the frame — a reader wants to know *which* stream the server is about to push,
  not merely that a push was announced.

### Added
- **Tests for `PUSH_PROMISE`, which had none.** It is the only frame where two field-strips
  combine — RFC 9113 orders them Pad Length, Promised Stream ID, header block, padding — so
  getting the order wrong shifts every header, and nothing guarded it. The order was verified
  against the specification by hand first and turned out to be correct; writing the tests is what
  turned that reading into something enforced, and is what exposed the truncation defect above.
  Also covered: that `PUSH_PROMISE` names only the flags that apply to it. It shares bit values
  with `HEADERS` but not their meanings, so reporting `END_STREAM` or `PRIORITY` there would be a
  plausible-looking lie.

## [1.91.1] - 2026-07-28

### Fixed
- **`bench --pool --json` produced output that was not valid JSON.** `--json` promises one
  machine-readable document on stdout, but `--pool` appended the human-readable connection report
  after the envelope, so a script piping into `jq` got a syntax error instead of a result — the
  exact combination a dashboard would use. The connection facts now go **inside** the envelope, as
  a `connections` array and a `reusing` boolean, and the text report is printed only when `--json`
  is absent. Found by running the two flags together and parsing the output rather than by reading
  the code; the regression test parses it too, so a future change that breaks the document fails
  rather than looks fine.
  The keys are **absent** rather than empty when `--pool` was not asked for: empty would claim
  "we looked and found none", which is a different statement.

### Removed
- **A dead public property on `ConnectionInspector`.** `MostRecent` was written for the
  `send --diagnostics` integration that v1.87.0 correctly dropped — a single send runs in a fresh
  process and has nothing to reuse — but the property itself was never removed. It was referenced
  nowhere, not even by a test, and the list backing it grew one entry per request purely to feed
  it. Public API that does nothing is worse than no API: it invites use and then has to be kept.

## [1.91.0] - 2026-07-28

### Changed
- **The CLI reference is now exhaustive: every command, every option, every default.** It was a
  summary; it is now a reference. All **149 option tokens the parser accepts** are documented in
  their command's section, each with what it does, what it defaults to, and how it interacts with
  the others — including the fourteen that appeared nowhere on the page at all, among them the
  whole HTTP-version group (`--http1.1`, `--http2`, `--http3`), `--resolve`, `--show-redirects`,
  `--max-redirs`, `--no-decompress`, and the mock's `--routes`, `--tls-mode` and
  `--no-match-status`.
  The three **shared option blocks** — certificate, transport, and the streaming subset — are now
  documented once and referenced by the twelve or thirteen commands that inherit each, instead of
  being repeated or, as had happened, omitted. The page also states the things a terse help screen
  cannot: why a proxy costs you the TLS diagnostics, why an undeterminable revocation status is not
  fatal by default, why `POST` is not retried unless you ask, and why the exit codes distinguish
  "the command worked and the answer was no" from "the command never ran".

### Added
- **A settings and toggles reference for the desktop application** (wiki page 28) — the app's
  counterpart to the CLI reference. Every control, its default, and whether it is remembered
  between sessions: the request line, all seven request tabs, the whole transport panel, the
  response panel and its network filters, the sidebar, the status bar, and every secondary window.
  It ends with a table mapping each control to the command-line flag that does the same thing.
- **A test that makes "every option is documented" a checked property rather than a claim.** It
  reads every `--flag` literal the argument parser is actually asked for — the parser, not the help
  text, because help can lag behind what a command accepts — and asserts each appears in that
  command's section or in an inherited shared block. A second test guards the first: a new command
  file with no entry in the mapping fails rather than being silently checked against the whole page.
  Verified by removing one documented option and watching the test name it.

### Fixed
- Three claims in the new settings page were **wrong and were corrected against the XAML before
  shipping**: the method and content-type pickers are not editable, and the auth-type list has a
  `None (never send auth)` entry distinct from `Auto`. Every labelled checkbox in the application
  was then checked mechanically against the page.

## [1.90.2] - 2026-07-28

### Added
- **A table of contents as wiki page 00.** It sorts first in the folder, so it reads as the front
  of the sequence rather than as a file below the numbered pages, and it lists **every** page with
  a line on what is actually on it. It also adds a way in the handbook did not have: a **find it by
  what you're trying to do** section — "it won't connect and I don't know why", "it works in my
  browser but not here", "I need to see what actually went over the wire", "is it slow, and where"
  — each pointing straight at the section that answers it.
  `wiki/README.md` keeps the welcome and the at-a-glance table but no longer repeats the page list;
  it links to page 00 instead, so there is one contents page rather than two that can drift.

### Fixed
- **The anchor rule in the new documentation guard was wrong**, which is the sort of error that
  makes a test worse than useless: it reports correct links as broken. GitHub *drops* punctuation
  from a heading rather than collapsing it, so `"It's slow" — reading the timings` keeps the spaces
  either side of the dash and becomes `its-slow--reading-the-timings`, with a double hyphen. The
  rule now matches, and the mistake was caught by the links it wrongly rejected.
- Two pages — Session Capture and Configuration — had slipped into being parenthetical "also" notes
  in the middle of the old index rather than entries in it. Both are now listed properly.

### Changed
- The gate now runs a **non-incremental** build for the warning check. An incremental one had been
  reusing a cached compilation and reporting zero warnings for a file that actually had one — which
  is a check that quietly stops checking.
- **Two more documentation guards.** Anchors that point *into another page* are now checked, not
  just anchors within a page — that link is the easiest to get wrong and the hardest to notice,
  because the page opens and simply lands at the top. And the table of contents must list every
  page in the wiki, which is what stops a page from quietly becoming undiscoverable. Both were
  confirmed to fail when a link is broken and pass when it is not.

## [1.90.1] - 2026-07-28

### Fixed
- **The README, the Pages site and the CLI reference had fallen two whole programs behind.**
  Everything from `--trace`, `--wire` and `--frames` through `certapi connections`, `bench --pool`
  and the whole markdown export family had reached the wiki's topic pages but never the three
  places people actually look first. All three now cover them.
- **Three links in the CLI reference pointed at anchors that do not exist.** `#import` and
  `#export` were broken because both commands shared one heading called "import / export", so
  neither name resolved; `#trust` was broken because `certapi trust` — a real command, linked to
  from two other sections — had no section at all. `import` and `export` are now separate sections
  and `trust` has one.

### Added
- **Three tests that hold the documentation to it**, because both kinds of rot are invisible in
  review and obvious to a reader: every link to a wiki page resolves to a page that exists, every
  `#anchor` resolves to a heading that exists, and **every command the CLI dispatch table contains
  has a section in the reference**. That last one reads the dispatch table rather than a hand-kept
  list, so a new command cannot ship undocumented. All three were confirmed to fail on the broken
  files and pass on the repaired ones.

## [1.90.0] - 2026-07-28

### Added
- **`certapi run --md <file>` writes the run as a markdown note**, and `--md-vault <folder>` files
  it as `certapi/runs/<name>-<timestamp>.md`. A run tells you what passed today; a folder of run
  notes tells you whether a suite is getting better or worse, which is the thing a single terminal
  run can never show — so the frontmatter carries `total`, `passed`, `failed` and the timestamp for
  charting, and each run writes a new note rather than overwriting the history a trend needs.
  The body carries what a failure investigation actually needs: a pass/fail table with per-request
  timings, and for each failure **the assertion that broke and what arrived instead**. A transport
  failure is reported as one rather than as a missing assertion.
- **A chain's report lands *in* the catalogue rather than beside it.** Steps are numbered in order,
  steps skipped after a failure are shown rather than dropped — an output that just stops leaves
  the reader guessing whether the rest passed — and each step links back to its request note from
  `export markdown`.
- **Captured variables are listed by name only, never by value.** A captured value is usually the
  credential the next step authenticates with, and these notes go into folders that sync. Failed
  captures are named too, with the reason. Credential-looking query values are redacted as
  elsewhere; `--md-include-secrets` keeps them.
- As with `doctor --md`, a report that cannot be written warns without changing the exit code: a
  build must not turn green or red because of a folder permission.

### Fixed
- **A chain step's wikilink pointed at a note that does not exist.** A chain labels its steps
  `<chain>/<n>. <request>`, so the obvious "take the last path segment" produced `[[1. Get
  orders]]` — a dead link. Found by running a real chain rather than by reading the format. The fix
  is deliberately not a cleverer string rule: a request genuinely named `2. Follow-up` is
  indistinguishable from a chain ordinal by inspection, so the renderer is told whether it is
  rendering a chain instead of guessing, and a suite label is left intact.

## [1.89.0] - 2026-07-28

### Added
- **`certapi doctor --md <file>` keeps the diagnosis instead of letting it scroll away.** A
  diagnosis is the thing you most want a durable record of — it gets pasted into tickets, argued
  about with a network team, and looked up again when the same host breaks the same way months
  later. The note carries the stage table with per-stage timings, every detail line and the advice,
  plus the two findings a normal request cannot produce, **verbatim**: the certificate authorities
  the server said it accepts, and any TLS-interception finding. Frontmatter records `host`,
  `outcome`, `failedStage` and the timestamp, so a vault becomes a searchable history of what was
  broken when.
- **`--md-vault <folder>` files it as `certapi/investigations/<host>-<timestamp>.md`, a new note per
  run.** Nothing ever overwrites a past diagnosis — deliberately the opposite of `export markdown`,
  which re-exports in place. A catalogue is current state; an investigation is history, and a vault
  that quietly replaced last week's failure with this week's would destroy the record exactly as a
  pattern became visible. Both the asymmetry and its reason are documented.
- `--md-open` opens the written note, and **degrades to printing the path** when nothing is
  registered for `.md` rather than turning a convenience into a failure. If the note cannot be
  written at all, the command says so and still reports the diagnosis with its real exit code: the
  answer the user asked for is not worth losing to a read-only folder.
- The renderer is pure over `DoctorReport`, so the same diagnosis now renders three ways — text,
  JSON, markdown — with no third source of truth.

### Fixed
- **A credential in a URL query string could reach an exported note.** `?api_key=…` reads as part
  of an address rather than as a secret, so it survives the review a header would not — and these
  notes are bound for folders that sync. Credential-looking query values are now redacted in both
  the investigation notes and **the 1.88.0 request catalogue**, from one shared rule rather than
  two that could drift apart. The parameter name is kept, as header names are, because "this
  endpoint is called with an api_key" is worth knowing. Matching is on the whole parameter name,
  never a substring: redacting `keyword` and `tokenCount` would teach people to pass
  `--include-secrets` reflexively, which is worse than the risk it addresses.

## [1.88.0] - 2026-07-28

### Added
- **`certapi export markdown -o <folder>` turns the workspace into a folder of linked notes** — one
  per saved request, plus environments and chains, so the APIs a team actually calls become a
  browsable internal reference instead of a JSON file nobody opens.
  **An Obsidian vault is just a folder of markdown files**, which is the whole reason this is an
  export rather than an integration: no plugin to install, no service to authenticate against, and
  the same output serves Logseq, Foam, a git-backed documentation repository or a plain wiki. `-o`
  can point straight at a vault. Obsidian's conventions are honoured because they cost nothing —
  YAML frontmatter (`method`, `host`, `url`, `auth`, `lastStatus`, `lastChecked`) that its
  properties view and Dataview read, and `[[wikilinks]]` that make the export a graph: a request
  links to its collection and to any chain using it, a chain links to each step, and a step whose
  request was deleted says so rather than linking into a void.
  `--into <name>` names the subfolder (default `certapi`), `--index` adds a table of every request.
  **Re-exporting overwrites the same notes in place** — names derive filenames, so no
  `Get orders 2.md` accumulates — and the help states the consequence plainly: a generated note
  edited by hand is overwritten too, which is why the tree lives in its own subfolder.
  **Credentials are redacted by default, and that default is firmer here than anywhere else in the
  product: vaults sync.** Obsidian Sync, iCloud, OneDrive, git — a note is likelier to leave the
  machine than any other artifact this tool writes. Credential header values, saved auth secrets
  and variables marked secret are all withheld unless `--include-secrets` is given, which then says
  so on stderr. The header *name* survives redaction, because "this request sends a bearer token"
  is exactly what a catalogue should record.
  The builder is a pure function from workspace to a list of (path, content), so every layout,
  escaping and redaction rule is tested as data with nothing written to disk. The escaping cases
  are the ones that quietly corrupt a document, and each has a test: a name illegal as a Windows
  filename (including real device names like `CON`), the difference between sanitising a *filename*
  and escaping the same name in *prose* — a request called `Orders / v2 *beta*` must not render as
  italics — a `|` inside a table cell, two requests sharing a name, and a request body containing a
  ``` fence, which would otherwise close its own code block and spill the rest of the note into
  prose. That last one is also how a document that looks redacted quietly stops being one.

## [1.87.0] - 2026-07-28

### Added
- **`certapi connections <url>` answers "am I actually reusing connections?"** — by making the
  requests and reporting which connection each one went out on: the connections opened, their
  origin, protocol version, peer address and when they opened, how many requests each served, and
  then a plain verdict. Reusing a pooled connection skips a TCP handshake and a TLS handshake,
  which against a remote endpoint is most of the time a small request takes — and whether it is
  happening is otherwise invisible, because the responses look identical either way. `-n` sets how
  many requests, `--parallel` sends several at a time (those genuinely need a connection each, and
  the help says so, because the honest reading is requests against connections rather than
  connections alone), and `--json` gives the same answer to a script. Certificate and transport
  options work exactly as for `send`.
- **`certapi bench --pool` measures the reuse that command has always asserted.** Bench prints a
  note saying connections are pooled and reused; `--pool` reports what the run that just finished
  actually did. This matters for reading the numbers: a server answering `Connection: close` makes
  every request pay a fresh handshake, which dominates the latency the command exists to report.
- The connection facts come from the runtime's own HTTP event source — no driver, no administrator
  rights, no private API — and **the two things it cannot see are stated rather than glossed**: the
  runtime emits no connection-closed event this can observe, so the report covers every connection
  seen since the command started rather than a live count of open sockets; and it is process-wide,
  so a server running in the same process would appear too.
  Both facts it *does* rest on were established by probe rather than assumed, and the tests say so:
  each request's event carries the identifier of the connection it went out on, and those
  identifiers are unique across origins within a process (two origins were observed receiving 0 and
  1, not 0 and 0 — had they collided, two connections would have merged into one wrong count).
- The long-running pooling-stall investigation recorded in `ApiClientPoolingTests` now carries a
  pointer to this: several of its eliminated hypotheses had to be argued from inference, and this
  turns the central one — was the handler cache evicting? — into something directly observable. It
  is deliberately not wired into that test, because the stall does not currently reproduce and
  instrumenting a passing test proves nothing.

- **The report is narrowed to the origin it was asked about.** The listener is process-wide by
  nature, so anything else the process connected to would otherwise land in the middle of the
  answer. Connections to other origins are still counted, in a closing line, so the narrowing hides
  nothing.

### Changed
- **`send --diagnostics` did not gain pool fields, deliberately** — the design had planned for it,
  but there is no such flag, and more to the point a single `send` runs in a fresh process where
  nothing exists to reuse: the answer would have been "new connection, 1 request" every time.
  Connection reuse only means something across several requests, which is why it lives in
  `connections` and `bench --pool` instead.

## [1.86.0] - 2026-07-28

### Added
- **`certapi send --http2 --frames` reads the exchange as HTTP/2 frames** rather than as bytes —
  type, stream, flags and length per frame, on one timeline with both directions interleaved and a
  real timestamp each. This is the layer that explains the failures HTTP/2 has and HTTP/1.1 does
  not: a `WINDOW_UPDATE` that never arrives (flow control stalls a transfer with no error anywhere,
  and a four-second gap between frames is visible as one), a `GOAWAY` with its error code *and its
  debug data* — the one place a gateway explains itself in words — a `RST_STREAM` naming the stream
  that was killed, and the `SETTINGS` values that are often the whole answer to "why does it slow
  down past N concurrent requests". It implies `--wire`, since it is a second reading of the same
  capture, and needs no driver or administrator rights for the same reason `--wire` does not.
  On an HTTP/1.1 connection it says so instead of printing an empty report, and if the request is
  pinned to another version it names the flag to add rather than silently switching protocols —
  changing the protocol would change the very thing being measured.
  **Header decoding is scoped to what is actually knowable, and says so.** HPACK compresses headers
  against a table both ends build from the connection's first byte; because connections are pooled,
  a capture usually joins one already running, and that table cannot be reconstructed. So only
  references into HPACK's fixed 61-entry static table (where `:method`, `:scheme` and `:status`
  normally come from) and uncompressed literals are reported as values. Everything else is counted
  and named rather than guessed, with the report stating how many fields it could not read — and
  stating nothing at all when the capture did start at the connection's first byte, because then
  there is no caveat. The block is still walked in full, so the field count is exact either way.
  Credential headers are redacted as in the byte view unless `--wire-include-secrets` is given.
  The frame decoder is a pure function over bytes, tested against hand-built frames with no socket
  involved — including the cases that are easy to get quietly wrong: a frame split across two
  reads, the reserved bit of a stream identifier, `0x01` meaning `END_STREAM` on DATA but `ACK` on
  SETTINGS, padding and priority fields that shift every header if misread, and multi-byte HPACK
  integers. A separate test runs a real HTTP/2 request against a live server and decodes what the
  tap recorded, which is what proves the decoder is pointed at the right bytes.

### Fixed
- **Sixteen releases had lost their own changelog entries.** Everything from 1.68.0 to 1.84.0 was
  merged under a single heading: each release was written by editing the heading already at the top
  of the file instead of inserting a new one above it, so the previous version's section was
  effectively renamed to the new version and its notes absorbed. A reader looking up what changed
  in, say, 1.80.0 found nothing, while 1.85.0 appeared to contain ten releases of work. The
  software was never affected — only the record of it.
  All seventeen sections are now restored, reconstructed from the tags themselves (each tagged
  version's file still held the merged text, and consecutive tags differ by exactly one release's
  worth of notes, so the split is exact rather than a retelling). The rewrite was verified to be
  purely additive: strip the heading lines and the file is byte-identical to what it was before.
- **A test now enforces the invariant that gave this away.** The compare-link footer was correct
  throughout — it had links for versions that had no sections — so the changelog is now checked
  against itself: every link has a section, every section has a link, no version appears twice, and
  the version being built is documented. The check fails on the old file and passes on the
  repaired one.

## [1.85.1] - 2026-07-28

### Changed
- **`--keylog` now explains itself instead of dead-ending.** Typing `--keylog`, `--key-log`, or
  `--sslkeylogfile` used to produce a bare `Unknown option`, which is useless to someone who came
  to decrypt traffic. It now names the reason and the alternative at the moment the wall is hit.
  Options that deliberately do not exist can be given this treatment generally; the key-log family
  is the first entry.

### Fixed
- **A trace test could fail because of what other tests were doing** (test-suite only, no product
  behaviour involved). The connection-reuse test asserted that no socket connect appeared during
  its traced window — but the trace is deliberately process-wide, so that is a claim about the
  whole process, and any unrelated connection opened in parallel falsified it. It passed alone and
  failed in the full suite. It now makes the reuse claim against
  `System.Net.Http/ConnectionEstablished`, which carries `port=` in plain text and can therefore
  name *its own* server; the socket-level event cannot, without decoding an opaque address blob.
  The test now also opens an unrelated connection mid-window on purpose, so the interference that
  broke it is reproduced rather than merely avoided.

### Documentation
- **Answered "can I decrypt certapi's traffic in Wireshark?" honestly: no, and you do not need to**
  (wiki page 23). TLS key logging — the usual route, via `System.Net.EnableSslKeyLogging` and
  `SSLKEYLOGFILE` — **does not work on Windows**, and this was established by testing rather than
  assumed. Three configurations were tried, each with a real HTTPS request that genuinely
  succeeded, so TLS certainly happened: the switch set in code, the switch baked into
  `runtimeconfig.json`, and that plus `SSLKEYLOGFILE` set in the process environment before launch.
  No key log was written in any of them. The cause is structural rather than a misconfiguration:
  .NET implements key logging behind OpenSSL, and Windows TLS goes through SChannel, which does not
  expose session secrets.
  **So no `--keylog` flag ships**, deliberately. A switch that always produced an empty file would
  imply the capability exists and merely needs coaxing, which would cost users more time than
  having no flag at all. `--wire` (1.85.0) already delivers what the keys were wanted *for* — the
  decrypted conversation — because this tool is one end of the connection. The page also notes what
  Wireshark is still uniquely good for (retransmits, resets, MTU, timing at the IP layer, all of
  which are readable *without* decryption) and that `--trace` timestamps let you line a capture of
  your own up against the request.

## [1.85.0] - 2026-07-28

### Added
- **`certapi send --wire` prints the plaintext bytes of the exchange** — the request exactly as it
  was framed on the wire and the response exactly as it arrived, after TLS and before any parsing,
  with hex and ASCII side by side for anything that is not text. `--wire-file` writes the
  transcript out instead of to stdout, and credential headers are redacted (the header name stays,
  so you can still see it was sent) unless `--wire-include-secrets` is given.
  **This is the one thing a packet capture cannot give you** for an encrypted connection without
  its keys — and it needs no driver and no administrator rights, because the tool is one end of the
  connection: the direct send path drives its own TLS stream, so the plaintext is simply available.
  **Direct connections only**, and it says so rather than printing nothing: through a proxy the
  tunnel's TLS belongs to the HTTP handler, and on HTTP/3 the QUIC session runs inside it, so
  neither has a plaintext stream to read. Both cases print one explanatory line, send the request
  normally, and point at `--trace`.
  Two implementation facts worth recording, because both were found by the code failing rather
  than by reading documentation:
  - **The tap must be a subclass of the TLS stream, not a wrapper around it.** `SocketsHttpHandler`
    skips its own TLS handshake only when the stream returned from its connect callback *is* an
    `SslStream`; a pass-through wrapper broke that check, so the handler negotiated a second TLS
    session inside the first and the request failed outright. The first version of this feature did
    exactly that, and the byte transcript showed a `ClientHello` instead of HTTP — which is how it
    was caught.
  - **A tapped connection is never pooled.** The direct handler is cached and shared between sends,
    so a tapped one must not enter that cache or one request's bytes would appear in another's
    transcript. A `--wire` request therefore owns its connection and shows the handshake too.
## [1.84.0] - 2026-07-28

### Added
- **`--trace` reports what the network stack itself did**, on any command: DNS resolution, the TCP
  connect, the TLS handshake, whether a connection was established or reused, and the request
  lifecycle — each line timestamped from the start of the command, so the sequence reads as a
  timeline. `--trace-filter` narrows it (it is genuinely a firehose), `--trace-file` writes it out
  instead of streaming, and `--trace-verbose` adds the runtime's internal diagnostic sources —
  much more detail, much less stable, never something to parse.
  Credentials in event payloads are **redacted by default**, including a credential embedded in a
  larger payload such as a header block; `--trace-include-secrets` keeps them. A feature for
  diagnosing problems must not itself be how a token escapes into a ticket.
  **The quickest use is answering "is pooling working".** A request that reuses a pooled
  connection emits no `ConnectStart` and no `HandshakeStart` at all — that absence is the signal,
  and it is now observable from a terminal.
  Two limits are documented rather than implied: this is **in-process**, so under `mock` or
  `serve` the trace also shows that server's own accepts and handshakes; and it is **not packet
  capture** — capturing packets needs a kernel driver and administrator rights, which this tool
  deliberately never requires. What it offers instead is the decrypted, structured account of
  connections that a sniffer could not read anyway.
  The event and source names were **observed from a running process** rather than taken from
  documentation, and two findings from that probe shaped the result: the TLS source appears only
  on an HTTPS request (a plain-HTTP probe sees no TLS events at all, which means "this request did
  not use it", not "the runtime lacks it"), and the runtime's internal sources are unstable enough
  by name to be opt-in only.
## [1.83.0] - 2026-07-28

### Added
- **A mock scenario can require credentials**, so an agent, an app, or a teammate pointed at the
  mock meets a realistic refusal instead of an echo. A `require` block asks for a client
  certificate (any, or narrowed by `issuer` or `thumbprint`), a specific bearer token, or both,
  and refuses with 401 (default), 403, or 407.
  Requirements are checked **before** routes, which means a scenario can be both "requires a
  bearer" and "answers these paths" — and a refusal can never leak a route's body. The refusal
  carries a real challenge header (`WWW-Authenticate`, or `Proxy-Authenticate` for 407), so a
  client under test sees the shape a real endpoint sends rather than a bare status. A client
  certificate is judged at the application layer, after the handshake, the way a real service
  does it: the connection succeeds and the request is refused, which is a different code path in
  the client from a handshake that fails.
  A `require` block that asks for nothing, or an `onFail` outside 401/403/407, is named in a
  warning rather than silently obeyed.

### Note
- This completes the five-release configuration and configurable-mock program that began with
  configuration profiles in v1.79.0. The mock now answers from declared routes, a recorded
  session, or both; misbehaves on demand with delays, drips, aborts, resets, and per-call
  sequences; serves deliberately broken certificates; and can demand credentials — which together
  make every client-side path this product ships reproducible from a terminal.
## [1.82.0] - 2026-07-28

### Added
- **`certapi mock --tls-mode expired | wrong-host | self-signed` serves a deliberately broken
  server certificate**, so the client-side TLS errors this product reports become reproducible at
  a terminal rather than only inside its own test suite. `expired` presents a certificate for
  `localhost` whose validity ended an hour ago; `wrong-host` presents a perfectly valid
  certificate issued for somewhere else, so the *name* check is what fails; `self-signed` presents
  a leaf that is its own issuer, chaining to nothing. `valid` (the default) is unchanged.
  This is what turns the mock into a test bed for the client: `doctor`'s TLS stage, `send`'s
  `ServerCertificateUntrusted`, and the `--insecure` override can all now be exercised without
  finding a real broken endpoint to point at. The flag needs `--tls` or `--mtls` — over plain HTTP
  there is no certificate to spoil, and asking for one is a usage error rather than a silent
  no-op — and the mock prints a line reminding you that a client refusing this certificate is the
  *correct* outcome, so a red result reads as success.
  One X.509 constraint worth recording, because it shaped the implementation: a certificate cannot
  begin before the authority that issued it. The expired certificate's whole validity window
  therefore sits inside the mock authority's own — twelve hours ago to one hour ago — rather than
  starting a year back as a first attempt did.
## [1.81.0] - 2026-07-28

### Added
- **The mock can now misbehave on demand, which is the point of a test server.** A scenario's
  `respond` block accepts `delayMs` (a pause before the first byte — the timeout exerciser),
  `jitterMs` (random spread on top, so repeated calls are not a metronome),
  `dripBytesPerSec` (send the body slowly, to trip a *read* timeout on a response whose headers
  arrived promptly), and `then: "abort" | "reset"` — the first closes the connection after
  promising a body in the headers, the second sends a TCP reset, which is what a client sees when
  a middlebox or a crash takes the connection away.
- **`respondSequence` lets a route answer differently on each call** — "fail twice with 503, then
  succeed" — with the last entry repeating once the list is exhausted. This is the shape a **retry
  policy** has to be tested against, and it was not expressible anywhere in this product before:
  retry logic could only be exercised against fixtures inside the test suite, never from a
  terminal against a real socket. Now `certapi send --retry 3 --retry-on 503` against such a route
  succeeds on the third attempt, and the route's own call counter proves three requests genuinely
  arrived rather than a retry merely being intended. The counter is thread-safe, because the mock
  serves connections concurrently and a sequence that lost count under load would make a retry
  test quietly lie.
  Declaring both `respond` and `respondSequence` on one route is refused by name — a contradiction
  rather than a merge — and an unrecognised `then` value degrades to behaving normally while
  saying so. The declared `Content-Length` deliberately stays the whole body's length even when
  the body is dripped or abandoned: that mismatch is the fault being injected, and correcting it
  would hide it.
## [1.80.0] - 2026-07-28

### Added
- **`certapi mock --routes <file>` makes the mock answer like *your* API.** Until now the mock
  echoed, or replayed a session you had already captured; there was no way to simply declare "these
  paths answer these bodies" and stand a fake backend up in a minute. A scenario file is a list of
  routes, each saying what it matches — method, path as a glob (`*` within a segment, `**` across
  them) or a regular expression, required query pairs and headers — and what it answers: status,
  headers, and an inline `body` or a `bodyFile`.
  Routes are matched **top to bottom, first match winning**, so a narrow route written above a
  broad one shadows it deliberately. A route states what it *requires*, so extra query parameters
  and headers on the request do not prevent a match. A `bodyFile` is resolved against the scenario
  file's own folder, which keeps a scenario and its bodies portable as one unit. Declared routes
  beat the built-in echo routes — they are what someone deliberately wrote — and a request matching
  none gets the scenario's own `fallback`, or a 404 that says no route matched.
  **A route that cannot be used is dropped and named**: an uncompilable `pathRegex`, a missing
  `respond` block, a status outside 100–599, or an unreadable `bodyFile` (that last one still
  answers, with an empty body, since the status is usually the point). Comments and trailing commas
  are accepted, because these files are written by hand.
  `--routes` and `--har` compose deliberately: the declared routes cover the handful of paths you
  care about, and anything they miss falls through to the recorded session. A header value carrying
  a newline cannot forge a second response, the same defence the replay path already had.
## [1.79.0] - 2026-07-28

### Added
- **Configuration files with named profiles, so a long command line becomes a short one.** A
  `certapi.config.json` carries the half of every invocation that never changes — the certificate,
  the proxy group, revocation, retries, timeout, a default workspace, and standing headers — and
  `certapi send https://api.internal/orders --profile corp` uses it. The three options that reach
  it (`--profile`, `--config`, `--no-config`) are **global**, so they work on every command rather
  than needing to be re-declared per command.
  The file is found by the first rule that matches: an explicit `--config`, the `CERTAPI_CONFIG`
  variable, `certapi.config.json` **found by walking up from the working directory** (so a
  per-repository configuration works from anywhere inside it), then a per-user file. `--no-config`
  ignores all four, which is what makes a continuous-integration run reproducible regardless of
  what sits in a parent directory. Comments and trailing commas are accepted, because these files
  are edited by people.
  **Precedence is one sentence: an explicitly typed flag always wins, the profile fills in what
  you did not type, and the built-in default stands when neither said anything.** There is no new
  precedence engine — it is the null-coalescing chain the commands already used, which is why it
  behaves predictably. Naming one of a mutually exclusive pair counts as choosing it, so
  `--cert-file` on the line suppresses a profile's `cert` and `--no-proxy` suppresses a profile's
  `proxy`, instead of colliding with it.
  **Secrets stay out of the file:** any value may contain `${env:NAME}`, resolved from the
  environment when the file is read, so the file names *which* secret it needs while the secret
  itself lives wherever the machine or pipeline keeps secrets. A reference to a variable that is
  not set is an error naming the profile, the field, and the variable — never a silently empty
  credential.
- **`certapi config path | show | profiles`** reports what is actually in effect, in the same
  spirit as `doctor` and `proxy`: which file was found and by which rule, which profiles exist and
  which is the default, and the resolved profile exactly as a command would see it. It prints
  `(set)` for a password or proxy credential rather than the value — a diagnostic must never be the
  thing that leaks a secret.
## [1.78.0] - 2026-07-28

### Added
- **`certapi import wsdl <file>` turns a SOAP contract into saved requests** — one POST per
  operation at the port's address, with the content type and action each SOAP version actually
  wants (`text/xml` plus a `SOAPAction` header for 1.1; `application/soap+xml` with the action as
  a content-type parameter for 1.2), and an envelope skeleton in the right envelope namespace with
  the operation element in the service's target namespace.
  **It is deliberately minimal, and the docs say so plainly:** types are *not* expanded from the
  schema. Each message part becomes a commented placeholder naming its element or type — "fill in
  from the schema" — because generating a full instance document from XML Schema, with its
  imports, restrictions, choices and substitution groups, is a different product, and a fabricated
  body would look authoritative while being wrong. This gets a SOAP request about ninety percent
  written and is honest about the last ten.
  An imported document or schema is **named in a warning, never fetched**: the parser reads the
  one file you name and touches no network, so a contract split across files tells you which other
  files to import rather than silently importing half of it. A port with no SOAP address, or a
  document with no SOAP service at all, is reported the same way instead of importing nothing in
  silence.

### Note
- This completes the ten-release reachability program that began with `certapi doctor` in v1.69.0.
## [1.77.0] - 2026-07-28

### Added
- **`certapi import insomnia <file>` reads an Insomnia v4 export** — the other format teams
  actually have, after Postman. Insomnia writes a *flat* list of resources that point at their
  parents by identifier rather than a nested tree, and in no guaranteed order, so the folder tree
  is rebuilt from those links: a request whose folder appears later in the file lands in the right
  place anyway. Methods, URLs, query and header rows (disabled ones staying disabled), text and
  form bodies by media type, multipart parts, and bearer/basic authentication all map across, and
  Insomnia's environments become environments here.
  The interesting part is templates, because the two products spell variables differently:
  **`{{ _.name }}` is translated to `{{name}}`** everywhere it appears — URL, query, headers, body,
  and auth — so imported requests work immediately. A **tag template** (`{% uuid 'v4' %}`,
  `{% response … %}`) is a small program rather than a value and has no equivalent here; it is left
  in the text exactly as written and named in a warning at import time, which surfaces the gap when
  the operator can act on it instead of at send time. An authentication block Insomnia has switched
  off is ignored rather than applied, and a file part imports disabled — its path came from someone
  else's machine.
## [1.76.0] - 2026-07-28

### Added
- **`{{env:NAME}}` reads a variable from the process environment**, so a credential can reach a
  request without ever being stored — not in the workspace, not in an exported file, not in source
  control. It is the answer for a continuous-integration job or a shared repository: the request
  says *which* secret it needs, and the secret lives wherever the pipeline keeps secrets. It works
  everywhere `{{variables}}` already do — the desktop application, `send`, `run`, chains, and the
  MCP server — because all of them resolve through one seam.
  Three deliberate rules: a saved workspace variable of the same name **wins**, so someone who
  genuinely stored a variable called `env:TOKEN` is not overruled by the namespace; a missing
  environment variable is **reported as unresolved and left intact**, never quietly expanded to an
  empty credential (`{{env:}}` with no name behaves the same way); and the `env:` prefix is
  case-insensitive while the variable name is passed to the operating system exactly as written.

### Note
- **The resolver change above was committed one release early.** The v1.75.0 commit was assembled
  while this work was already on disk and swept `VariableResolver.cs` in with it, so the code
  shipped in v1.75.0 under a message about certificate expiry, without its tests. Continuous
  integration built and tested that exact tree and passed, and the change is additive — the
  existing two-argument resolver is untouched — but the tests that prove it are only landing now,
  with this release. Recorded here rather than rewritten out of history, since v1.75.0 was already
  published.

## [1.75.0] - 2026-07-28

### Added
- **A client certificate that is about to stop working now says so while there is still time to
  renew it.** Every command that resolves a certificate warns when the chosen one expires within
  fourteen days — "certificate 'CN=My Client' expires in 7 days (not after 2026-08-04)" — and the
  desktop application's certificate list badges the same rows with `[EXPIRES IN 7d]` beside the
  existing `[EXPIRED]`. Fourteen days is the window because it is enough notice to get a corporate
  renewal through a ticket queue, which is the process this notice exists to start; it lives in a
  single named constant so retuning it is a one-line change.
  Until now the product only spoke up once the certificate had **already** expired — which is to
  say, once the outage had already happened. The warning goes to stderr, never blocks the command,
  and an already-expired certificate keeps its own louder message rather than being softened into
  "expiring soon". A certificate that is not valid *yet* now says that too, instead of being
  reported as expired.
  The day count floors rather than rounds, deliberately: with 23 hours left, "expires in 1 day"
  would overstate the time remaining on the one day it matters most, so it reports "today".
## [1.74.0] - 2026-07-28

### Added
- **`certapi serve --record <file.har>` captures every exchange the gateway forwards, and
  `--replay <file.har>` answers from that capture without ever contacting the upstream.** Two ends
  of one format, for the case where the real thing is not available: record while the upstream is
  up, then develop, demo, or test against the recording on a plane, after the service is
  decommissioned, or when production must not be touched. The recording is an ordinary HTTP
  Archive, so a session captured through the gateway also replays through `certapi mock --har`
  with no gateway at all — the two features were built to meet in the middle, and replay reuses
  the existing `HarReplaySource` rather than growing a second matcher.
  `Authorization` and `Cookie` are redacted by default, because a recording is a file people
  share; `--record-include-secrets` keeps them. Framing headers (`Content-Length`,
  `Transfer-Encoding`) are dropped from the capture so a replay never re-frames a response it did
  not build. The two flags are mutually exclusive — you cannot record a session you are inventing —
  and the recording is written once at shutdown, after in-flight requests finish, so a relay never
  pays a file write per request. Buffering only happens when recording; the default relay still
  streams bodies straight through, untouched.
## [1.73.0] - 2026-07-28

### Added
- **`--http3` pins a request to HTTP/3 over QUIC**, beside `--http1.1` and `--http2` (the three
  are mutually exclusive), and the desktop application's Transport tab gained the matching
  option. Pinning stays exact: a server that cannot speak the pinned version fails loudly rather
  than quietly downgrading — which is the point, since a gateway that behaves differently across
  versions is otherwise very hard to catch in the act. Two boundaries are enforced up front with
  messages that say why: HTTP/3 cannot go through a proxy (QUIC is UDP; the proxy protocols here
  are TCP), and `--resolve` cannot re-point a QUIC dial. It needs an OS with msquic (Windows 11 /
  Server 2022 or later). One honest limitation, stated in the code where it lives: an HTTP/3
  send reports the server certificate as usual, but not the negotiated cipher — only the
  hand-driven TCP path can observe that, and QUIC's handshake runs inside the handler.
  The wire proof runs against an HTTP/3-**only** loopback server, so the pinned client passes
  exactly when it really spoke QUIC, and a `--http2` control against the same server is shown to
  fail loudly. The request editor's version drop-down grew a member, which tripped the round-trip
  coverage gate built in v1.66.0 exactly as designed — the mapping had to be decided in both
  directions before the suite would pass again.
## [1.72.0] - 2026-07-28

### Added
- **`--proxy` speaks SOCKS: `socks5://`, `socks4a://`, and `socks4://` are accepted everywhere the
  flag exists.** The case this serves is the SSH jump host: `ssh -D 1080 user@jump` opens a SOCKS5
  proxy on your own machine, and `--proxy socks5://127.0.0.1:1080` then reaches whatever the jump
  host can reach — with **mutual TLS intact end to end**, because SOCKS relays bytes and never
  terminates TLS, so the client certificate arrives at the real server. (An HTTP-inspecting proxy
  cannot make that promise; it is the difference this scheme exists for.) The transport layer
  already knew how to speak SOCKS — the work was the validation gate that refused the scheme, the
  documentation, and the proof: a loopback SOCKS5 server now fronts the mutual-TLS test server in
  the suite, with the tunnel's own accept counter showing the bytes went through it and a bypass
  rule shown still sending matching hosts around it. The refusal message for an unsupported scheme
  now names what is accepted.
## [1.71.0] - 2026-07-28

### Fixed
- **Every redirect hop in an exported HTTP Archive claimed to have taken no time at all.** The
  hop entries were written with `time: 0` and `timings.wait: 0`, and every HAR viewer draws that
  as an instant bar — which hides the exact thing the export is useful for: a request that takes
  two seconds because it is four hops of five hundred milliseconds, not because the destination
  is slow. Each hop is now measured on its own and carries its real time; a hop that genuinely
  was not measured reports `-1`, which is HAR's own spelling of "not applicable", rather than
  claiming zero.
- **The redirect chain printed by `--show-redirects` now names each hop's duration** — the same
  measurement, where a person reads it rather than a tool. A hop with no measurement prints no
  duration instead of "0 ms".

### Changed
- **Documented how to read the three different timings this product reports**, because they
  answer three different questions: `doctor` times the stages of one fresh connection (where the
  time goes), a redirect chain is timed per hop (whether the hops are the problem), and `bench`
  measures a warm endpoint under load (what to quote for throughput). The troubleshooting page
  also now says plainly why `send` reports one total and no breakdown: its connections are
  pooled, so a second request has no lookup, connect, or handshake left to measure, and printing
  zeros would suggest those were instant rather than absent.
## [1.70.0] - 2026-07-28

### Added
- **`certapi proxy [<url>]` — which proxy do I actually get?** It prints how this machine is
  configured to reach the internet (WPAD auto-detection, the configuration-script address, the
  static proxy and its bypass list, as Internet Options records them) and, given a URL, which
  proxy applies to *that address*.
  The per-URL answer comes from **Windows' own engine** — `WinHttpGetProxyForUrl`, running your
  PAC script the way the operating system does. That distinction matters: a proxy auto-config
  script is a JavaScript program, so nothing can predict its answer by reading settings, and
  re-implementing it would need a script engine (and a dependency this project does not take).
  Alongside it the command prints .NET's answer for the same URL, which is the one certapi
  actually follows — **and says so when the two disagree**, because that disagreement is the
  explanation for the oldest complaint in corporate networking: "it works in my browser but not
  in this tool." A WPAD network with no script, an unreachable script, and a script with an
  error in it are each reported as themselves rather than as a generic failure. `--json` prints
  the whole report for scripts.
## [1.69.0] - 2026-07-28

### Added
- **`certapi doctor <url>` — the answer to "why can't I reach this?"** It makes the connection one
  stage at a time — URL, proxy decision, DNS, TCP, the proxy tunnel, the TLS handshake, then an
  HTTP GET — and reports *the stage that broke*, with what it saw at each and how long each took,
  instead of the single error line every other tool gives you. It deliberately owns the socket and
  the TLS stream rather than going through the ordinary request pipeline, because that is the only
  way to see four things worth more than any error message:
  - **The certificate authorities the server accepts client certificates from, matched against the
    certificates this machine actually has.** "The server accepts certificates from
    `CN=Corp Issuing CA 2`; none of your 3 are issued by any of those" is the whole answer to the
    most common mutual-TLS mystery, and it exists only inside a handshake — nothing else in this
    product could report it. When the server asks for no client certificate at all, it says that
    too, which is just as often the surprise.
  - **Evidence that the network is decrypting TLS in the middle** — a chain rooted in a known
    inspection product, or in a private root this machine happens to trust — worded as evidence
    and never as a verdict, together with why it matters: a client certificate cannot survive an
    intercepting proxy.
  - **Which proxy this URL actually goes through**, including one chosen by a PAC script or WPAD,
    why (explicit flag, bypass rule, or the system's own answer), and — when the proxy refuses the
    tunnel — the authentication schemes it offered on its 407.
  - **Whether anything is reachable at all**, when DNS or TCP fails: it distinguishes "no internet
    at all" from "a captive portal answered — sign in to this Wi-Fi" from "the internet is fine, so
    this host is either misspelled or needs the VPN".
  `--json` prints the whole report for scripts, `-q` shows only what failed or carries advice, and
  the exit code is 0 when every stage passed, 1 when one did not.

### Fixed
- **A defect found while building the above, before it ever shipped:** the first draft resolved the
  target hostname before deciding on the proxy, which would have failed an internal hostname that
  only the proxy can resolve — blaming DNS for a connection that would have worked. The proxy
  decision now comes first, and DNS reports on whichever host is actually dialled, saying plainly
  that the target is resolved by the proxy rather than here. A regression test pins it.
## [1.68.0] - 2026-07-27

### Added
- **`certapi import postman` reads a Postman Collection (v2.0/v2.1 export)** — the format most
  teams actually have in hand. Folders come across as folders; requests keep their method, both of
  Postman's URL forms, query rows, and headers, with disabled rows staying disabled. Bodies map by
  mode — raw (the declared language decides the content type), urlencoded, and formdata — and auth
  maps for bearer, basic, and apikey (as the header or query row Postman meant), with
  request-level auth beating folder-level beating collection-level, exactly as Postman resolves
  it. `{{variables}}` share their syntax between the two products, so request text imports
  unchanged, and collection-level variables become an environment named after the collection — a
  variable Postman marked `secret` is stored encrypted here like every other secret at rest. Two
  deliberate cautions: a file form part imports disabled, because its path came from someone
  else's machine and silently uploading whatever sits there would be worse than asking; and
  anything that cannot carry across faithfully — an `awsv4` auth, a `graphql` body — is a named
  warning on stderr, never a silent drop.
- **`certapi token --grant device` runs the OAuth 2.0 device-code flow (RFC 8628)** — the grant
  designed for the machine this tool lives on: one with no browser, or reached over SSH. It asks
  the `--device-url` endpoint for a code, prints the verification URL and code (preferring the
  complete-URL form when the server offers one), then polls the token endpoint until the sign-in
  is approved from a browser anywhere — honoring the server's polling interval, the `slow_down`
  back-off (+5 seconds each, per the RFC), the code's expiry, and Ctrl+C. The token flows into
  the same `--save`/`--for` reuse every other grant feeds.

### Fixed
- **`ws`, `sse`, and `token` were the last network commands living outside this year's transport
  work, and `serve`'s upstream connection could not use trust pins.** A source audit showed each
  building its own bare connection: a host pinned with `certapi trust add` still demanded
  `--insecure` on a WebSocket, an event stream, a token fetch, and behind the gateway; none of
  the three commands could name a proxy, narrow one with `--noproxy`, or check revocation. All
  four now go through the same shared transport tables as everything else: pins work without
  `--insecure`, `--proxy`/`--proxy-user`/`--no-proxy`/`--noproxy` and
  `--revocation`/`--revocation-strict` are accepted with the same strict parsing as `send`, and
  `ws`/`sse` attach a captured bearer token to the handshake automatically (`--no-auto-token`
  turns it off, `--workspace` names the state file). Retries, redirects, and HTTP-version pins
  are deliberately not among the new flags on streams: a re-subscribe has side effects a retry
  must not hide.
- **The command-line reference's import list showed `curl` and `openapi` but not `har`** — the
  same looks-complete-but-isn't defect the `serve` section had; the row is there now, next to the
  new `postman` one.

## [1.67.0] - 2026-07-27

### Added
- **The MCP server caught up with the product.** `certapi mcp` predates most of this year's
  features, and an audit against both the product and the Model Context Protocol's own revisions
  found it behind on each. Four new tools close the product side:
  - **`run_chain`** runs a saved chain by name — the "log in, then call the API" pattern that is
    exactly what an agent does — through the same engine as `certapi run --chain` and the desktop
    application, each step seeing what earlier steps captured.
  - **`list_environments`** names the workspace's environments for `run_saved`/`run_chain`'s `env`
    argument. Names and variable counts only; a variable's value is never returned.
  - **`grpc_list` and `grpc_call`** bring gRPC to agents: discovery via server reflection or a
    descriptor set the operator pins at launch with the new `--protoset` flag (the agent can never
    name files), and calls of all four method kinds — unary, server-streaming, client-streaming,
    bidirectional — with streaming responses bounded by `maxMessages` (default 100). The same
    pinned certificate and host allowlist govern every call.
- **Saved requests, environments, and chains are now published as read-only MCP resources**
  (`certapi://requests/…`, `certapi://environments/…`, `certapi://chains`), so a host can show the
  agent what exists without spending tool calls. A request's auth secret reads as `(redacted)` and
  a secret variable's value is withheld — the same stance `certapi export workspace` takes.
- **`certapi mcp` gained the transport flags every other network command already had**: the
  `--proxy`/`--proxy-user`/`--no-proxy`/`--noproxy` group, `--revocation`/`--revocation-strict`
  (it was the last network command without revocation checking), and the `--retry` group. All of
  them apply to every call the tools make.
- **The protocol layer moved up to the 2025-06-18 revision** while still accepting clients on
  2024-11-05 and 2025-03-26: tools carry behavioral annotations (read-only / destructive /
  idempotent / open-world hints) so a host's permission model has structure instead of prose,
  results include `structuredContent` alongside the text form with `outputSchema` declared where
  the shape is stable, server notes arrive as `logging` notifications gated by `logging/setLevel`,
  and an unknown client protocol version is answered with the newest supported one rather than
  echoed back as if it were understood.

### Fixed
- **The MCP server ignored pinned server certificates.** Every other network command consults
  `certapi trust add` pins when a server's certificate fails ordinary validation; `mcp` did not,
  so the only way to reach a pinned internal host was `--insecure` — the blunt instrument pinning
  exists to replace. Pins from the workspace now work exactly as they do for `send`/`run`.
- **`run_saved` now runs a saved request exactly as `certapi run` would.** It previously
  re-implemented the send: the saved request's transport settings (proxy, retries, HTTP version,
  revocation, bypass list) were silently dropped, its assertions were never evaluated, its capture
  rules never applied, and only Bearer/Basic auth survived. It now runs through the same
  `RequestRunner` path as `run`, the desktop application, and chains — saved transport honored,
  all auth types, assertions reported in the result, captures applied and visible to later calls
  in the session. A saved request that names no certificate of its own now presents the pinned
  session certificate.
- **The command-line reference's `serve` section listed some flags but not others, with nothing
  to say the list was partial** — `--upstream`, `--token`, the `--tls` group, and the `--browser`
  bundle were absent while the CORS, header-rule, and revocation rows were present, which read as
  "this is everything". The distinctive flags are all rows now; the full detail stays in the
  Local Gateway handbook, which the section already points to.

### Changed
- **The MCP session model is now explicit: the workspace is read once at launch, and nothing is
  ever written back.** Captured tokens, cookies, and `{{variables}}` live in memory for the
  session — which is what lets a chain's login serve a later tool call — and die with the
  process. Previously the workspace was re-read on each call and captures were not applied at
  all, so the model was neither fresh nor durable; now it is deliberately one thing.
- **Redirects are never followed by MCP tool calls**, whatever a saved request's own setting
  says: a 3xx comes back as data, so every hop an agent takes is an explicit call the host
  allowlist judged. Previously true for `send_request`; now guaranteed across `run_saved` and
  `run_chain` too.

## [1.66.1] - 2026-07-27

### Fixed
- **`certapi help grpc` ran two options together on one line.** The shared certificate-options
  block is spliced into three commands' help text; the gRPC command's splice was missing a line
  break, so `--insecure` was appended to the end of `--key-file`'s description instead of starting
  its own line. `bench` and `trust` were spliced correctly and are unchanged.
- **Three descriptions still said `certapi grpc` handles only unary and server-streaming calls** —
  the command-line reference's summary table, the desktop application's help window, and nothing
  else; every other mention was already right. Client-streaming and bidirectional support shipped
  in v1.60.0, and these two summaries were written before that. Both now name all four kinds.
- **`certapi help export` never mentioned that `-o` has a long form, `--output`.** The parser has
  always accepted both; the help text now says so. This came out of a sweep in the other
  direction from the usual one — not "is every documented flag accepted" (the acceptance suite
  already checks that) but "is every accepted flag documented".

### Changed
- **Beyond that one line of help text, nothing changes for a user in this release.** It closes
  out the mutation-testing pass the
  v1.66.0 assurance work set up: Stryker.NET ran to completion over the six security-critical
  files (revocation, proxy bypass, header rules, trust pins, secret protection, and the browser
  gateway's rewriter), and every surviving mutant was triaged as a real test gap, a provably
  equivalent mutation, or deliberately unpinned diagnostic wording. The real gaps are now closed
  by tests (survivors down from 67 to 48, never-covered mutations from 20 to 5, and every
  remaining one individually accounted for): every refusal path and both port boundaries of the `--noproxy`
  parser, the empty-host/empty-thumbprint guards on certificate pinning, a pinned thumbprint
  rescuing an ordinary chain problem *while revocation checking is on*, the multi-entry and
  explicitly-empty CORS origin allowlists (an empty allowlist allows nothing; before, no test
  distinguished it from "echo anything"), the gateway surviving a degenerate `Set-Cookie` with no
  `=` in it, the encrypted-secret marker's exact 32-byte boundary, and the empty string
  round-tripping through secret protection as `""` rather than being dropped as undecryptable.
  Each of these was a place where the product was right but nothing would have failed had it
  quietly stopped being right.

## [1.66.0] - 2026-07-27

### Changed
- **Nothing changes for a user in this release.** It is an assurance release: two parts of the
  desktop application that no test could reach were moved behind seams a test can reach, and one
  handbook page was finished. Behaviour is exactly what v1.65.0 shipped. The value is that a
  *future* release breaking either of those two things now fails a test instead of reaching a user.
- **The request editor's round trip — loading a saved request into the desktop editor's controls,
  and capturing those controls back into a request — now runs through a user-interface-free record
  instead of only inline inside the window.** `MainWindow.LoadIntoControls` and
  `CaptureControlsInto` map a saved request onto the editor's controls and back, and a mismatch
  between the two is invisible: a field the load side reads but the capture side never writes back
  is silently discarded the next time the request is saved, and a drop-down whose index-to-value
  mapping differs between the two silently rewrites the setting the user chose. That is not
  hypothetical — during v1.64.0 the revocation drop-down's mapping had to be hand-verified in both
  directions precisely because no test could reach it. A new record, `RequestEditorState`, now
  carries that mapping as two functions, `From(RequestModel)` and `ApplyTo(RequestModel)`, that run
  without a window, and it is tested against every field a request carries, every drop-down's full
  range of modes in both directions, all five authentication types, and the parsing and clamping of
  every numeric box — plus a coverage gate, so adding a field to a saved request or another mode to
  a drop-down fails a test until the mapping is decided in both directions. Behaviour is unchanged,
  including several long-standing quirks that were pinned by tests rather than fixed.
- **Deciding what an imported workspace does to the one already open — which collections,
  environments, saved websites, chains and history survive a merge or a replace — is now a pure
  function instead of logic inline inside the window.** Getting that decision wrong destroys a
  user's saved work, and nothing tested it before. `WorkspaceImport.Plan(current, incoming, merge)`
  now makes the decision over two workspace values, with no window involved, and is tested in both
  modes. The case that motivated pulling it out: an imported environment whose *name* collides with
  an existing one is added alongside it rather than overwriting it, because environments are matched
  by identifier and never by name; one whose *identifier* collides is skipped without overwriting the
  existing values. Behaviour is unchanged.
- **The local gateway handbook (`wiki/19-Local-Gateway.md`) gained rows for `--upstream`, for
  mounting several upstreams behind one port, and for `--tls` / `--tls-trust` / `--tls-untrust`, for
  serving the gateway itself over HTTPS (Hypertext Transfer Protocol Secure).** v1.65.0 back-filled
  the four `--browser` accommodations and deliberately left these four out rather than absorb
  unrelated debt into that release; this closes it.

## [1.65.0] - 2026-07-27

### Fixed
- **An empty or whitespace-only `-X`/`--method` no longer leaks a framework exception and exits 1 as
  if the connection itself had failed.** `certapi send <url> -X ""` (and `-X "   "`) used to print
  `The value cannot be an empty string or composed entirely of whitespace. (Parameter 'method')` — an
  internal parameter name a caller was never meant to see — and return the transport-failure exit
  code, when a malformed argument should be a usage error (exit 2), exactly like every other bad flag
  value in the same command. It now prints a written message naming the flag and what was expected,
  and exits 2. The same shared check covers `certapi bench`'s `-X`/`--method`; `certapi fuzz`'s
  `-X`/`--methods` (a comma-separated list) now refuses a value that resolves to no methods at all
  instead of silently falling back to GET; and the Model Context Protocol (MCP) server's
  `send_request` tool returns the same written message through its own error shape instead of the
  leaked one. Deliberately unchanged: arbitrary extension methods are legal Hypertext Transfer
  Protocol (HTTP), so `PATCH`, a lowercase `get`, and a non-standard verb all keep working, pinned by
  a guard test.

### Changed
- **Stored response bodies — in history entries and in a saved request's known-good snapshot — are
  now encrypted at rest, closing the gap v1.62.0 left behind.** That release encrypted captured
  tokens, cookies, saved auth secrets, and secret variables, but a login response body sitting in
  history or in a known-good snapshot could itself contain `{"access_token":"…"}`, written to the
  workspace file in the clear — exactly the exposure v1.62.0 existed to close and named as a residual
  at the time. Bodies are now protected the same way, with the Windows Data Protection API (DPAPI),
  and decrypted transparently on load. A body that can't be decrypted (a file from another Windows
  user or machine) degrades to absent with a named warning rather than throwing; the rest of the
  workspace still opens. `certapi send --diff known-good` and `certapi run --diff-har` read these
  snapshots back exactly as before.
- **The on-disk workspace format moves to schema version 3.** An existing file loads with every field
  intact and is upgraded on its next save, after the timestamped backup v1.62.0 introduced — a failed
  backup aborts the save rather than overwriting the only copy. Migration is additive and lossless,
  the same as v1.62.0's was.
- **`certapi export workspace`'s default secret-stripping now covers stored bodies too**, rather than
  leaving them a hole beside everything else it already strips. A history entry keeps its method,
  URL, and status with its body emptied; a known-good snapshot is removed outright, because a
  baseline with an emptied body would make every later diff report a spurious whole-body difference.
  The export's summary reports them in the same "stripped …" sentence as every other secret, and
  `--include-secrets` keeps them, still encrypted, exactly as it does for the rest.

## [1.64.0] - 2026-07-27

### Added
- **A new `--revocation none|offline|online` flag adds certificate revocation checking, defaulting to
  `none`** — exactly the previous behavior, so nothing changes for an existing user. `offline`
  consults cached certificate revocation lists (CRLs) only and never reaches the network; `online` may
  fetch a fresh CRL or query an Online Certificate Status Protocol (OCSP) responder. It is a
  saved-with-the-request transport setting, round-tripped through workspaces exactly like the
  `--noproxy` bypass list added in v1.63.0, shared by `send`, `run`, `fuzz`, `bench`, and `serve` (one
  shared transport-flag parser), and also accepted by `grpc`.
- **A revoked certificate is now its own outcome, `ServerCertificateRevoked`, separate from
  `ServerCertificateUntrusted`** — separating the two is the entire point of the feature. In a
  corporate public-key infrastructure (PKI), "this certificate was revoked" (a compromised key, or an
  employee who left) and "this certificate isn't trusted" (usually a missing root) are completely
  different findings, and reporting them identically left the tool unable to answer the question that
  actually mattered. The new outcome's message says plainly that the certificate was revoked by its
  issuer, rather than merely untrusted.
- **An unknown revocation status is reported and is not fatal by default.** With `--revocation online`,
  a blocked or unreachable revocation endpoint yields "revocation status unknown" — the *common* case
  on a corporate network, where failing on it would make the tool unusable on exactly the networks it
  targets. **`--revocation-strict`** makes an undeterminable status fatal for whoever needs that
  guarantee; passing it without `--revocation offline` or `--revocation online` is a usage error (exit
  2) rather than a silently ignored flag, since with checking off there is no unknown status for it to
  make fatal.
- **Revocation beats a pinned thumbprint.** When checking is enabled and a certificate is genuinely
  revoked, the connection is refused even if the host has a pin from `certapi trust add`: a pin is an
  operator's earlier statement, revocation is the issuer's later withdrawal, and the later statement
  wins. Under the default `none` this can never trigger, so pinning behaves exactly as it always has —
  and `--revocation-strict` is likewise not rescued by a pin, since the user explicitly asked for an
  indeterminate answer to be fatal.
- **`--insecure` still bypasses everything, but now says so.** It means "trust anything," so it keeps
  overriding revocation — but the diagnostics now state that revocation was **not enforced**, rather
  than leaving a reader to assume a clean check happened. `certapi send` prints a `note:` on stderr
  saying so, and it appears in `--debug`, the `--json` envelope, and the app's Diagnostics panel.
- **The outcome is reported whether or not checking ran.** Every response carries which mode was
  requested and what came back — checked-and-good, revoked, status unknown, or not checked — so a user
  can answer "was revocation actually verified?" without guessing. Surfaced in `--debug` (a
  `revocation …` term on both the transport line and the connection line), the `--json` envelope (new
  `revocationMode` and `revocationStatus` keys), and the app's Diagnostics panel (a new **Revocation**
  line in the SERVER CERTIFICATE block, always present).
- **The setting applies wherever server certificates are validated, consistently** — the `send` path,
  `certapi serve`'s gateway, and the `grpc` path all now go through one shared decision table, the same
  way v1.63.0 unified the three hand-rolled copies of the proxy switch. A revocation setting honored on
  `send` but ignored on `serve` would be exactly the inconsistency that release fixed.
- **A REVOCATION row on the request editor's Transport tab** adds a three-way mode combo box plus a
  "Fail when the status can't be determined" checkbox — saved with the request and round-tripped
  through workspaces like the other transport settings. The in-app Help window documents it.

## [1.63.0] - 2026-07-27

### Added
- **A new `--noproxy <list>` flag lists hosts to reach directly instead of through the proxy**,
  using the entry forms the widely-understood `NO_PROXY` environment-variable conventions already
  establish, so existing knowledge transfers: a bare hostname (`internal.corp`) matches that host
  and its subdomains but not a look-alike (`notinternal.corp`); a leading-dot or wildcard suffix
  (`.corp`, `*.corp`) matches the domain and its subdomains and not a domain that merely contains it
  (`internal.corp.evil.com`); an IP address literal (`10.1.2.3`, `::1`) is matched as an address,
  never as a suffix; a Classless Inter-Domain Routing (CIDR) range (`10.0.0.0/8`, `fd00::/8`) is
  accepted, but one written with host bits set (`10.0.0.5/8`) is refused rather than quietly masked;
  `*` alone bypasses everything; matching is case-insensitive; and an optional `:port`
  (`internal.corp:8443`, `[::1]:8443`, `*:8080`) must also match when present. An entry that cannot
  be understood is refused with a message naming it (exit 2) rather than silently dropped, because a
  dropped entry would leave internal traffic leaking through the proxy while the user believed it
  was bypassed. It is shared by `send`, `run`, `fuzz`, `bench`, and `serve` (they share one
  transport-flag parser), and is also accepted by `grpc`.
- **The bypass list narrows an existing proxy rather than replacing it** — with the system proxy it
  narrows the machine's proxy (including Web Proxy Auto-Discovery (WPAD) and a proxy
  auto-configuration (PAC) script), and with `--proxy` it narrows the named proxy instead. Combining
  `--noproxy` with `--no-proxy` is a usage error (exit 2): there is no proxy left for `--noproxy` to
  narrow, so the combination is refused rather than one of the two flags being silently ignored.
- **`NO_PROXY` (falling back to `no_proxy`) is honored when `--noproxy` is not given**, because that
  is what the rest of the ecosystem does and a corporate machine often already sets it. Precedence
  when more than one source could apply: an explicit `--noproxy` wins, then a saved request's own
  bypass list, then `NO_PROXY`. The environment is not consulted at all when `--no-proxy` is given,
  since the user named no bypass list in that case.
- **A request that went direct because a bypass rule matched is now distinguishable from one that
  never had a proxy at all.** `--debug` prints `proxy no (bypassed by '<rule>')`, and the app's
  Diagnostics panel gains a `Bypassed by` line naming the rule. Going direct also restores the TLS
  diagnostics a proxy hides — version, cipher, and “client certificate presented” — so a bypassed
  host reports them where a tunnelled one cannot.
- **The bypass applies everywhere the proxy applies**: `send`, `run`, `fuzz`, `bench`, `mcp`, the
  app, `certapi serve`, and `certapi grpc` — all three of the places that configure an HTTP
  handler's proxy now share one implementation, so the bypass cannot apply on one path and not
  another.
- **A BYPASS box on the request editor's Transport tab** lets the app set the same per-host list —
  saved with the request and round-tripped through workspaces like the other transport settings.

## [1.62.0] - 2026-07-27

### Added
- **Secrets in the workspace file are now encrypted for the Windows user who saved them, instead of
  sitting in plain text.** A captured bearer token, a browser-captured session cookie, the auth
  secret saved on an open tab, a history entry, or a saved collection request (the Basic-auth
  password or bearer token), and an environment variable value marked **secret** are each encrypted
  in place — as the string `enc:v1:<base64>` in the same JSON property they always occupied. Keys,
  names, URLs, headers, and bodies are left exactly as they were, on purpose: the file stays
  diffable and readable for everything that isn't a credential.
- **Encryption is per current Windows user, through the Windows Data Protection API (DPAPI)**,
  called directly against `crypt32.dll` rather than through a package, so `ApiTester.Core` still
  carries zero NuGet references. The call is always made with prompting forbidden, so a headless
  `certapi` run can never hang waiting for a dialog that will never appear, and scope is always the
  user, never the machine.
- **A new `Secret` flag on an environment variable** marks a value for encryption; tick **secret**
  on any variable in the Environments window to opt it in. A captured value gets the flag
  automatically, because capturing a value into an environment is exactly the path that lands a
  token there in the first place.
- **The first time an older workspace is rewritten in the new format, the previous file is copied
  beside itself first**, as `state.json.<yyyyMMdd-HHmmss>.bak` — so upgrading a workspace can't cost
  you the plain-text copy you had before. The app says so in its status line, both before the
  upgrade (while the file still stores secrets in the clear) and again once the rewrite has
  happened, naming the backup it kept.
- **A secret that cannot be decrypted degrades instead of crashing anything.** Because protection is
  scoped to one Windows user, a workspace file carried to a different user or a different machine
  cannot have its secrets read back. Each one is treated as absent — a captured token or cookie is
  dropped, an auth secret or secret variable is left empty — a warning names the field, and every
  other part of the workspace still loads: requests, collections, chains, history, and environments
  are all unaffected. `certapi`'s exit codes are unchanged by this: it's a warning, not a failure, so
  the run still exits 0; only a workspace that cannot be read at all is still a data error (exit 3).

### Changed
- **`certapi export workspace` now strips secrets by default**, the same way HTTP Archive (HAR)
  export already redacts them, because an exported workspace is a file people end up emailing to
  each other. Captured tokens and cookies are removed, saved auth secrets are cleared, and a secret
  environment variable keeps its key and its flag but loses its value — the exported workspace still
  opens and works, just without the credentials. Pass `--include-secrets` to keep them; they are
  still written encrypted for the current Windows user, so even then there is no way to write a
  secret to disk in the clear. The desktop app's **Export workspace…** always writes secrets through
  that same encrypting path — the strip-by-default behavior is `certapi export workspace`'s alone.
- **The on-disk workspace format changed: schema version 2.** An older file loads exactly as before
  and is upgraded — encrypted, backed up first as described above — on its next save; nothing has to
  be done by hand. The one visible consequence: a workspace file copied to another Windows user or
  another machine now loses its secrets on that load (and only its secrets — everything else in it
  is intact), because encryption that traveled with the file would not really be protecting anything.

## [1.61.1] - 2026-07-27

### Fixed
- **`certapi serve` no longer accepts a header rule with an empty name and then silently drops
  it.** `--request-header " : v"` used to start the gateway and log `listening` while the name
  parsed to the empty string: nothing refused it, and at forward time the HTTP stack discarded the
  nameless header, so the upstream never saw it and the operator had no way to know the rule had
  not applied. An empty or whitespace-only name is now a usage error (exit 2) on all four flags —
  `--request-header`, `--remove-request-header`, `--response-header`, `--remove-response-header` —
  naming the flag and the shape it expected. A name carrying a character that is not legal in an
  HTTP field name, such as a space or an embedded colon, is refused the same way and for the same
  reason: the header could never match, so the rule would be dropped rather than applied. This is
  the rule the previous release already applied to the framing headers and `Host` — a rule that is
  accepted is a rule that takes effect.
- **A future edit can no longer make the gateway's two header sets disagree in silence.** The
  hop-by-hop names the gateway never relays are stripped *after* the header rules have been
  applied, so a name added to that list but not to the list of headers a user may not manage would
  have become a rule `serve` accepts on the command line and then throws away — the defect above,
  reintroduced by an edit nobody would connect to it. The two sets stay separate on purpose,
  because they answer different questions, but the hop-by-hop names are now exposed read-only and
  a test pins every one of them as a name the header rules refuse, failing with a message that
  explains the trap rather than inviting someone to silence it.

## [1.61.0] - 2026-07-27

### Added
- **`certapi serve --browser`'s `--cors` now answers Chrome's Private Network Access (PNA)
  preflight**, closing a failure that presented as "the gateway just doesn't work" with no visible
  cause: a page on a public origin calling a private or loopback address gets a further preflight
  carrying `Access-Control-Request-Private-Network: true`, and Chrome blocks the request before any
  gateway logic runs unless the response answers `Access-Control-Allow-Private-Network: true`. Since
  `certapi serve --browser` binds `127.0.0.1` specifically so a web page can call it, this was the
  gateway's headline use case failing silently in the most common browser.
- **The PNA header is emitted only when three things hold together**: Cross-Origin Resource Sharing
  (CORS) handling is on, the preflight actually carried the PNA request header, and the request's
  `Origin` passes the existing allowlist check (`--cors <origins>`, or echo mode when no list was
  given) — never unconditionally, and never for an origin the existing policy would refuse. The
  allowlist stays the one security boundary for both concerns; an origin outside an explicit
  allowlist still gets a bare 403 with no headers at all. Letting a public origin reach a loopback
  service at all is a real exposure regardless of PNA, which is why naming the origins you develop
  from with `--cors <origins>` is the safer form than leaving it echoing whoever asks.
- **New `--cors-max-age <seconds>`** replaces a hardcoded 600-second `Access-Control-Max-Age`; 600
  is still the default, so nothing changes for an existing `--cors` user. `0` is legal — it tells the
  browser not to cache the preflight answer at all — and a non-numeric or negative value, or the flag
  given without `--cors`/`--browser`, is a usage error (exit 2).
- **Four new repeatable flags manipulate headers on forwarded traffic**: `--request-header
  "Name: value"` and `--response-header "Name: value"` replace a header if one was already sent and
  add it otherwise; `--remove-request-header <name>` and `--remove-response-header <name>` strip one.
  Naming the same header to both a set flag and a remove flag on the same side removes it — removal
  wins over setting.
- **The rules work with or without `--browser`**, because a header rule is not a browser concern:
  they live in their own pure `ApiTester.Core` type, `HeaderRules`, applied on the forwarding path
  regardless of browser mode. On the response side they apply after `--browser`'s own rewrites (CORS,
  cookies, `Location`), so a header configured explicitly here wins over one the gateway injected —
  someone overriding `Access-Control-Allow-Origin` on purpose gets their value.
- **`Connection`, `Keep-Alive`, `Transfer-Encoding`, `Content-Length`, `TE`, `Trailer`, `Upgrade`,
  `Proxy-Authenticate`, `Proxy-Authorization`, and `Host` are refused with a usage error naming the
  header and why**, rather than silently ignored: the first nine frame the HTTP message and the HTTP
  stack manages them; `Host` is set by the gateway's own HTTP client from the upstream URI, so a rule
  for it would only ever half-apply.
- **The default relay stays byte-faithful, pinned by a characterization test**: with none of the new
  flags the gateway forwards exactly as it did before. The header rules act on forwarded HTTP traffic
  only — never on a CORS/PNA preflight the gateway answers itself, its own 404/400/502 error pages,
  or a relayed WebSocket upgrade.

## [1.60.0] - 2026-07-27

### Added
- **`certapi grpc call` now handles all four gRPC method kinds — unary, server-streaming,
  client-streaming, and bidirectional** — closing the one hole left after `--protoset` shipped in
  1.58.0. Which of the four a method is comes from the service's own definition, discovered from its
  descriptor (reflection-fetched or supplied with `--protoset`), never declared by the user with a
  flag: a flag for it would just move the tool's own bug — guessing wrong — onto the user instead of
  fixing it.
- **Multi-message input mirrors `certapi ws`, which had already solved this problem**: `-d`/`--data`
  is now repeatable, and for a client-streaming or bidirectional method each `-d` value, then a
  `--data-file` message if given, then each line read from standard input (one JSON object per line,
  a whitespace-only line skipped so a trailing newline in a pipe never becomes an empty message) is
  sent as one message, in that order. Standard input is consulted only for those two kinds — a unary
  or server-streaming call never reads it, so a single `-d` against a unary method behaves exactly as
  it did before, and piping something into one can neither hang the call nor change its request.
- **Two new rules at the command line make the four-kind dispatch honest rather than silently
  wrong.** Supplying several `-d` values to a method that takes a single request message (unary or
  server-streaming) is now a usage error — exit 2, naming the method and its actual kind — rather
  than silently sending only the first. Supplying no messages at all to a client-streaming or
  bidirectional method is legal: it sends an empty stream, not an error.
- **A bidirectional call sends and receives concurrently — sending never blocks receiving.**
  Responses print as they arrive, one compact JSON object per line, exactly like a server-streaming
  call; the call ends when the server completes, `--max-messages` is reached (exit 0, not a
  failure), or Ctrl+C. It is not an interactive read-eval loop. The interleaving is proved by an
  assertion on the order of observed events — sent m0, received m0, sent m1, received m1 — rather
  than by a clock, alongside failing variants of the two new kinds added to the test fixture.
- **A non-OK gRPC status reaches exit code 1 on every one of the four kinds.** Under the hood: unary
  and client-streaming return the status as data; server-streaming throws after yielding whatever
  arrived; bidirectional returns the status as data after every message that did arrive has already
  been printed. Exit codes are unchanged otherwise — 2 for a bad command line, 3 for a data problem,
  never a stack trace.
- **`--protoset` drives all four kinds identically to server reflection**, pinned by tests that call
  a client-streaming and a bidirectional method against a server with no reflection service at all —
  and the well-known Protobuf types keep their canonical JSON rendering through any of the new
  streaming kinds (a `Timestamp` is still `"2023-11-14T22:13:20Z"`, never
  `{"seconds":...,"nanos":...}`), whether the descriptors came from reflection or from `--protoset`.
- **The one remaining true limit is unchanged**: `certapi serve` does not proxy gRPC, because
  `HttpListener` (what the gateway is built on) is HTTP/1.1-only — `certapi grpc` reaches the service
  directly with your certificate instead of going through the gateway. `--protoset` still only helps
  if you already have, or can produce, the descriptor set yourself — certapi does not compile
  `.proto` sources.

## [1.59.0] - 2026-07-26

### Added
- **Chains now run in the app, through a "▶ Run chain" button in the CHAINS sidebar**, closing a gap
  that had been there since chains first shipped: you built the thing in the window, then
  switched to a terminal to use it. A characterization suite was written first, not after —
  `tests/ApiTester.Tests/Cli/ChainCharacterizationTests.cs`, 25 tests pinning `certapi run --chain`'s
  observable behavior (the per-step PASS/FAIL line shape, the SKIP line, the footer, the verbatim
  stop-on-failure message on stderr, every exit code — 0 all passed, 1 any step failed, 3 for an
  unknown chain listing the ones that exist, 3 for an empty chain, 3 for a step naming a deleted
  request before anything is sent — the exact property set of the `--json` envelope, known-good
  recording per step, captures landing in the chain's environment, and stop-on-failure in both
  directions) before a single line of the runner moved. That file was left unedited through the whole
  refactor that followed and is still green today — it is the evidence, not an assertion, that the
  command line did not change underneath this release.
- **Chain execution was extracted out of the command line into `ApiTester.Core`**, because the
  alternative — copying the send / capture / rebuild-variables path into the app so it could have its
  own "run" button — was rejected outright: two copies of that logic drift the moment either one is
  touched, and a chain that passes in one front end and fails in the other is exactly the defect a
  shared engine exists to rule out. The new public Core surface is `RequestRunner.RunAsync` for the
  per-request path (resolve variables, attach auth, find the certificate, apply transport, send,
  capture tokens, record known-good, evaluate assertions, apply capture rules, rebuild variables),
  `RequestRunContext` and `RunVariables` for the run-wide choices and the front end's own seams,
  `ChainRunner` (`Find` / `Resolve` / `PrepareCaptureEnvironment` / `RunAsync`) for the chain itself,
  `AssertionEvaluator.RequestPassed` as the single definition of "this request passed", and
  `RedirectReport.Lines` for the shared redirect-hop text. The runner reports progress through
  `IProgress<ChainRunProgress>` and honors a `CancellationToken` — it has no WPF and no `Console`
  reference, so `ApiTester.Core` still carries zero NuGet package references, and `certapi run
  --chain` became a thin caller of it: `RunCommand.cs` lost 228 lines and gained 46, with byte-identical
  behavior proved by the characterization suite above.
- **The app's run window shows a per-step verdict as the chain executes**, not just a final result:
  `ChainRunWindow` lists one row per step in run order, each turning PASS, FAIL, or SKIP with its
  status, time, and size as that step completes, so you can watch a five-step chain land instead of
  waiting on it blind. Selecting a row shows that step's actual response — pretty-printed with the
  same formatter and syntax highlighter the main response panel uses — alongside its notes and any
  failing assertions, so "what did step 3 actually get back" is a click, not a re-run with `--debug`.
  The run is asynchronous, so the window stays responsive while it works, and a Stop button (or
  closing the window) cancels a run in progress.
- **Captures and known-good behave in the app exactly as they do headless**, because both paths are
  now the same code: the chain's capture environment is created on first use and made active, a
  value captured by step one is visible to step two as a `{{variable}}`, a newly created environment
  is folded into the environment picker rather than silently vanishing, and known-good markers are
  recorded per step onto the saved requests the sidebar already holds. The run window never writes
  `state.json` itself — the app persists on close exactly as it always has, so nothing is lost or
  double-written by adding a second place that runs a chain.
- **One deliberate difference between the two front ends, stated here because a user will hit it and
  can't be expected to guess it:** when a chain names no capture environment, `certapi run --chain`
  resolves `{{variables}}` against nothing, while the app resolves them against whichever environment
  is selected in its own picker — because in the app that picker is the user's stated choice, and
  every other send in the window already honors it.

## [1.58.0] - 2026-07-26

### Added
- **`--protoset <file>` on both `certapi grpc list` and `certapi grpc call`**, so a service that does
  not implement server reflection — common in production, where it is often turned off deliberately —
  is no longer a hard wall. The file is a compiled `FileDescriptorSet`: the binary output of
  `protoc --descriptor_set_out=<file> --include_imports <proto>`. `--include_imports` is not optional
  — without it the set carries the root file but not the types it imports, including the well-known
  types — and the flag itself is named to match `grpcurl -protoset`, which consumes the identical
  interchange format, so the knowledge transfers directly. A descriptor set wins over server
  reflection whenever both are possible; the two are never merged, not even to fill in something the
  set happens to lack. Proved by test: against a reflection-enabled server — one that, by definition,
  advertises `grpc.reflection.v1alpha.ServerReflection` as one of its own services — a `--protoset`
  listing never includes that service, because the supplied set does not declare it. `certapi grpc
  list --protoset <file>` works entirely offline: the address argument is optional in that one
  combination, and one supplied alongside `--protoset` anyway is accepted and ignored rather than
  dialed. Proved by a test in which no listener is started anywhere in the process. The headline case
  is pinned directly: one in-process gRPC server started with reflection disabled — `certapi grpc
  call` against it fails with the reflection-unavailable error, and the identical call with
  `--protoset` succeeds. Every descriptor-set problem is exit 3 with a plain message, never a stack
  trace: a missing file, an unreadable file, a file that is not a parseable `FileDescriptorSet`,
  forgetting `--include_imports` (the message names the specific missing file and tells you to
  re-run `protoc` with the flag), passing the `.proto` source by mistake (detected and named: "looks
  like a .proto source file, not a compiled descriptor set", with the `protoc` command to compile
  it), and a `Service/Method` the set does not declare (naming the services the set does declare).
  The well-known Protocol Buffers (Protobuf) types — `Timestamp`, `Duration`, the wrapper types,
  `Struct`/`Value`/`ListValue`, `FieldMask`, `Empty`, and `Any` — render and are accepted in their
  canonical JSON forms identically through this path, because that handling keys off the descriptor's
  full type name, not off where the descriptor came from; a test round-trips a `Timestamp` and a
  `Duration` through `--protoset` against a reflection-disabled server to pin exactly that.

### Changed
- **The reflection-unavailable error was corrected, because this release made the old wording false.**
  It used to end "supplying a compiled descriptor set instead is not available in this version"; it
  now reads, verbatim: "The server does not implement gRPC server reflection
  (grpc.reflection.v1alpha.ServerReflection), so certapi grpc cannot learn the service's request and
  response message types by asking it. Supply a compiled descriptor set instead: --protoset <file>,
  produced by protoc --descriptor_set_out=<file> --include_imports <proto>."
- **The desktop application's Help window gRPC note was corrected to match**: it used to say "there's
  no way to supply a compiled descriptor set instead" for a server with reflection turned off; it now
  says that server can still be reached by supplying a compiled descriptor set with `--protoset`.
- **The documented gRPC limits were rewritten, not merely trimmed.** "Server reflection is required
  (there's no descriptor-set input in this version)" is no longer true and is gone from `README.md`,
  `docs/index.html`, and `wiki/21-CLI-Reference.md`; what remains stated as a limit is what is still
  actually true — client-streaming and bidirectional methods are still out of scope, `certapi serve`
  still does not proxy gRPC (`HttpListener` is HTTP/1.1-only), and `--protoset` still requires you to
  already have, or be able to produce, the descriptor set yourself — certapi does not compile `.proto`
  sources.

## [1.57.0] - 2026-07-26

### Changed
- **`ApiClient` now pools and reuses HTTP connections instead of opening a fresh one for every
  send.** It used to construct a brand-new `SocketsHttpHandler` and `HttpClient` inside every
  `SendAsync` call, so a 20-request suite performed 20 TLS (Transport Layer Security) handshakes
  and no connection was ever reused. That was never an oversight left for later — the handshake
  diagnostics (negotiated TLS protocol, cipher suite, whether the client certificate was presented,
  the server certificate and chain) were captured into closure variables created fresh for each
  call, which bound the handler carrying the connect callback to that one call; sharing a handler
  across calls would have meant one call's diagnostics silently overwriting another's. This release
  moves the capture from *per send* to *per connection*: a connect callback keyed by origin now
  runs once, when a connection is established, rather than once for every request that happens to
  use it, so the handler no longer has to be rebuilt to keep the diagnostics honest. `ApiClient` now
  owns a bounded (capacity 8) Least Recently Used (LRU) cache of handlers, keyed by everything baked
  into a handler — the client certificate (by SHA-256 hash, plus whether it carries a private key),
  proxy configuration, `IgnoreServerCertificateErrors`, the trust callback's identity (via
  `TrustPredicates`, which now memoizes one delegate instance per host — the reason repeated
  requests to the same host can be recognised as reusable at all), decompression, HTTP version,
  `--resolve` overrides, and Windows-auth credentials. Two requests share a connection only when
  every one of those matches exactly; the key is deliberately conservative, because a wrong answer
  here — reusing a connection across two different client certificates, say — would be a security
  defect, not a performance bug. A request never reuses a connection established with a different
  client certificate or a different trust policy. A request routed through a proxy still opens its
  own connection and is never pooled: the CONNECT tunnel's TLS is established by the handler itself,
  through a handler-wide callback that can't be attributed to the one connection it belongs to, so
  there is nothing safe to key a shared handler on for that path. Proved by test, not asserted: two
  equivalent sends to one origin through one `ApiClient` cause the server to complete exactly one
  TLS handshake while answering both requests; a `certapi run` suite of two requests against one
  host now opens one connection instead of two; a second request over a pooled connection still
  presents the client certificate (verified server-side); and two different client certificates, two
  different trust policies, two different sets of Windows-auth credentials, or two different
  decompression settings each open their own connection rather than share one.
- **What `ConnectionInfo` reports changed, on purpose, and it's user-visible.** With real pooling, a
  second request over an existing connection performs no handshake, so there is nothing fresh to
  report. `ConnectionInfo` now describes *the handshake that established the connection currently in
  use*, not a handshake that just happened for this particular request — a second send to an
  already-pooled origin shows the same negotiated protocol, cipher suite, and
  client-certificate-presented value as the first, because that is what is actually true of the
  connection carrying it, not because nothing was captured this time. This is more truthful than the
  old behavior, which only ever showed fresh handshake data because it forced a fresh handshake on
  every single request whether or not one was needed. Diagnostics are now a property of the
  connection rather than of the individual request; the app's Diagnostics tab and `certapi bench`'s
  own caveat are updated to say so, in `README.md`, `wiki/06-Certificates-and-mTLS.md`, and the
  in-app Help window.
- **Cookies moved off the handler to per-send handling**, so one caller's cookie jar can never leak
  into another caller's request by way of a handler now shared across sends.
- **`ApiClient` is now `IDisposable`.** The app disposes its instance when the main window closes,
  and `Bench` and `SelfTestRunner` dispose the ones they create — the handler cache a long-lived
  instance now holds is a real resource, not a stateless helper.
- **The bench caveat changed to match.** `certapi bench`'s old caveat — "each request opens its own
  connection, so these figures include connection setup" — is no longer true and is replaced
  everywhere it appeared (the CLI summary, the `--json` envelope, `certapi bench --help`,
  `Bench.RunAsync`'s remarks, the app's Help window, `wiki/21-CLI-Reference.md`, `README.md`, and
  `docs/index.html`): connections are pooled and reused, so only the first request to an origin pays
  the TCP connect and TLS handshake, `--warmup` exists to discard exactly that cost, and a request
  routed through a proxy still opens its own connection every time.

## [1.56.0] - 2026-07-26

### Added
- **`certapi grpc call` renders and accepts the well-known Protobuf types in their canonical
  JavaScript Object Notation (JSON) forms.** Google.Protobuf for C# has no `DynamicMessage`: a
  descriptor built at runtime from server-reflection bytes has no compiled .NET type behind it,
  so Google's own `JsonFormatter`/`JsonParser` cannot operate on it, which is why `certapi grpc`
  carries its own hand-rolled, descriptor-driven converter (`ProtoJsonWriter`/`ProtoJsonReader`
  in `ApiTester.Grpc`). Until now that converter treated every well-known type as an ordinary
  nested message; this release implements the canonical mapping from the Protocol Buffers
  (Protobuf) JSON specification (protobuf.dev, "ProtoJSON Format"), in both directions — a
  response renders in canonical form, and a request body supplied in canonical form encodes
  correctly onto the wire. `Timestamp` is an RFC 3339 string, always UTC `Z`, with 0, 3, 6, or 9
  fractional digits (`"2023-11-14T22:13:20.5Z"`), and accepts a numeric UTC offset on input and
  converts it; `Duration` is seconds with an `s` suffix (`"1.500s"`, `"-3s"`); the nine wrapper
  types (`DoubleValue`, `FloatValue`, `Int64Value`, `UInt64Value`, `Int32Value`, `UInt32Value`,
  `BoolValue`, `StringValue`, `BytesValue`) render as the bare underlying value —
  `Int64Value`/`UInt64Value` as a JSON string per the existing 64-bit-integer rule, `BytesValue`
  as base64 — and a wrapper holding its type's default still renders as that default (`0`, `""`,
  `false`), which is what distinguishes a present-but-default wrapper from an absent one;
  `Struct` is a plain JSON object, `Value` is any JSON value including `null`, and `ListValue` is
  a JSON array; `FieldMask` is comma-joined lowerCamelCase paths (`"user.displayName,photo"`),
  converted to and from the wire's snake_case; and `Empty` is `{}`. `Any` renders as an object
  with `"@type"` plus the payload's fields inlined, or the payload nested under `"value"` instead
  when it is itself a well-known type — and the expansion is best-effort: when the type URL
  resolves against the descriptors reflection fetched, the payload is expanded; when it doesn't,
  or its bytes don't decode, the field degrades to `{"@type":…,"value":"<base64>"}` rather than
  failing the call, so one unresolvable `Any` never sinks a whole response. Correctness is proved
  differentially rather than against hand-written expectations: the tests compare our writer's
  output against Google's own `JsonFormatter`, and our reader's encoding against `JsonParser`,
  over descriptors rebuilt at runtime from reflection bytes — the real production condition.
  Malformed input is a clean data error, not a crash: an unparseable timestamp, duration, or
  field mask in a request body exits 3 naming the offending field, for example `'all.fTimestamp':
  'not-a-time' is not a valid RFC 3339 timestamp (google.protobuf.Timestamp expects e.g.
  "2023-11-14T22:13:20Z").`

### Changed
- **This changes the shape of `certapi grpc call`'s output — a script parsing the old form will
  see something different.** A `google.protobuf.Timestamp` that rendered as
  `{"seconds":1700000000,"nanos":0}` now renders as `"2023-11-14T22:13:20Z"`; a `StringValue`
  that rendered as `{"value":"x"}` now renders as `"x"`; a `Duration` that rendered as
  `{"seconds":1,"nanos":500000000}` now renders as `"1.500s"`. The request side gains the same
  forms: a body may now supply these canonical shapes, and the old object forms are still
  accepted for backward compatibility — except for `Struct` and `Value`, where a plain JSON
  object is itself the canonical form, so `{"fStruct":{"fields":{...}}}` is now read as a
  `Struct` whose one field is literally named `"fields"`, not as the old object-wrapped shape.
  That exception isn't a shortcut taken here: it is exactly what Google's own `JsonParser` does
  for these two types, and it is worth stating plainly rather than leaving it to be discovered by
  surprise.

## [1.55.1] - 2026-07-26

### Fixed
- **Exporting a request escaped its `{{variable}}` tokens.** The collections export path and the
  app's **Copy as ▾** snippets (cURL, PowerShell, Python, C#) composed the URL through the same
  escaping query composer the wire path uses, so a saved parameter value of `{{tok}}` exported
  as `a=%7B%7Btok%7D%7D` — a token the active environment couldn't resolve arrived percent-escaped
  instead of literal, so a snippet copied for later use ran the wrong request the moment it was
  pasted and re-run. Exports now keep `{{…}}` sequences verbatim while escaping everything else
  exactly as before; a token the environment *can* resolve is still substituted first and its value
  escaped normally (resolve-then-escape, unchanged), and a value mixing a token with reserved
  characters, `{{tok}}&x=1`, exports as `{{tok}}%26x%3D1`, so the raw `&` can't split it into two
  parameters. This is the opposite-facing rule from the v1.54.0 fix in this changelog: there, an
  unresolved token had to resolve correctly before reaching the wire; here, a token that legitimately
  stays unresolved has to survive an export unescaped. The wire path — `EffectiveUrl`,
  `RequestUrl.Effective`, and the escaping `QueryString.Build`/`Compose` — is deliberately untouched,
  because a request actually being sent has no template to preserve, only a value to escape
  correctly. The emitted OpenAPI document was unaffected either way — it already percent-decodes the
  composed query before writing it — and that is now pinned by a test.
- **`certapi mock --http` was documented but not accepted.** `MockCommand.Help` has always documented
  `--http` ("Plain HTTP (default) — hit it with anything, no certificates"), but `MockCommand.Run`
  only consumed `--tls` and `--mtls`, so the leftover token reached the argument parser's
  unknown-option check and `certapi mock --http` failed with `Unknown option '--http'.` and exit code
  2 — following the tool's own documentation produced an error. `--http` is now consumed as an
  explicit selector for the default plain-HTTP mode, a no-op that resolves to the same mode as
  passing nothing, so a script can state the mode it wants instead of relying on the default by
  omission. The exclusivity check is now three-way: `--http`, `--tls`, and `--mtls` are mutually
  exclusive, and combining any two is a usage error (exit 2, `--http, --tls, and --mtls are mutually
  exclusive.`). Nothing else about the mock server changed.
- **Bench exit-code wording in the docs overstated its leniency.** `README.md` said `certapi bench`
  "exits 0 whatever the failure rate" and `docs/index.html` said it "exits 0 whatever the numbers
  say" — both omitted the one case it doesn't cover. The rule enforced by `BenchCommand.Run`,
  unchanged by this release, is: exit 0 whenever at least one request got a response, however bad —
  503s and 404s included — and exit 1 only when nothing answered at all. Both pages now state the
  exit-1 case explicitly. `wiki/21-CLI-Reference.md` and the in-app Help window (`HelpWindow.xaml.cs`)
  were checked against the same rule and were already correct, so neither was touched. The command's
  behavior did not change in this release — only the prose describing it did.

## [1.55.0] - 2026-07-26

### Added
- **gRPC calls, unary and server-streaming** — `certapi grpc` reaches a gRPC service (HTTP/2) that
  requires a client certificate, using the same Windows-store certificate handling as the rest of
  certapi, so this is the tool to reach for over `grpcurl` whenever the service sits behind mutual
  TLS. `certapi grpc list <address> --cert "CN=My Client"` discovers the services and methods a
  server advertises via server reflection (`grpc.reflection.v1alpha.ServerReflection`), printed
  indented under their service with `stream` marking a streaming request or response (`--json` for
  an array instead). `certapi grpc call <address> <Service/Method> -d '<json>'` invokes one —
  request bodies are supplied as JSON (`-d`/`--data`, default `{}`; or `--data-file <path>`),
  metadata as repeatable `-H "k: v"` headers, and the response prints back as indented JSON to
  stdout; a server-streaming method instead prints one compact JSON object per line as each message
  arrives, so it pipes straight into a line-oriented consumer, and `--max-messages <n>` stops it
  early (a clean exit 0, not a failure). A short service name resolves when it's unambiguous —
  `Echo/Unary` finds `certapi.test.Echo` — so you don't have to type the fully-qualified name every
  time. A host already pinned with `certapi trust add` is reached without `--insecure`, exactly as
  `certapi send` already allows, and a bearer token captured by an earlier `certapi send` to the
  same host is attached automatically as metadata (`--no-auto-token` opts out) — though `certapi
  grpc` never captures a *new* token itself. The proxy switches (`--proxy`/`--no-proxy`/
  `--proxy-user`) and `--insecure` apply to the channel; `--timeout <seconds>` defaults to 100.
  Exit codes follow the rest of certapi: 0 on success (including a stream stopped early by
  `--max-messages`), 1 when the gRPC status returned is not OK (`--json` carries `{status,
  statusName, detail}`), 2 on a bad command line (an address whose scheme isn't `http`/`https`, a
  malformed `Service/Method`, or a client-streaming/bidirectional method — out of scope, so asking
  for one is a usage error, not a data error), and 3 on a data problem (server reflection
  unavailable, or an unknown service/method/field, naming the offending one). A failure names its
  real cause the same way `certapi send` has since v1.50.0 — a refused or untrusted certificate
  reports `The remote certificate was rejected by the provided RemoteCertificateValidationCallback`,
  a closed port reports `No connection could be made because the target machine actively refused
  it` — rather than an unhelpful bare cancellation. **The honest limits.** Server reflection is
  required; a server that doesn't implement it can't be listed or called, and this version has no
  way to supply a compiled descriptor set instead. Client-streaming and bidirectional methods are
  out of scope for this version. `certapi serve` does not proxy gRPC — `HttpListener` is
  HTTP/1.1-only — so `certapi grpc` reaches the service directly with your certificate rather than
  going through the gateway. And the well-known Protocol Buffers (Protobuf) types
  (`google.protobuf.Timestamp`, `Duration`, `Struct`, `Any`, the wrapper types) render as ordinary
  messages rather than their special-cased JavaScript Object Notation (JSON) forms — a `Timestamp`
  shows as `{"seconds":"5","nanos":0}`, not an ISO 8601 string — and are supplied the same way on
  the way in. There is no window for this: it's a command-line concern, like `bench` and `serve`.

### Changed
- **The dependency posture, stated plainly.** This release takes `Grpc.Net.Client`, `Grpc.Reflection`,
  and `Google.Protobuf` — the one place the no-new-dependencies rule bends, because hand-rolling a
  Protocol Buffers (Protobuf) wire codec and a reflection client is a large, bug-prone surface for
  something two well-maintained packages already do correctly, and getting wire encoding subtly
  wrong in a *testing* tool would produce false results, which is the worst possible failure for
  this product. The containment is precise: the packages live in a new `src/ApiTester.Grpc` project
  referenced only by the command-line client; `ApiTester.Core` still has zero package references,
  and the desktop application is unchanged — a test (`GrpcContainmentTests`) now fails the build if
  either of those assemblies ever picks up a reference to `Grpc.*` or `Google.Protobuf`. The
  repository's "no external dependencies" claim is restated rather than quietly dropped: the
  application and `certapi` remain self-contained single-file executables with no *install*
  requirements — the packages are compiled in, exactly as the WebView2 loader already is, so there
  is still no installer, no admin rights, and no runtime to add. Measured, not guessed: the
  self-contained single-file `certapi.exe` grew from 36,732,361 to 37,242,477 bytes — **+510,116
  bytes (+0.49 MB)** — smaller than the spec's original ~5–8 MB estimate because
  `EnableCompressionInSingleFile` compresses the bundle; the added assemblies total about 1.0 MB
  (1,030,904 bytes) uncompressed. Building from source now restores these packages from NuGet in
  addition to the existing ones, which matters to anyone building offline or from an internal
  mirror.

## [1.54.0] - 2026-07-26

### Added
- **Response diffing** — the move from "did it respond" to "did it respond *the same*".
  `certapi send <url> --diff <baseline>` compares the response it just got against a baseline and
  prints what changed; the baseline is an HTTP Archive (HAR) file, a `.json` response file, or the
  literal `known-good` (the stored response of the saved request that matches this method and URL).
  A `.json` baseline may be either the envelope `certapi send --json` writes or a saved response
  snapshot, so recording one with `certapi send x --json > baseline.json` and comparing against it
  with `--diff baseline.json` works — a workflow the tool's own output could not feed would be a
  trap. `--diff-fail` turns any difference into exit 1, which is the continuous integration (CI)
  form; without it the diff is reported and the exit code is unaffected, because printing a
  difference and failing a build are different decisions. `--diff-ignore <path>` and `--diff-ignore-header <name>` are both
  repeatable, and a named header is *added to* the volatile defaults rather than replacing them —
  naming one noisy header says nothing about wanting `Date` and `Set-Cookie` compared from now on.
  The diff prints to stderr even under `--quiet` (the body still owns stdout), and `--json` gains a
  `diff` object. On `certapi run`, `--diff-har <file.har>` replays an archive and diffs every
  response against the one it recorded, which is what turns a captured session into a regression
  test: an entry passes only when its response is identical to the recorded one, status included,
  and any difference exits 1. There is deliberately no `--diff-fail` there, because a difference is
  always a failure in that mode. **The honest limits.** The body comparison picks its own mode: when
  both sides parse as JSON it is structural, naming each changed leaf path in the same `a.b[0].c`
  form capture rules use (added / removed / changed / type-changed, arrays by index); when either
  side is not JSON it falls back to a one-line text summary of lines and bytes on each side; and
  when either side is binary it reports size and equality only — it never pretends to diff a PDF.
  Seven headers that change on every response are ignored by default, or a real difference would
  drown in them: `Date`, `Set-Cookie`, `ETag`, `Age`, `X-Request-Id`, `X-Correlation-Id`, and
  `Server-Timing`. An ignore path may end a segment with `*`, so `data.token*` covers
  `data.tokenId`, and naming a container (`data`) suppresses everything beneath it. In the app, a
  **Diff** tab sits with the other response views and compares against the saved request's
  known-good response, or against an archive chosen with **Compare with HAR…** (**Clear** returns
  to the known-good baseline). Known-good baselines are recorded automatically on a successful
  (2xx) send by `certapi run` and by the app, capped at 1 MiB so the settings file does not become
  a blob store. A missing or unreadable baseline is a data error (exit 3), and `known-good` with no
  stored snapshot exits 3 naming the request that needs sending once.
- **Retry and backoff** — surviving a flaky internal endpoint in CI without wrapping every call in a
  shell loop. `--retry <n>` (0, the previous behavior, is still the default) retries a failed
  request, `--retry-on <codes>` picks the statuses that earn one (default `429,502,503,504`),
  `--retry-delay <ms>` sets the first wait (default 500), and `--no-retry-transport` switches off
  retrying a request that never reached the server at all. The delay doubles on each further
  attempt with ±10% jitter — jitter so a fleet of clients that all failed at the same moment does
  not come back in one synchronized wave — capped at 30 seconds, and a `Retry-After` header (delta
  seconds or an HTTP-date) overrides the computed wait, because a server that says when to come
  back knows better than any guess. Cancellation is honored during the wait, so Ctrl+C returns
  immediately instead of after the delay. The stderr metadata line gains `N attempts` when more
  than one was needed (and a failure reads `… (3 attempts)`: "it failed" and "it failed three
  times" are different facts), and the `--json` envelope gains `attempts` when it is above 1. The
  settings are additive on the transport options and mirrored on a saved request, so a request
  carries its own; on `run` a flag overrides only what it names. The app grows a **Retries** group
  on the request editor's Transport tab — count, statuses, first delay, "Also retry POST and PATCH",
  and "Retry connection failures and timeouts". **The honest limits.** Only idempotent methods
  retry by default — GET, HEAD, OPTIONS, PUT, DELETE — because re-sending a POST nobody confirmed
  can charge a card twice; `--retry-unsafe` opts POST and PATCH in explicitly. Among transport
  failures, only the ones a second attempt could plausibly survive earn a retry: connection
  refused, connection reset, name resolution, timeouts, and proxy failures. A refused or untrusted
  client or server certificate is **never** retried — it would only fail slower — and neither is a
  redirect loop. A negative `--retry`, or a `--retry-on` code that is not a number between 100 and
  599, is a usage error (exit 2) rather than a silently dropped typo that would leave you believing
  you configured a retry you never got.
- **Request chains** — "log in, then call the API" as a first-class, saved, runnable thing instead
  of an implicit convention about the order of a collection. A chain is a name, an ordered list of
  steps (each naming a saved request, each with its own stop-on-failure, on by default), and an
  optional environment, all persisted additively on the workspace. `certapi run --chain <name>`
  runs it, reporting PASS / FAIL per step and exiting 1 if any step failed. A chain reuses the
  ordinary run path exactly — resolve variables, send, evaluate assertions, apply capture rules,
  rebuild variables — so a token captured by step 1 is available to step 2 as a `{{variable}}`, and
  known-good recording applies per step just as in a normal run; running the same way is the whole
  point of a chain. When a failing step has stop-on-failure set, the chain halts and the remaining
  steps are reported **SKIP** rather than silently vanishing, since a step that never ran is not a
  step that passed. Captures write into the environment the chain names, created on first use, and
  an explicit `--env` wins over it — a flag you typed is a more specific instruction than a stored
  default. Every step is resolved before anything is sent: an unknown chain exits 3 listing the
  chains that do exist, and a step whose saved request has been deleted exits 3 naming the step.
  `--chain` cannot be combined with `--all`, a positional, `--diff-har`, or `--data` (exit 2) — a
  chain names its own requests in its own order, and whether a data row would repeat the whole
  chain or each step within it is not defined. **The honest limit.** A **CHAINS** section joins
  HISTORY and COLLECTIONS in the app sidebar, where a chain is created, its steps picked in order,
  reordered or removed, its per-step stop-on-failure and environment set, and **Copy run command**
  puts the matching `certapi run --chain "<name>"` on the clipboard — but *running* a chain is a
  command-line concern this release. The app builds and saves them; `certapi run --chain` runs
  them. Chains travel with an exported workspace and are merged or replaced on import like
  everything else.
- **Latency and load bench** — `certapi bench <url|saved request>` answers "how fast is this
  endpoint, and does it stay up under concurrency" over the same client-certificate send path as
  everything else, so what it measures is what the rest of the tool actually does. It defaults to
  `-n 100 -c 10` and reports requests sent / succeeded / failed, elapsed, requests per second, the
  min / p50 / p90 / p99 / max latencies, and the status and error counts; `--json` emits the same as
  a machine-readable envelope for a job that tracks latency over time. `--duration <seconds>` runs
  for a wall-clock period instead of a fixed count, and `--warmup <seconds>` sends and discards
  first so the figures describe a warmed-up endpoint — warm-up requests are extra, so `-n 20` still
  measures twenty. Percentiles come from the full retained latency array rather than an
  approximation, a bench never writes state (no known-good markers, no captured tokens, no
  attached session token), and it exits 0 whenever it measured anything, whatever the statuses came
  back: it reports numbers rather than passing judgement, so an endpoint that answers 503 or 404
  every time has still been measured. Exit 1 is reserved for no request getting a response at all,
  where there is nothing to report but that the endpoint could not be reached — a CI job benching an
  endpoint whose normal answer is 401 should not be handed a failure for it. `-n` together with
  `--duration`, a concurrency of zero or less, or a concurrency greater than the count are each usage
  errors (exit 2). **The honest limits.**
  Every request opens its own connection, because the client builds a fresh handler per send in
  order to capture that request's own handshake diagnostics, so the reported latencies include the
  TCP connect and the TLS handshake. Read them as "how long one request to this endpoint takes,
  from cold", not "how fast a warm client can stream requests at it" — the command prints that note
  under every summary, carries it in the `--json` envelope, and says it in its help text rather
  than quietly letting the numbers flatter the endpoint. Retries are forced off during a bench even
  when the request or a `--retry` flag asks for them, because a retry turns a failure into a slow
  success and hides the very failure rate the bench exists to measure; `--bench-retries` measures it
  anyway. And there is deliberately **no** app user interface for the bench: it is a command-line
  concern, and adding value in the window would need a chart.

### Fixed
- **`{{variables}}` in query-parameter values never resolved.** A saved request whose parameter grid
  held `api_key={{token}}` sent the literal placeholder, percent-escaped, as
  `api_key=%7B%7Btoken%7D%7D` — the parameter values were escaped while the URL was being composed,
  and only then was the text searched for `{{…}}`, by which point the pattern no longer existed.
  Variables in the base URL, path, headers, body, and auth were unaffected. `--strict-vars` could not
  catch it either, for the same reason: nothing that looked like a variable was left to report.
  Values are now resolved *before* the query is composed, so the substituted value is what gets
  escaped — a token containing `&`, `=`, a space, or non-ASCII text is now encoded correctly rather
  than corrupting the query. Unresolved query tokens are reported like every other kind, so
  `--strict-vars` fails on them and the ordinary path lists them as unresolved.
  This mattered most to the request chains added in this release, whose whole purpose is to capture a
  token in one step and use it in the next: feeding that token as a query parameter silently sent the
  placeholder, and the endpoint answered 401 with nothing to explain why.
- **`certapi run --json` reported a URL it had not sent.** The envelope recomputed each request's URL
  from the saved model instead of carrying the one that went on the wire, so a request using a
  variable in its query was reported as `?api_key=%7B%7Btoken%7D%7D` while it had actually sent the
  resolved value. A machine-readable envelope that misreports what was sent is worse than a cosmetic
  problem — a CI log would record the wrong URL — so the sent URL is now carried through, and a test
  pins the report and the wire to each other so they cannot drift apart again.

## [1.53.0] - 2026-07-26

### Added
- **HAR → OpenAPI** — `certapi export openapi --from-har session.har -o api.json` turns a captured
  HTTP Archive (HAR) session into an OpenAPI 3.0 document, the payoff for mapping an undocumented
  internal API: `fuzz` finds the paths, a HAR capture records what a real client actually sent, and
  this turns the recording into a specification. Repeated calls to the same endpoint collapse into
  one operation — headers common to every instance are kept (varying ones dropped), the first
  non-empty request body becomes the body example, and query keys seen across instances become query
  parameters. Path templating is deliberately conservative — a wrong `{param}` is worse than a
  literal path — so a segment becomes `{id}` only when it is all digits, a Universally Unique
  Identifier (UUID), or a hexadecimal string 16 characters or longer, *and* it actually varies between
  calls; one that happens to carry the same value in every entry stays literal. Responses of 400 and
  above are skipped, and a header whose value is exactly `[redacted]` (as `--har`'s default redaction
  writes it) is never exported — the existing OpenAPI-export rule still applies too: auth becomes a
  security scheme only, never the secret value. `--host <h>` keeps only one host's entries, and
  `--no-template-ids` keeps identifier-looking segments literal. In the app, Import ▾ → **Export
  OpenAPI from HAR file…** does the same from an `.har` file picker.
- **Mock from HAR** — `certapi mock --har session.har` serves a captured session back as a fake
  backend instead of the built-in echo routes, so an application, a test suite, or a teammate's client
  can develop against a recorded API offline. Matching precedence is exact method + path + query
  first, then method + path, then `--no-match-status` (default 404) for anything that matches
  neither; repeated calls to one route replay in recorded order and then repeat the last one.
  Hop-by-hop and framing headers (`Transfer-Encoding`, `Connection`, `Content-Length`) are never
  replayed, and a recorded `Set-Cookie` replays exactly as captured — a redacted capture replays
  `[redacted]`, which is correct and visible rather than silently wrong. The built-in `/`,
  `/status/<code>`, `/sse`, `/token`, `/windows-auth`, and `/cookie-auth` routes are not served while
  replaying. In the app, the Mock server window's **From HAR…** button starts the mock in replay mode
  the same way.
- **`serve --tls`** — closes the limitation the 1.51.0 gateway shipped with. `--tls` serves the
  gateway itself over HTTPS on `127.0.0.1`, using a generated `CN=127.0.0.1` certificate (a Subject
  Alternative Name (SAN) covering `127.0.0.1` and `localhost`, cached under
  `%AppData%\CertApiTester\gateway-tls\` and reused across runs) bound to the port through the
  Windows HTTP Server API — the same mechanism `netsh http add sslcert` configures. Binding is
  machine state, so nothing happens silently: the first bind needs an elevated (Run as administrator)
  prompt, and without one `serve --tls` exits 2 printing the exact `netsh` command to run; a port
  already bound to someone else's certificate is left alone and reported by its thumbprint rather
  than clobbered. `--tls-trust` additionally installs the certificate into `CurrentUser\Root` so the
  browser accepts it silently — explicit, logged, and reversible with `--tls-untrust`. Without
  `--tls-trust` the browser just warns once, and the startup banner says which situation applies.
  With `--tls` on, the `--browser` cookie rewriter stops stripping `Secure` from `Set-Cookie`, stops
  downgrading `SameSite=None` to `Lax`, and emits no `__Host-`/`__Secure-` warning — the known
  limitation recorded in the 1.51.0 section below, that those cookies could never survive a plaintext
  `http://127.0.0.1` origin, is now closed.

## [1.52.0] - 2026-07-26

### Added
- **HTTP Archive (HAR) capture** — `--har <file>` on `certapi send`, `run`, and `fuzz` records every
  request the command performs as a well-formed HAR archive, written once at the end of the run —
  including each redirect hop as its own entry, so a chain that changed origin is visible in the
  file, not just on screen. Secret redaction is on by default: the *values* of `Authorization`,
  `Proxy-Authorization`, `Cookie`, and `Set-Cookie` are written as `[redacted]`, so a trace is safe
  to hand to a teammate or attach to a bug report; `--har-include-secrets` opts out when you need the
  real values. In the app, Import ▾ → "Export Network trace as HAR…" writes the current tab's
  Network trace to a `.har` file with the same redact-by-default choice.
- **HAR replay, through mutual TLS** — `certapi import har <file>` turns a captured archive into a
  collection alongside `import curl`/`import openapi`, and `certapi run <file.har>` detects a `.har`
  positional directly and replays its entries as an ordered suite. The point of replay is what a
  browser's own HAR export can never do: the request is resent with a client certificate attached
  (`--cert`/`--cert-file`), so a session captured in a browser can be re-proven over mutual TLS
  without hand-rebuilding it. A HAR run never writes live state — no known-good markers, no
  captured tokens. A malformed HAR file is a one-line data error (exit 3); a well-formed HAR with
  zero entries is also exit 3, since there is nothing to replay. In the app, Import ▾ → "HAR
  file…" does the same import.
- **Per-site server-certificate trust** — a narrower alternative to the blanket "ignore server cert
  errors" toggle: `certapi trust add <host> [--thumbprint <t> | --from-url <https-url>]` pins one
  specific server-certificate thumbprint to one host, `certapi trust list` shows the pins, and
  `certapi trust remove <host> [--thumbprint <t>]` un-pins one or all of them. `--from-url` connects
  once, captures the certificate the server actually presents, and pins that thumbprint without you
  having to find it by hand. `send` and `run` consult the store automatically and note on stderr
  when a pinned certificate is what let the request through. In the app, a
  `ServerCertificateUntrusted` response offers a "Trust & retry" action, and a Trusted-certificates
  manager (Import ▾ → "Trusted certificates…") lists and removes pins. The existing blanket
  ignore-errors switch is unchanged and still available for cases pinning doesn't fit.

## [1.51.0] - 2026-07-25

### Added
- **Several upstreams behind one gateway port** — `--upstream /api=https://api.internal` mounts a host
  at a path prefix and repeats as often as you need, so a single `certapi serve` can stand in for a
  whole backend: `GET /api/orders` reaches `https://api.internal/orders`, with the prefix stripped
  before the request is forwarded. The longest matching prefix wins, a path under no prefix is a 404
  that contacts nothing, and two upstreams mounted on the same prefix is a usage error rather than a
  silent last-one-wins. The positional `certapi serve <upstream>` form still works — it is the same
  thing written `/=<url>`.
- **A gateway a browser can call — `certapi serve --browser`** — until now the gateway was usable only
  from an application whose base URL you control, because a faithful relay hands a browser exactly the
  headers that make it refuse the response. `--browser` turns on the whole bundle below at once, and
  every part of it also works on its own. None of it is on by default: without these flags the
  gateway is the same byte-faithful relay it has always been, adding and rewriting nothing.
  - `--cors` answers Cross-Origin Resource Sharing (CORS) preflights at the gateway instead of
    forwarding them upstream, and adds the response headers a browser insists on before it will let a
    script read the reply. With no value it echoes the caller's own `Origin`; given a comma-separated
    list it allows only those origins and refuses the rest with 403. Every `Access-Control-*` header
    the upstream sent is stripped before the gateway adds its own, because two allow-origin values
    are a hard browser failure rather than something it warns about.
  - `--rewrite-cookies` re-emits each `Set-Cookie` without `Domain=` and without `Secure`, and turns
    `SameSite=None` into `Lax`, so the browser will actually store the cookie against the gateway.
    `HttpOnly`, `Path`, `Max-Age`, and `Expires` pass through untouched.
  - `--rewrite-location` points a 3xx `Location` aimed at the upstream back at the gateway, so the
    browser stays on the local origin. One aimed anywhere else is relayed exactly as written and
    logged as a warning: that hop leaves the gateway, and your client certificate with it.
  - `--allow-upgrade` relays WebSocket connections through to the upstream with your client
    certificate attached, passing `Sec-WebSocket-Protocol` on so subprotocol negotiation still works.
- **Known limitation of `--rewrite-cookies`** — a cookie named `__Host-…` or `__Secure-…` requires the
  `Secure` attribute by specification, and no browser accepts `Secure` on a plaintext
  `http://127.0.0.1` origin, so such a cookie cannot be made to work through the gateway however it is
  rewritten. It is still passed on to the browser and named in a warning rather than dropped behind
  your back. Serving the gateway over HTTPS — a future `serve --tls` — is the real fix, and it does
  not exist yet.
- **Transport control on the gateway** — `certapi serve` now takes the transport flags the other
  commands gained in 1.50.0. `--proxy` / `--proxy-user` / `--no-proxy` and `--resolve` change how the
  gateway reaches an upstream; the redirect, decompression, and HTTP-version flags are accepted but do
  not apply, because the gateway always hands back the 3xx and the exact bytes the upstream sent.

## [1.50.0] - 2026-07-25

### Added
- **Proxy control** — send through a proxy you name instead of whatever the machine happens to be
  configured to use: `--proxy http://proxy.corp:8080` on `send`, `run`, and `fuzz` (with
  `--proxy-user user:pass` when it authenticates), or `--no-proxy` to ignore the configured proxy
  entirely, including an automatically detected or script-configured one. In the app, a new
  **Transport** tab on the request editor sets the same per request, and the Diagnostics view now
  names the proxy that was actually used.
- **Visible redirects** — 3xx hops are followed by the client itself and reported, so you can see
  where a request really ended up: `--show-redirects` prints the chain, `--json` includes it, and the
  app lists each hop as a row in the Network trace. `--no-redirect` stops at the 3xx,
  `--max-redirs <n>` changes the limit (default 20), and exceeding it is a clear "too many redirects"
  error carrying the hops collected so far. Each hop flags the two things that matter when a client
  certificate is in play — the `Authorization` header being dropped on a cross-origin hop, and a
  downgrade from `https` to `http` — because a redirect to another host means your certificate is
  about to be presented somewhere you didn't choose.
- **Pin a hostname to an address** — `--resolve <host>:<port>:<ip>` (repeatable) dials the address you
  give while still sending the original hostname in Server Name Indication (SNI) and the `Host`
  header, so you can test one node behind a load balancer, or verify a Domain Name System (DNS)
  cutover before it happens. `certapi send --all-ips` does the sweep for you: one send per address the
  host resolves to, with a per-address table of status, elapsed time, and body length. Pinning needs a
  direct connection, so `--resolve` together with an active proxy is a usage error rather than a
  silent no-op.
- **HTTP version pinning** — `--http1.1` or `--http2` forces the Hypertext Transfer Protocol (HTTP)
  version instead of negotiating it, which settles "is it the protocol or the endpoint?" quickly.
  Also available per request in the app's Transport tab.
- **The real reason a connection failed** — a transport error now carries the underlying exception
  chain and socket error code instead of collapsing to a single line. That chain is where the
  SChannel status for a refused client certificate actually lives, and it was previously discarded.
  `--debug` prints it, `--json` gains a structured `error` object (kind, message, detail), and the
  app's Diagnostics panel renders it. Exit codes are unchanged.

### Changed
- **Compressed responses are decoded automatically** — the client now sends `Accept-Encoding` and
  decompresses the response, matching every other HTTP client. This is a behavior change: if you
  relied on receiving the raw compressed bytes — to relay them byte-for-byte, say — add
  `--no-decompress` to get the previous behavior back.
- **A proxied connection still reports no handshake detail** — driving the handshake by hand would
  break proxy tunnelling, so the Transport Layer Security (TLS) version, the cipher, and whether your
  client certificate was presented are all blank whenever a proxy is in play. That was already true;
  what's new is the way out — `--no-proxy` bypasses the proxy *and* restores the full connection
  diagnostics.

## [1.49.0] - 2026-07-18

### Added
- **Ad-hoc assertions on `certapi send`** — `--assert "<expr>"` (repeatable) checks the response and
  exits 1 if it fails, so a single `send` is a CI smoke test without a saved workspace. Expressions:
  `status == 200`, `status < 300`, `time < 500`, `header <name> contains <v>`, `body <jsonpath> exists`,
  `body-text matches <regex>`; operators `== != contains matches exists !exists < >`. Reuses the same
  evaluator behind the GUI Tests tab and `certapi run`.

## [1.48.0] - 2026-07-18

### Changed
- **Professional starter wordlist** — the built-in endpoint list for `certapi fuzz` and the Discover
  window is now a curated ~270-entry list organized by category — operational/health, version & build,
  metrics (including Spring Actuator), API roots & versioning, API docs & specs, authentication &
  identity, users/accounts, admin, access control, common business resources, search, files/media,
  configuration, jobs/events, logs/audit, debug/dev, commonly-exposed sensitive paths
  (`.env`, `.git/config`, backups, …), and framework-specific paths — up from ~47. Key POST-only
  endpoints (login, token, register, graphql, …) are method-pinned. It's still a fast first pass; bring
  your own larger list with `-w <file>` for a thorough sweep.

## [1.47.2] - 2026-07-18

### Fixed
- **Maximize button glyph** — the title-bar maximize/restore button went blank after the window was
  first maximized or restored (its glyph was cleared on the window-state change). It now shows the
  correct maximize and restore icons.

## [1.47.1] - 2026-07-18

### Fixed
- **Session capture — address scheme** — a URL typed into the capture browser without a scheme is no
  longer forced to `https://`. Loopback/`localhost` hosts default to `http://`, so a local mock or dev
  server is reachable; other hosts still default to `https://`.
- **Session capture — visible errors** — a failed resource fetch in the capture browser now shows the
  error in the panel instead of leaving a blank page, and the window only auto-navigates to a genuine
  absolute URL.

### Changed
- **Mock route listing** — the in-app Help now lists the `/cookie-auth` route alongside the others
  (the README, Pages site, and handbook were already updated).

## [1.47.0] - 2026-07-18

### Added
- **Session capture** — a *Capture session…* button (next to *Mock server…*) opens a browser you can
  log in through; it presents your client certificate on every request, captures the resulting session
  **cookies** (including HttpOnly) and any **bearer token**, and scopes them per website. Captured
  sessions attach automatically to later requests — in the app and headless via `certapi send` /
  `certapi run`. Your password is typed into the site's own form and is never seen or stored. The
  finish step can also save the API calls observed during login as a ready-to-run collection.
- **Session chip controls** — the status-bar chip now shows captured cookies as well as tokens, with
  menu items to clear cookies for a site and to toggle *Automatically use captured cookies*.
- **Mock `/cookie-auth` route** — the local test server sets a session cookie and then reports the
  request as authenticated once the cookie comes back, so session capture can be exercised end to end.

## [1.46.1] - 2026-07-18

### Fixed
- **Theme toggle repaints the response** — switching themes now re-highlights whatever the Pretty view
  is showing. Previously the self-test detail (and anything else written outside a normal response)
  kept the old palette's colors — nearly unreadable pale-on-white after a switch to light.
- **Mock route list includes `/windows-auth`** — the route existed but was missing from the GUI mock
  console's routes line, the in-app Help, `certapi mock --help`, and the startup routes message.
- **"stopped" no longer shows in green** — the mock console's status line is muted while stopped and
  accent-green only while the server is live.

### Changed
- **Consistent window chrome** — every secondary window now uses the same title treatment (the accent
  `❯` glyph + bold title) and the same borderless caption close button. Previously the Mock server,
  Live stream, and OAuth windows had a small boxed close button, and the Environments, Discover, and
  pop-out windows were missing the brand glyph.

## [1.46.0] - 2026-07-18

### Added
- **Windows Integrated Authentication (Negotiate/NTLM)** — for internal sites that authenticate with
  your Windows identity. A new *Windows (integrated)* auth type uses your signed-in account for single
  sign-on by default, or explicit `DOMAIN\user` + password. Headless: `certapi send --windows-auth`
  (aliases `--ntlm` / `--negotiate`), or `--windows-user DOMAIN\user --windows-password …`. Saved
  requests carry it through `certapi run`. The handler negotiates Kerberos or NTLM automatically.
- **Mock `/windows-auth` route** — the local test server now emulates a Windows-auth-protected endpoint
  (challenges with `401 WWW-Authenticate: NTLM`, then accepts the handshake), so you can try your
  Windows-auth setup end to end against `certapi mock`.

## [1.45.0] - 2026-07-18

### Fixed
- **Assertion regex is bounded** — a `Matches` assertion runs a user-supplied pattern against the
  whole response body, so it now has a 2-second match timeout: a catastrophic-backtracking pattern
  fails the assertion instead of hanging `certapi run` or the GUI Tests tab.

### Changed
- **Releases include the full source** — each release now attaches `certapi-source-<tag>.zip`, a
  clean archive of the entire repository at that tag (all tracked files, no build output).

## [1.44.0] - 2026-07-18

### Added
- **Mock server in the app** — a *Mock server…* button (next to Run Self-Test) opens a console that
  starts and stops the local test server over plain HTTP, HTTPS, or mutual TLS, shows its base URL and
  routes, and logs each request as it arrives. For the TLS modes it generates the certificates and
  offers an *Open certs* shortcut; *Copy URL* drops the address straight into a request. Same server
  as `certapi mock` — now discoverable in the GUI.

## [1.43.0] - 2026-07-18

### Added
- **`certapi mock` — a standing local test server** to fire requests at (the persistent counterpart
  to `selftest`). It echoes each request back as JSON (method, path, query, headers, body, and, under
  mTLS, the client certificate you presented) and serves fixed routes: `/status/<code>`, `/sse`
  (a `text/event-stream`), `/token` (an OAuth 2.0 token), and a WebSocket echo on any path. Runs over
  plain HTTP (`--http`, default), HTTPS (`--tls`), or mutual TLS (`--mtls`, which requires and accepts
  any client certificate); `--tls`/`--mtls` write the generated server cert and a ready-to-use client
  `.pfx` to `--cert-dir`. So the app can be pointed at itself — `certapi send`, `sse`, `ws`, and
  `token` all work against it end to end.

## [1.42.0] - 2026-07-18

### Fixed
- **Stream console no longer leaks a socket per connection** — each WebSocket session is now disposed
  when it ends (and its cancellation source reused cleanly), so repeated connect/disconnect cycles
  don't accumulate `ClientWebSocket` handles.
- **`certapi token --save --workspace <file>`** now creates the workspace file when it doesn't exist
  yet, instead of warning and skipping the save.
- **`certapi ws --expect 0`** returns after sending instead of waiting for a reply that isn't coming.
- **OAuth token requests** report a clean "timed out" instead of surfacing a raw cancellation when the
  token endpoint is slow.

## [1.41.0] - 2026-07-18

### Added
- **OAuth 2.0 token acquisition** — fetch access tokens without leaving the app. A *Get OAuth 2.0
  token…* button on the Auth tab runs the client-credentials, password, and refresh-token grants
  directly, and the authorization-code grant interactively (opens your browser, catches the redirect
  on a loopback port, with PKCE). The token is stored for the API's host (so Auto auth attaches it)
  and dropped into the Bearer field. The token endpoint itself can require mTLS.
- **`certapi token`** — the same headless: `certapi token --token-url <url> --client-id … --client-secret …`
  for client-credentials (or `--grant password|refresh`), with `--save --for <api-url>` to store the
  token for later `certapi send` calls, `--client-auth basic`, `--scope`, `--param k=v`, and `--json`.

## [1.40.0] - 2026-07-18

### Fixed
- **Light theme now applies everywhere** — colours that were hardcoded for the dark palette and
  didn't follow a theme switch now do: the primary-button hover/pressed states, selected-row and
  secondary-button highlights, JSON/XML syntax highlighting (deeper, readable hues on white), the
  endpoint-discovery result colours, and the rendered-view error page. Toggling the theme also
  re-highlights the currently shown response.

### Changed
- **Stream console shows the live mode** — as you type the URL, the header indicates whether it will
  open a WebSocket (ws/wss) or stream Server-Sent Events (http/https).

## [1.39.0] - 2026-07-18

### Added
- **Live streaming (WebSocket & Server-Sent Events)** — a new *Stream* button on the request line
  opens a console that connects to a `ws://`/`wss://` endpoint (send messages, watch replies) or an
  `http(s)` `text/event-stream` endpoint (watch events arrive), using the selected client certificate
  and the insecure toggle. Two matching CLI commands: `certapi ws <url>` (send `--message`/stdin
  lines, print replies, `--expect <n>` for scripts) and `certapi sse <url>` (`--max-events`, `--json`
  ndjson output). Both honour `--cert`/`--cert-file`, `--insecure`, and custom `-H` headers.

## [1.38.0] - 2026-07-18

### Added
- **Light theme** — the Terminal Workbench palette now ships in light as well as dark. A sun/moon
  button in the title bar toggles between them; the choice is saved and restored on the next launch,
  and it applies live to the whole app (including the native window caption) without a restart.

## [1.37.0] - 2026-07-18

### Added
- **GraphQL** — `certapi send <url> --graphql "<query>" --gql-variables '{"id":1}'` posts a
  correctly-formed GraphQL request (JSON `{ query, variables }`, application/json, POST), with the
  query escaped and the variables validated.

## [1.36.0] - 2026-07-18

### Added
- **Find in response** — a search box above the response finds and selects the next match in the
  body (Enter for next, wrapping around), so you can locate a value in a large payload quickly.

## [1.35.0] - 2026-07-18

### Added
- **Session cookies** — the app now keeps a cookie jar for the session (like a browser), so a
  `Set-Cookie` in any response is sent back on later requests to that host; cookie-based logins
  carry across sends. Headless, add `--cookies` to `certapi run` to share a jar across a suite.

## [1.34.0] - 2026-07-18

### Added
- **Data-driven runs** — `certapi run <path> --data <file.csv|.json>` repeats the request(s) once
  per row of a dataset, each row's columns overriding `{{variables}}`. Results are labelled
  `[row N]`; combine with assertions to table-test an endpoint across many inputs in one command.

## [1.33.0] - 2026-07-18

### Added
- **Multipart body editor in the app** — the **Body** tab now has a **Form data (multipart)** mode:
  add fields, tick **File** to upload a file (with a file picker), and send. Multipart requests save
  into collections and run in suites like any other, so `certapi run` can exercise upload endpoints
  too. (The `certapi send -F` command line shipped in 1.31.0.)

## [1.32.0] - 2026-07-18

### Added
- **Copy as code** — the response toolbar's cURL button is now **Copy as ▾**: turn the current
  request into a snippet as cURL, PowerShell (`Invoke-RestMethod`), Python (`requests`), or C#
  (`HttpClient`), with `{{variables}}` resolved and headers and body included.

## [1.31.0] - 2026-07-18

### Added
- **File uploads (multipart/form-data)** — `certapi send -F "field=value" -F "file=@path"` posts a
  multipart form and uploads files (curl-style: `-F` is repeatable, implies POST, and
  `name=@path;type=<ct>` sets a part's content type; mutually exclusive with `-d`). Note: the CLI
  supports this today; a multipart editor in the app's Body tab is planned.

## [1.30.0] - 2026-07-18

### Added
- **Client certificate from a file** — use a certificate that isn't in the Windows store: load a
  `.pfx`/`.p12` (with an optional password) or a `.pem`/`.crt` (key in the same file or a separate
  one). In the app, **From file…** on the certificate row loads it for the session; headless, use
  `--cert-file` with `--cert-password` / `--key-file` on `send`, `fuzz`, `serve`, and `mcp`.

### Fixed
- The in-app Help was updated for the current UI: the request now has six tabs (Params, Headers,
  Body, Auth, Capture, Tests) and the command-line section documents `certapi fuzz`.

## [1.29.0] - 2026-07-18

### Added
- **Response assertions (tests)** — a **Tests** tab on any request lets you assert on the response:
  the **status**, **response time**, a **header**, a **JSON body path**, or the **body text**, with
  `==` / `!=` / contains / matches (regex) / exists / absent / `<` / `>`. `certapi run` now passes a
  request only when its assertions all pass — a request with no assertions still passes on any 2xx,
  so a collection becomes a real pass/fail test suite. Failed assertions are listed on stderr and in
  the `--json` output; the app shows a `✓ tests 3/3 passed` summary with the detail in Diagnostics.

## [1.28.1] - 2026-07-18

### Changed
- Clearer feedback while a request is in flight: the **Send** button now reads "Sending…", a slim
  indeterminate progress bar appears across the top of the response area, and the response views
  show "Waiting for response…" — so a previous response can't be mistaken for the new one.

## [1.28.0] - 2026-07-18

### Added
- **Built-in endpoint wordlist** — `certapi fuzz <base-url>` now works with no `-w`: it falls back
  to a built-in starter list of common endpoints (health, version, auth, admin, users, …), and the
  Discover window gains a **Use built-in list** button. Supply your own list with `-w` for a
  thorough sweep — the built-in list is only a quick look. The starter list also ships as
  `wordlists/common-api-endpoints.txt` and as a release asset.

### Fixed
- Endpoint discovery no longer drops a query string on a wordlist entry (e.g. `/search?q=1` used to
  be probed as `/search`).
- Saving discovered endpoints to a collection no longer reverts unsaved top-level collection changes
  made earlier in the same session.

## [1.27.0] - 2026-07-18

### Added
- **Endpoint discovery (fuzzing)** — point the tool at a website and a wordlist of candidate
  endpoints and it probes each one to show which exist. In the app, the new **Discover…** window
  streams colour-coded results (Found / Unauthorized / MethodNotAllowed / …), hides 404s and
  errors by default, opens any hit in a request tab on double-click, and can save all discoveries
  as a collection. Headless: `certapi fuzz <base-url> -w <wordlist>` with `--methods`,
  `--concurrency`, `--delay`, status `--match`/`--hide`/`--all`, `--json`, `-o`, `-w -` (stdin),
  and `--save-collection`. Captured auth tokens are attached automatically, so you can log in
  first and then discover authenticated endpoints. A starter wordlist ships in
  `wordlists/common-api-endpoints.txt`.

## [1.26.0] - 2026-07-17

### Added
- **Automatic bearer tokens** — a token returned by any response (`access_token`, `id_token`,
  `token`, `accessToken`, `jwt`, or an `X-Auth-Token`/`X-Access-Token` header) is captured with
  zero setup and scoped to the website it came from. Requests with the new **Auto** auth mode
  (the default) attach it automatically; explicit auth is never overridden, tokens never cross
  hosts, and expired tokens are never sent. Works in the app (with a status-bar token chip to
  inspect, clear, or disable), in `certapi send`/`run` (`--no-auto-token` to opt out), and in
  the MCP server (per-session store, so agent login flows chain naturally). Tokens persist in
  the workspace in plain text, like existing auth secrets.
- **Collection defaults** — a collection or folder can hold a default website and client
  certificate ("Set website & certificate…" on right-click, or auto-remembered from the first
  successful send). Endpoints opened from a collection fill their blanks from the nearest
  folder default or the active tab — no more re-picking the website and cert for every endpoint.
- **`--debug` and `--log-file <path>`** on every certapi command: resolved URLs, sent headers
  (Authorization masked), certificate lookup, TLS details, timings, and full stack traces on
  stderr and/or appended to a log file.
- **Examples in every help screen** — `certapi help <command>` now shows realistic, copy-paste
  command examples, including login-then-call token flows and CI patterns.

### Changed
- Requests saved with auth **None** by earlier versions are treated as **Auto** (that value
  used to mean "nothing configured"); the new explicit **None (never send auth)** is preserved.
  State files are stamped with a schema version so the migration runs exactly once.

## [1.25.0] - 2026-07-16

### Added
- **Capture & reuse auth tokens** — a request can now save a value from its response into an
  environment `{{variable}}`: a JSON body field (a dotted path like `data.access_token`) or a
  response header. Call an auth endpoint once and the token is stored (in the active environment,
  or a new **Captured** one); reuse it as `Authorization: Bearer {{token}}` on later requests with
  no copy-paste. Available in the app (a new **Capture** tab on each request) and headless
  (`certapi send --capture token=access_token`, and saved requests' rules are applied by
  `certapi run`).

### Changed
- The README now includes a task-oriented **Using it** guide covering sending requests,
  certificates, collections, environments, token capture, import/export, and the `certapi`
  command line, gateway, and MCP server.

## [1.24.0] - 2026-07-16

### Added
- **MCP server for AI agents** — `certapi mcp` speaks the Model Context Protocol (JSON-RPC over
  stdio) so an AI agent can use certapi as a tool: `send_request` (an mTLS call with the pinned
  certificate), `list_certificates`, `list_saved`, `run_saved`, and `self_test`. The operator pins
  one certificate with `--cert` and an allowed host set with `--allow` at launch — the agent never
  chooses a certificate, and every outbound URL is checked against the allowlist before it leaves
  the machine. Nothing is exposed on the network.

## [1.23.0] - 2026-07-16

### Added
- **Local mTLS gateway** — `certapi serve <upstream> --port <n> --cert <id>` runs a loopback
  reverse proxy: point any local application's base URL at `http://127.0.0.1:<port>` and every
  request is forwarded to the certificate-protected upstream with your Windows-store client
  certificate attached, then the response is relayed back unchanged. The application needs no
  mTLS code of its own — just a different base URL. Binds to loopback only; add `--token <value>`
  to require callers to present a shared secret. Stop with Ctrl+C.

## [1.22.1] - 2026-07-16

### Fixed
- `certapi send --timeout` now rejects non-numeric or non-positive values as a usage error
  instead of silently using the default.
- `certapi --var` rejects overrides with a blank key (e.g. `" =value"`).
- Ambiguous collection paths in `certapi run` now list the matching entries (marked folder or
  request) instead of only counting them, and a saved entry with no request reports a clear error.
- The `--json` envelope merges duplicate response headers that differ only in case.
- Help text: clarified that `--store LocalMachine` searches the machine store in addition to
  your user store.

### Internal
- Widened a short timeout in a network test that could flake under parallel test load;
  computing the state-file path no longer creates the settings directory as a side effect.

## [1.22.0] - 2026-07-16

### Added
- **Headless mode** — a new `certapi.exe` (separate download) drives the tester from the
  command line and scripts: `send` one-off requests with a client certificate from the
  Windows store, `run` saved requests and whole collections as pass/fail suites (recording
  their known-good markers — automatically for the live workspace, with `--record` for exported
  workspace files), `certs`, `selftest`, and `import`/`export` for cURL, OpenAPI, and workspaces.
  Response bodies go to stdout and diagnostics to stderr, with script-friendly exit codes
  (0 success · 1 failure · 2 usage · 3 data).

## [1.21.0] - 2026-07-16

### Added
- **Pop out the whole response panel** — the pop-out button now offers two choices: open just the
  selected view in a window (as before), or detach the **entire response panel — tabs and all —**
  into its own window. With the panel detached, the request editor gets the full main window and a
  slim bar offers “Bring it back”. The detached panel stays fully live (switch tabs, filter the
  Network trace, copy or save the body from there), and closing its window docks it back.

## [1.20.0] - 2026-07-16

### Added
- **Pop-out response views** — a pop-out button above the response opens the selected view
  (Pretty, Raw, Headers, Diagnostics, Rendered, or Network) in its own window, so you can keep —
  say — the live Network trace or a Rendered page visible beside the main window while you work.
  The popped-out view stays fully live, the tab shows a “Bring it back” shortcut meanwhile, and
  closing the window returns the view to its tab.

## [1.19.0] - 2026-07-16

### Added
- **Save / load workspaces** — “Export workspace…” in the Import ▾ menu writes everything to a
  single JSON file: open tabs, collections (including each saved request's known-good result),
  environments, saved websites, and history. “Import workspace…” loads a workspace file back and
  asks whether to **Merge** it into your current workspace or **Replace** it. Use it to move
  between machines, keep named snapshots of a project, or hand a teammate a ready-to-use setup.
  Workspace files include request auth values and history, so treat them as private.

## [1.18.0] - 2026-07-16

### Added
- **Export as OpenAPI** — a new button at the bottom of the collections sidebar writes the
  selected folder (or all collections when nothing is selected) as an **OpenAPI 3.0 JSON** file.
  Folders become tags, each saved request becomes an operation with its query parameters, headers,
  and body example, the most common website becomes the server, and a request's known-good note
  (when it was last checked and what it returned) becomes the operation description. The exported
  file re-imports cleanly — into this app or any OpenAPI-aware tool.
- Authentication is exported **as a security scheme only** — bearer tokens, usernames, and
  passwords are never written to the file, so exports are safe to share.
- Importing an OpenAPI file now also picks up each operation's `description`.

## [1.17.0] - 2026-07-16

### Added
- **Known-good endpoints** — every saved request in your collections now remembers its last
  result. Open a saved request and send it: a dot appears next to its name in the tree — **mint**
  when the send returned a 2xx (known good), **red** when it failed or returned an error status —
  and hovering shows when it was last checked and what it returned. Results persist between
  sessions, and are only recorded while the tab still targets the saved endpoint (same method and
  URL), so editing a request can't mislabel the entry it came from.

### Changed
- Tooltips throughout the app now use the dark theme instead of the light system default.

## [1.16.0] - 2026-07-16

### Changed
- **Network panel polish** — the Network tab now works like a proper browser network panel:
  - **Filter bar**: a text filter (matches URL, method, status, and content type), status-class
    filters (**All / 2xx / 3xx / 4xx / 5xx / ERR**), and a **cert only** toggle that shows just the
    calls made with your client certificate. The counter shows how many rows match and their
    combined size (e.g. “9 of 12 requests · 2.1 MB”).
  - **Details pane**: clicking a row opens a structured details pane — general facts (URL, status,
    type, size, time, start time, source, client certificate) and the request/response headers —
    with a **Copy** button and a drag handle to resize it. New rows scroll into view as they arrive.
  - **Right-click a row** to copy its URL or a matching `curl` command.

### Fixed
- Text typed into the Network filter box was invisible (clipped by the input's vertical padding).
- Opening a row's details no longer squeezes the request list to nothing at small window sizes.

## [1.15.0] - 2026-07-15

### Added
- **Network trace** — a **Network** response tab that logs every HTTP call, like a browser's
  network panel: the request you sent **and** every resource the Rendered view fetches (document,
  CSS, JS, images, XHR). Each row shows method, status, type, size, timing, and a marker when it
  was fetched with your client certificate; click a row for its request/response headers and cert
  detail. Clearable, and it keeps metadata only (no response bodies).

## [1.14.1] - 2026-07-15

### Fixed
- The new-tab **+** button now renders as a crisp, correctly-weighted plus (it was using a
  full-width character that some fonts don't have, so it looked off).

## [1.14.0] - 2026-07-15

### Added
- **In-app Help** — a **?** button in the title bar (and **F1**) opens a Help & Reference window
  covering every part of the app: getting started, requests & tabs, certificates & mTLS,
  collections & history, environments & variables, importing, the rendered website view, a full
  keyboard-shortcut reference, and an About panel (version, links, privacy, license). All content
  is built in, so it works with no web access.

## [1.13.1] - 2026-07-15

### Changed
- Documentation: added a screenshots gallery to the README and the documentation site, and
  clarified that the Rendered website view uses the Microsoft Edge WebView2 runtime included
  with Windows 11.

### Internal
- Added unit tests covering the request-model and collection mapping (cURL / OpenAPI import and
  the history round-trip). The application binary is unchanged from 1.13.0.

## [1.13.0] - 2026-07-15

### Added
- **Rendered website view** — a new **Rendered** tab in the response area opens the current
  request's URL as a web page. Every resource the page loads (the document, styles, scripts,
  images, and XHR) is fetched with your selected client certificate, so a certificate-protected
  internal site renders fully authenticated — not just the HTML. It renders on demand (nothing
  loads until you open the tab) and has its own address line and Reload button. Uses the Microsoft
  Edge WebView2 runtime that ships with Windows 11; if it isn't present, the tab explains that.

## [1.12.0] - 2026-07-15

### Added
- **Import from cURL** — paste a `curl` command (Import ▸ Paste cURL command) and it opens a new
  tab with the method, URL, query parameters, headers, body, and auth filled in. Understands
  `-X`, `-H`, `-d`/`--data`, `-u` (Basic), `-k` (insecure), an `Authorization: Bearer` header
  (mapped to the Bearer helper), quoting, and line continuations.
- **Import OpenAPI / Swagger** — import a JSON OpenAPI 3.x or Swagger 2.0 file
  (Import ▸ Import OpenAPI file) to generate a collection of requests, grouped into folders by
  tag, with the server/host used as each request's website.

## [1.11.3] - 2026-07-15

### Fixed
- The environment selector in the title bar is wider so “— no environment —” is no longer clipped.
- Gave the request area (Params / Headers / Body / Auth) more room by default so the Basic auth
  password field and additional parameter/header rows are no longer cut off; the Auth panel also
  scrolls if space is tight.

## [1.11.2] - 2026-07-15

### Fixed
- The Environments and name-prompt dialogs now render their dark themed frame all the way to the
  top edge, instead of showing a light OS-drawn strip above the window.

## [1.11.1] - 2026-07-15

### Fixed
- The Environments window's close button now shows the correct “✕” glyph instead of an empty box.
- Text in the name prompt (new environment, new folder, rename, save request) is no longer clipped.

## [1.11.0] - 2026-07-15

### Added
- **Collections** — save named requests into folders and reopen them in a tab. A
  HISTORY / COLLECTIONS switch in the sidebar, a tree with the current request's method badge,
  and buttons to save the current request, add a folder, rename, and delete. Double-click a
  saved request to open it in a new tab. Collections persist between sessions.
- **Environments & variables** — define `{{variable}}` values per environment (e.g. Dev,
  Staging, Prod) and switch between them from the **ENV** selector in the title bar. Variables
  are substituted in the URL, query parameters, headers, body, and auth **when you send**;
  stored requests keep the raw `{{tokens}}`. Any token with no value is reported in the status
  line so nothing is sent silently wrong. An Environments editor manages environments and their
  key/value variables.

## [1.10.0] - 2026-07-15

### Added
- **Request tabs** — keep several requests open at once, each with its own website, method,
  parameters, headers, body, auth, certificate, and response. New tab with the `＋` button or
  Ctrl+T; close with the tab's `✕`, middle-click, or Ctrl+W. Open tabs are remembered between
  sessions.
- **Query-parameter editor** — a new Params tab with an enable/key/value grid. Typing a `?query`
  in the URL box splits it into the grid; the grid is recombined into the URL when the request is
  sent. Values are percent-encoded correctly.

## [1.9.0] - 2026-07-14

### Changed
- New application icon — a clean, bold padlock — replacing the busier previous design so it stays
  crisp and professional at small (taskbar) sizes.
- Added spacing between the website field and the Forget button so they no longer crowd.

## [1.8.0] - 2026-07-14

### Added
- Faint placeholder / example text in the input fields (website, URL, certificate filter, header
  name/value, body, and auth) and guidance hints in the empty response tabs, to help first-time use.

## [1.7.0] - 2026-07-14

### Added
- An application icon — a terminal window with a lock badge, in the app's palette — used for the
  executable, taskbar, and Alt-Tab. Sizes below 32px use a simplified bold chevron-and-lock glyph
  so it stays crisp at 16px.

## [1.6.0] - 2026-07-14

### Added
- **Saved websites** — save a base URL and the URL box becomes just the path appended to it.

### Changed
- History entries now capture the *whole* request (website, certificate, ignore-cert toggle,
  timeout, headers, auth, body) **and the response** each one returned; clicking an entry fully
  replaces the current request and restores its stored response.
- History is labelled by path (with the host beneath) instead of the start of the URL.

## [1.5.0] - 2026-07-14

### Changed
- Documentation refresh: a comprehensive README and documentation site covering every feature,
  with an application screenshot, a quick-start walkthrough, endpoints to try, and a
  keyboard-shortcut reference.

## [1.4.0] - 2026-07-14

### Added
- **Request history** — a sidebar of recent requests (persisted); click one to reload it in full.
- **Connection diagnostics** — a Diagnostics tab and status-line summary showing the negotiated TLS
  version and cipher, whether the client certificate was actually presented, and the server
  certificate (subject, issuer, thumbprint, expiry, and chain).
- **Syntax highlighting** for JSON and XML in the Pretty response view.
- **Headers editor** as an enable/disable key-value grid.
- **Auth helpers** — Bearer-token and Basic auth that generate the `Authorization` header.
- **Request Content-Type selector** for the body.
- **Timeout field** and a **Cancel** button for in-flight requests.
- **Copy body** and **Copy as cURL** buttons; **Save** now suggests a file extension from the content type.
- **Certificate filter** box for quickly finding a certificate.
- **Keyboard shortcuts**: Ctrl+Enter / Enter to send, Ctrl+L focus URL, Ctrl+S save, Ctrl+H toggle
  history, F5 refresh certificates, Esc cancel.
- **Remembers** window size/position, the last certificate, the ignore-cert toggle, and the timeout.

## [1.3.0] - 2026-07-14

### Changed
- Replace the OS title bar with a custom in-app title bar that matches the theme, with its
  own minimize / maximize / close controls. The window still drags, snaps, resizes, and
  maximizes normally.

## [1.2.0] - 2026-07-14

### Added
- Follow the machine's configured proxy — including "Automatically detect settings" (WPAD)
  and a "Use automatic configuration script" (PAC) from Internet Options — authenticating to
  it with the signed-in user's Windows credentials when required.

### Changed
- Dark window title bar on Windows 11 so the OS caption matches the app theme.

## [1.1.0] - 2026-07-14

### Added
- A "— no certificate —" option (now the default) so the app works as a general API tester
  for endpoints that don't require mutual TLS, and can test the no-certificate path of ones
  that make a client certificate optional.

## [1.0.0] - 2026-07-14

Initial release.

### Added
- Pick a client certificate from the Windows certificate store (`CurrentUser\My`, optionally
  `LocalMachine\My`) with subject, issuer, thumbprint, and expiry; private keys are never exported.
- Mutual-TLS request engine over `SocketsHttpHandler` supporting GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS,
  custom headers, a request body, and a configurable timeout.
- Response viewer for unknown formats: pretty-prints JSON/XML, shows HTML/text, hex-dumps binary, and
  sniffs the body when the content type is missing or misleading. Pretty / Raw / Headers views.
- Distinct failure classification: certificate refused, server certificate untrusted, network, and timeout.
- Off-by-default "ignore server certificate errors" toggle for internal sites behind a private CA.
- Built-in *Run Self-Test* that stands up a local mutual-TLS server and proves the certificate path
  end to end with no real endpoint.
- Save any response (including binary) to a file.
- Self-contained single-file executable — no installer, no admin rights, no runtime dependency.

[Unreleased]: https://github.com/Real-Fruit-Snacks/certapi/compare/v4.2.0...HEAD
[4.2.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v4.1.0...v4.2.0
[4.1.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v4.0.1...v4.1.0
[4.0.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v4.0.0...v4.0.1
[4.0.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v3.3.2...v4.0.0
[3.3.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v3.3.1...v3.3.2
[3.3.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v3.3.0...v3.3.1
[3.3.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v2.1.3...v3.0.0
[2.1.3]: https://github.com/Real-Fruit-Snacks/certapi/compare/v2.1.2...v2.1.3
[2.1.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.104.0...v2.0.0
[1.104.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.103.1...v1.104.0
[1.103.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.103.0...v1.103.1
[1.103.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.102.0...v1.103.0
[1.102.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.101.0...v1.102.0
[1.101.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.100.2...v1.101.0
[1.100.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.100.1...v1.100.2
[1.100.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.100.0...v1.100.1
[1.100.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.99.0...v1.100.0
[1.99.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.98.0...v1.99.0
[1.98.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.97.0...v1.98.0
[1.97.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.96.3...v1.97.0
[1.96.3]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.96.2...v1.96.3
[1.96.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.96.1...v1.96.2
[1.96.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.96.0...v1.96.1
[1.96.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.95.0...v1.96.0
[1.95.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.94.0...v1.95.0
[1.94.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.93.0...v1.94.0
[1.93.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.92.3...v1.93.0
[1.92.3]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.92.2...v1.92.3
[1.92.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.92.1...v1.92.2
[1.92.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.92.0...v1.92.1
[1.92.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.91.2...v1.92.0
[1.91.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.91.1...v1.91.2
[1.91.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.91.0...v1.91.1
[1.91.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.90.2...v1.91.0
[1.90.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.90.1...v1.90.2
[1.90.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.90.0...v1.90.1
[1.90.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.89.0...v1.90.0
[1.89.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.88.0...v1.89.0
[1.88.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.87.0...v1.88.0
[1.87.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.86.0...v1.87.0
[1.86.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.85.1...v1.86.0
[1.85.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.85.0...v1.85.1
[1.85.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.84.0...v1.85.0
[1.84.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.83.0...v1.84.0
[1.83.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.82.0...v1.83.0
[1.82.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.81.0...v1.82.0
[1.81.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.80.0...v1.81.0
[1.80.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.79.0...v1.80.0
[1.79.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.78.0...v1.79.0
[1.78.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.77.0...v1.78.0
[1.77.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.76.0...v1.77.0
[1.76.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.75.0...v1.76.0
[1.75.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.74.0...v1.75.0
[1.74.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.73.0...v1.74.0
[1.73.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.72.0...v1.73.0
[1.72.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.71.0...v1.72.0
[1.71.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.70.0...v1.71.0
[1.70.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.69.0...v1.70.0
[1.69.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.68.0...v1.69.0
[1.68.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.67.0...v1.68.0
[1.67.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.66.1...v1.67.0
[1.66.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.66.0...v1.66.1
[1.66.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.65.0...v1.66.0
[1.65.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.64.0...v1.65.0
[1.64.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.63.0...v1.64.0
[1.63.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.62.0...v1.63.0
[1.62.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.61.1...v1.62.0
[1.61.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.61.0...v1.61.1
[1.61.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.60.0...v1.61.0
[1.60.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.59.0...v1.60.0
[1.59.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.58.0...v1.59.0
[1.58.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.57.0...v1.58.0
[1.57.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.56.0...v1.57.0
[1.56.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.55.1...v1.56.0
[1.55.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.55.0...v1.55.1
[1.55.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.54.0...v1.55.0
[1.54.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.53.0...v1.54.0
[1.53.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.52.0...v1.53.0
[1.52.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.51.0...v1.52.0
[1.51.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.50.0...v1.51.0
[1.50.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.49.0...v1.50.0
[1.49.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.48.0...v1.49.0
[1.48.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.47.2...v1.48.0
[1.47.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.47.1...v1.47.2
[1.47.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.47.0...v1.47.1
[1.47.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.46.1...v1.47.0
[1.46.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.46.0...v1.46.1
[1.46.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.45.0...v1.46.0
[1.45.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.44.0...v1.45.0
[1.44.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.43.0...v1.44.0
[1.43.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.42.0...v1.43.0
[1.42.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.41.0...v1.42.0
[1.41.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.40.0...v1.41.0
[1.40.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.39.0...v1.40.0
[1.39.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.38.0...v1.39.0
[1.38.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.37.0...v1.38.0
[1.37.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.36.0...v1.37.0
[1.36.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.35.0...v1.36.0
[1.35.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.34.0...v1.35.0
[1.34.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.33.0...v1.34.0
[1.33.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.32.0...v1.33.0
[1.32.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.31.0...v1.32.0
[1.31.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.30.0...v1.31.0
[1.30.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.29.0...v1.30.0
[1.29.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.28.1...v1.29.0
[1.28.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.28.0...v1.28.1
[1.28.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.27.0...v1.28.0
[1.27.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.26.0...v1.27.0
[1.26.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.25.0...v1.26.0
[1.25.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.24.0...v1.25.0
[1.24.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.23.0...v1.24.0
[1.23.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.22.1...v1.23.0
[1.22.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.22.0...v1.22.1
[1.22.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.21.0...v1.22.0
[1.21.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.20.0...v1.21.0
[1.20.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.19.0...v1.20.0
[1.19.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.18.0...v1.19.0
[1.18.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.14.1...v1.15.0
[1.14.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.13.1...v1.14.0
[1.13.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.13.0...v1.13.1
[1.13.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.11.3...v1.12.0
[1.11.3]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.11.2...v1.11.3
[1.11.2]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.11.1...v1.11.2
[1.11.1]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Real-Fruit-Snacks/certapi/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Real-Fruit-Snacks/certapi/releases/tag/v1.0.0
