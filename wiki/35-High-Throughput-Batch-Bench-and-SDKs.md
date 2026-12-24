# 35. High-Throughput Batch, Bench & SDKs

When moving from single diagnostic calls to high-volume automation, load testing, or code generation,
`certapi` eliminates per-process startup overhead with streaming `batch`, raw-socket pipelined/HTTP/2
`bench`, zero-allocation `mock --fast`, typed mTLS `export sdk`, schemaless `export proto`, and a
portable Linux `net10.0` CLI build.

## Streaming batch execution (`certapi batch`)

Spawning `certapi send` in a PowerShell `ForEach-Object` loop pays a fresh process start, certificate
store lookup, and TLS handshake on every item. `certapi batch` keeps **one warm process**, one
certificate handle, and a shared HTTP/1.1 + HTTP/2 connection pool across hundreds or thousands of
requests:

```powershell
# Stream a file of URLs or "METHOD URL" lines with 16 parallel workers and latency stats
certapi batch urls.txt -c 16 --cert "CN=My Client" --stats

# Pipe NDJSON request objects from stdin, emit NDJSON in original input order
Get-Content requests.ndjson | certapi batch - -c 32 --ndjson --ordered --cert "CN=My Client"

# Record every batch exchange into a redacted .certsnap cassette and stop on first failure
certapi batch urls.txt -c 8 --fail-fast --max-body 4096 --cassette batch.certsnap
```

Input lines accept plain URLs, `METHOD URL` pairs, or NDJSON objects (`{"id":"...","method":"POST","url":"...","headers":{...},"body":"..."}`). Blank lines and `#` comments are ignored. An object with a `body` and no `method` is a `POST`. By default `--max-body` is `0` (zero-allocation body drain).

A batch that stops early — `--fail-fast`, a malformed line, Ctrl+C — still reports every request it had sent, so the lines without a result are the ones that never went out. After Ctrl+C, a request that was waiting for its answer is reported as cancelled: the server may have handled it. `--cassette` keeps whole bodies whatever `--max-body` says, adds to a cassette that exists, and is written on an early stop too.

## Raw-socket pipelined & HTTP/2 load testing (`certapi bench` + `mock --fast`)

`certapi bench` computes exact latency percentiles (`min`, `p50`, `p90`, `p99`, `max`) in a fixed
`152 KB` `HdrHistogram` regardless of request count:

```powershell
# Standard pooled mTLS benchmark with SLO thresholds and offline HTML report
certapi bench https://api.corp/health --cert "CN=Load Client" -n 2000 -c 20 --warmup 2 `
  --threshold "p99 < 250ms" --threshold "error-rate <= 1%" --histogram --html-report bench.html

# Multiplexed HTTP/2 load over raw Socket/SslStream (16 concurrent streams per connection)
certapi bench https://api.corp/health --cert "CN=Load Client" --http2 --streams 16 -c 4 -n 10000

# Maximum-throughput HTTP/1.1 pipelined benchmark (16 requests per write batch)
certapi mock --port 8770 --fast
certapi bench http://127.0.0.1:8770/ok --pipeline 16 -c 16 --duration 5 --histogram
```

`mock --fast` serves a zero-allocation pipelined fast-path on `GET /ok` and `GET /ping` for testing
load-generator saturation without mock-server serialization bottlenecks.

## Generating typed mTLS SDKs (`certapi export sdk`)

Generate self-contained, strongly-typed mTLS client code in **C#**, **TypeScript**, or **Python**
from an OpenAPI 3.x / Swagger 2.0 JSON spec, HAR archive, or `.certsnap` cassette:

```powershell
# C# mTLS client from an OpenAPI spec
certapi export sdk csharp --from-openapi .\api.json -o ApiClient.cs

# TypeScript client from recorded browser traffic
certapi export sdk typescript --from-har .\capture.har -o client.ts

# Python mTLS client synthesized from a recorded .certsnap cassette
certapi export sdk python --from-cassette .\smoke.certsnap -o client.py
```

The client's default address is the one in the specification, with server variables filled in from their
defaults (Swagger 2.0: `host` and `basePath`). Path, query and header parameters, request bodies and
Swagger 2.0 form fields are arguments. What the client has no argument for (a cookie), or a
specification without a server address, is named in a warning.

## Schemaless `.proto` inference (`certapi export proto`)

When you have binary Protocol Buffers or gRPC wire traffic without the original `.proto` schema,
`certapi export proto` infers a clean, compilable `proto3` definition directly from a raw `.bin`
payload, HAR archive, or `.certsnap` cassette:

```powershell
certapi export proto --from-bin .\response.bin --package acme.v1 --message Order -o order.proto
certapi export proto --from-cassette .\grpc-session.certsnap --package acme.v1 -o inferred.proto
```

## Portable Linux & macOS headless CLI (`-p:CertapiPortable=true`)

While `certapi` was built first for the Windows certificate store, the full headless CLI engine —
every command except `browse`, including `batch`, `bench`, `doctor`, `audit`, `inspect`, `workspace`, `cassette`,
`diff-env`, `graphql`, `pki`, `twin` and `mcp` — builds and runs cleanly on Linux and macOS with `.pfx`/`.pem` client certificates:

```bash
dotnet build src/ApiTester.Cli/ApiTester.Cli.csproj -c Release -p:CertapiPortable=true -warnaserror
dotnet run --project src/ApiTester.Cli/ApiTester.Cli.csproj -c Release -p:CertapiPortable=true -- --version
```

The portable build omits only Windows-specific WebView2 `browse`. See [Building from Source](25-Building-from-Source.md) for the Windows build and the release script.

Back to [Table of Contents](00-Table-of-Contents.md).
