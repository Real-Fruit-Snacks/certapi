# 13. Data-Driven Runs

Run the same request(s) once per row of a dataset, injecting each row's values as `{{variables}}`.
Great for testing an endpoint across many inputs, or a login-then-browse flow per user.

## The idea

Point `certapi run` at a **CSV (comma-separated values) or JSON (JavaScript Object Notation)**
dataset with `--data`. For each row, the row's columns become
variables that fill `{{placeholders}}` in the request(s). One request × N rows = N sends, each
independently pass/fail.

## CSV datasets

The first line is the header (column names → variable names); each later line is a row:

```csv
id,name
1,Ada
2,Alan
```

```powershell
certapi run "api/Get user" --data .\users.csv
```

A request whose URL (Uniform Resource Locator) is `https://{{host}}/users/{{id}}` runs once per row
with `id` = 1, 2, … The run
output labels each iteration `[row 1]`, `[row 2]`, ….

The CSV parser is quote-aware, so values containing commas can be `"quoted, like this"`. A quote that is
never closed is an error that names its line, and nothing is sent.

## JSON datasets

A JSON array of objects, each object a row. Anything else in the array is an error:

```json
[
  { "id": 1, "name": "Ada" },
  { "id": 2, "name": "Alan" }
]
```

```powershell
certapi run "api/Create user" --data .\users.json
```

## Strict variables

Pair `--data` with `--strict-vars` so a request that references a column the dataset **doesn't**
supply fails cleanly instead of sending a literal `{{id}}`:

```powershell
certapi run --all --data .\users.csv --strict-vars
```

## Combining with assertions

Each row's send runs the request's [assertions](11-Testing-and-Assertions.md), so one request and a
dataset make a table-driven test. A row's values fill the assertions too, so each row can say what it
expects:

```csv
id,expected
1,200
999,404
```

With the assertion `status == {{expected}}` on the request, the first row passes on a 200 and the second
on a 404.

## Recording and CI

By default a live-state run records known-good results; a `--workspace` run doesn't unless you add
`--record`. For CI (continuous integration), run a workspace file read-only and emit JSON:

```powershell
certapi run --all --workspace .\suite.json --data .\cases.csv --no-record --strict-vars --json
```

Exit **1** if any row of any request fails.

See the [CLI Reference](21-CLI-Reference.md#run) for every `run` option.

Next: [Endpoint Discovery](14-Endpoint-Discovery.md).
