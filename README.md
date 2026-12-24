# CertAPI

mTLS API client for the Windows certificate store

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: light)" srcset="docs/assets/cover-light.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/cover-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/cover-light.svg">
  <img src="docs/assets/cover-dark.svg" alt="CertAPI. A steel shield with an orange check stands in front of a certificate with a gold seal." width="100%">
</picture>

## Get started

Download [certapi.exe](https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.exe)
for Windows x64 and open PowerShell in the download folder. It is one native executable. It needs no
installer and no .NET runtime.

```powershell
.\certapi.exe certs
.\certapi.exe send https://api.example.com/health --cert "CN=My Client"
.\certapi.exe doctor https://api.example.com/health --cert "CN=My Client"
```

`certs` lists your client certificates. `send` prints the status and the response body.
`doctor` shows each stage of the connection and names the one that failed.

Or install it with [Scoop](https://scoop.sh/).

```powershell
scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json
```

## What you can do

- Use a certificate from the Windows Personal store without exporting its private key.
- Import requests from cURL, Postman or OpenAPI, then run them against any environment.
- See which stage of a connection took the longest or failed.
- Save a diagnosis, an audit or a benchmark as an HTML report you can read offline.
- Point a browser or another program at a local gateway that adds the certificate for it.

## Documentation

[See the project page](https://real-fruit-snacks.github.io/certapi/) · [Read the handbook](https://real-fruit-snacks.github.io/certapi/wiki/) · [Choose a download](wiki/02-Installation.md)

[CLI reference](wiki/21-CLI-Reference.md) · [Build and configuration](docs/USAGE.md) · [Design](docs/DESIGN.md)

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues) · [Security](SECURITY.md)

## License

[MIT](LICENSE)
