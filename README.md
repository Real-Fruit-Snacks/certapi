# CertAPI

mTLS API client for the Windows certificate store

<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: light)" srcset="docs/assets/cover-light.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/cover-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/cover-light.svg">
  <img src="docs/assets/cover-dark.svg" alt="CertAPI. A steel shield with an orange check stands in front of a certificate with a gold seal." width="100%">
</picture>

## Get started

Download the [desktop app](https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/ApiTester.App.exe)
for Windows x64. Run `ApiTester.App.exe` from a writable folder. The .NET runtime is included.

Enter your API URL, choose a client certificate if the server requires one, then select **Send**.
The response pane shows the status, headers and body.

Prefer the command line? Download [certapi.exe](https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.exe)
and open PowerShell in the download folder.

```powershell
.\certapi.exe --help
```

Or install both apps with [Scoop](https://scoop.sh/).

```powershell
scoop install https://github.com/Real-Fruit-Snacks/certapi/releases/latest/download/certapi.json
```

## What you can do

- Use a certificate from the Windows Personal store without exporting its private key.
- Save requests in collections and switch environments without retyping the URL.
- See which stage of a connection took the longest or failed.
- Open CertAPI Studio in your browser and save reports you can read offline.
- Run executable mTLS blocks, live Doctor seals, and offline auth inspection inside [Obsidian](wiki/36-Obsidian-Plugin.md).

## Documentation

[See the desktop app and shortcuts](https://real-fruit-snacks.github.io/certapi/) · [Read the handbook](https://real-fruit-snacks.github.io/certapi/wiki/) · [Choose a download](wiki/02-Installation.md)

[CLI reference](wiki/21-CLI-Reference.md) · [Build and configuration](docs/USAGE.md) · [Design](docs/DESIGN.md)

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Issues](https://github.com/Real-Fruit-Snacks/certapi/issues) · [Security](SECURITY.md)

## License

[MIT](LICENSE)
