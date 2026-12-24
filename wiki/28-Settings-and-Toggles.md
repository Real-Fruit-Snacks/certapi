# 28. Workspace Settings

Every setting a workspace stores: what it does, what it defaults to, and how to change it.

The [CLI Reference](21-CLI-Reference.md) lists the options of each command.

## What a workspace stores

A workspace holds [collections](10-Collections-and-History.md),
[chains](12-Capturing-Values.md#request-chains-the-explicit-form),
[environments](09-Environments-and-Variables.md), captured tokens and cookies, and the settings below.
It is `%AppData%\CertApiTester\state.json`, a file you name with `--workspace`, or a
[folder](32-Git-Workspaces-and-Cassettes.md).

| Setting | Default | What it does | Set it with |
|---|---|---|---|
| Automatic tokens | on | Attaches a captured token to later requests to the same host | `AutoTokens` in the JSON file, `autoTokens` in a folder's `certapi-workspace.json`; `--no-auto-token` turns it off for one command |
| Automatic cookies | on | Attaches cookies stored in the workspace to later requests to the same host | `AutoCookies` or `autoCookies` in the same places; `--no-auto-token` turns it off for one command |
| Trusted server certificates | none | Pins a server's certificate, its issuer or its key, so the host works without `--insecure` | [`certapi trust`](21-CLI-Reference.md#trust) |
| Secret variables | off | Encrypts a variable's value, masks it, and leaves it out of an export | See [Marking a variable secret](09-Environments-and-Variables.md#marking-a-variable-secret) |

A saved request keeps its own certificate, timeout, auth, checks, captures and connection settings. The
[request file](32-Git-Workspaces-and-Cassettes.md#the-request-file) lists each one with its default.

Secrets — captured tokens and cookies, saved auth values, saved proxy passwords, variables marked
**secret**, and stored response bodies and credential response headers — are **encrypted for your
Windows user**, so another account on the same machine cannot read them. See
[Import & Export](17-Import-and-Export.md#export-a-whole-workspace) for what leaves the machine and what
does not.

## Defaults for commands

Options you type every time belong in a [configuration profile](27-Configuration.md): the certificate,
the proxy, a gateway's sites. An option you type always wins over the profile.

Back to the [handbook home](README.md).
