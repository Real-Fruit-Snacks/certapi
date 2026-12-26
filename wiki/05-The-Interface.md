# 5. The Interface

`certapi.exe` has two ways in: the command line and a full-screen **terminal interface**. They share
one engine and one [workspace](04-Concepts.md#the-workspace). This page helps you pick one and find
your way around it.

| Use | When you want to |
|---|---|
| [The command line](#the-command-line) | Script it, run it in CI (continuous integration), or reach any feature — everything certapi does has a command |
| [The terminal interface](#the-terminal-interface-certapi-tui) | Send the same request again and again and read the response, without leaving the terminal (over SSH too) |

## The command line

Every command has the same shape: `certapi <command> [arguments] [options]`.

```powershell
certapi --help            # every command
certapi send --help       # every option of one command
```

- The **body** goes to stdout; status lines, notes, and errors go to stderr, so you can pipe the body.
- **Exit codes** say how it went: 0 success, 1 failure, 2 usage error, 3 data error.
- **Tab completion** for PowerShell: see [`completion`](21-CLI-Reference.md#completion).
- **Profiles** hold the options you type every time: see [Configuration](27-Configuration.md).

The [CLI Reference](21-CLI-Reference.md) covers every command and option.

## The terminal interface (`certapi tui`)

```powershell
certapi tui https://api.example.com/health --cert "CN=My Client"
```

The screen has four parts, from top to bottom:

- **The top bar** — the certificate in use.
- **Request** — the method and URL (Uniform Resource Locator).
- **Response** — the answer, in four views you switch between with the number keys: **1** Pretty,
  **2** Raw, **3** Headers, **4** Diagnostics.
- **The status bar** — what just happened.

Press `Enter` to send, and `q` to quit. The method and URL come from the command line. To change them
while it runs, press `Ctrl+K`: the picker lists your saved requests and your store's client
certificates. Type to filter, then press `Enter` to choose. A saved request is sent as `certapi run` sends
it: with its `{{variables}}` filled in from the active environment, its sign-in, its certificate and its
transport settings. One whose variables have no value is not sent, and the error names them. [Keyboard Shortcuts](22-Keyboard-Shortcuts.md) lists every key.

It draws in Windows Terminal, over SSH and in a classic console window (`cmd`, Windows PowerShell). A
console in legacy mode cannot show it, and `tui` says so instead of drawing.

`certapi tui <url> --once` prints a single plain-text frame and exits.

Next: [Certificates & mTLS](06-Certificates-and-mTLS.md).
