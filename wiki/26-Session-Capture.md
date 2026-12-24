# 26. Session Capture

Some sites don't hand you a token from a simple API (application programming interface) call — you
log in through a web page, and the session lives in **cookies** (an ASP.NET session, a single sign-on
(SSO) cookie) or a bearer token minted deep inside a JavaScript flow. This page shows how to log in
once and reuse that session on the command line.

> Use this only against systems you are authorized to test.

## Which way to choose

| The login | Use |
|---|---|
| An API call that returns a token | Nothing: [automatic tokens](08-Authentication.md) already handle it |
| An API call or form that sets a cookie | [A cookie jar](#a-cookie-jar-for-a-scripted-login) |
| An OAuth sign-in page | [`certapi token --grant code`](#an-oauth-sign-in-page) |
| A page you have to click through | [The gateway](#log-in-through-the-gateway), or [your browser's cookies](#cookies-from-your-own-browser) |
| Any of these, to repeat exactly what the browser sent | [A browser recording](#replay-a-browser-recording) |

## A cookie jar for a scripted login

`--cookie-jar <file>` loads cookies from a file before the request and saves every cookie the server
sets, so a login carries from one command to the next:

```powershell
certapi send https://intranet.corp/login --form "user=me" --form "pass=..." --cookie-jar session.json
certapi send https://intranet.corp/api/me --cookie-jar session.json
certapi run "intranet/Get profile" --cookie-jar session.json
```

The jar is a plain JSON (JavaScript Object Notation) file, so treat it like a password. Inside one
`certapi run`, `--cookies` does the same without writing a file.

## An OAuth sign-in page

When the site signs you in with OAuth, `--grant code` opens the sign-in page in your browser and
collects the token when you finish. `--save --for` stores it, and later requests to that site attach
it:

```powershell
certapi token --grant code --authorize-url https://idp.example.com/authorize --token-url https://idp.example.com/token `
  --client-id cli-app --scope "openid api.read" --save --for https://api.example.com
certapi send https://api.example.com/me
```

See [Authentication](08-Authentication.md#oauth-20).

## Log in through the gateway

`certapi serve` can keep the session for you. Start a gateway with a cookie jar, log in with your own
browser through it, and every tool that uses the gateway afterwards shares the session:

```powershell
certapi serve https://intranet.corp --port 8443 --cert "CN=My Client" --browser --cookie-jar session.bin --open

# in another terminal, once you have logged in
certapi send http://127.0.0.1:8443/api/me
```

Your client certificate is presented on every request, so this works for a site protected by mTLS
(mutual Transport Layer Security). The jar file is encrypted for your Windows user, and the session
survives a restart of the gateway. See [Local Gateway](19-Local-Gateway.md).

## Cookies from your own browser

A cookie file exported from a browser in the Netscape format works as it is, and so does a cookie
copied from the browser's developer tools:

```powershell
certapi send https://intranet.corp/api/me --cookie cookies.txt
certapi send https://intranet.corp/api/me --cookie "ASP.NET_SessionId=abc123"
```

## Replay a browser recording

Record the session in your browser's developer tools and save it as a HAR (HTTP Archive) file. Then
replay it with your certificate, or turn its calls into saved requests:

```powershell
certapi run session.har --cert "CN=My Client"
certapi import har session.har
```

Imported requests don't carry the recorded `Cookie` header, so give them a session with one of the
ways above. See [Import & Export](17-Import-and-Export.md).

## Stay logged in while rendering pages

`certapi browse --user-data <folder>` keeps a page's cookies and storage in that folder between runs. Add
`--show` to see the window and sign in by hand, with `--wait-for` naming something that only appears
after the login:

```powershell
certapi browse https://portal.corp/ --cert "CN=me" --user-data .\portal --show --wait-for "#account-menu" --timeout 300
certapi browse https://portal.corp/dashboard --cert "CN=me" --user-data .\portal --screenshot dash.png
```

This session belongs to `browse` only; other commands don't read it.

## Try it against the mock

The local [mock server](18-Mock-Server.md) has a `/cookie-auth` route that sets a session cookie and
then reports you as authenticated once you send it back:

```powershell
certapi mock --port 8770
# in another terminal, run this twice:
certapi send http://127.0.0.1:8770/cookie-auth --cookie-jar mock.json
```

## Security note

A session cookie or token lets whoever holds it act as you on that site for as long as it's valid.
Tokens saved in your workspace are encrypted with the Windows Data Protection API (DPAPI) for your
Windows user. Files you name yourself — a `send` cookie jar, a cookie export, a HAR recording — are
not encrypted, so delete them when you're done.

Back to the [handbook home](README.md).
