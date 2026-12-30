# Bulldozer: security notes and residual risks

Bulldozer is a changed version of Bridge (https://github.com/m4hdisa/Bridge-Android). This page lists what is known
not to be protected yet, so testers can judge the risk. Report problems on
https://github.com/esbtc/Bridge-Android/issues.

## What test-11 hardened

- `.conf` files are checked line by line (one `[Peer]`, no injected sections or keys), in Kotlin and in the Go core.
- Most local SOCKS/HTTP ports that Bulldozer's cores open on 127.0.0.1 ask for a per-connection random password;
  UDP ASSOCIATE is pinned to the client that asked for it.
- Redirects never go from https to plain http, headers (API keys) are dropped on a redirect to another host, and
  keys travel in headers over https only.
- The `api_endpoint` inside Amnezia keys is restricted before Bulldozer talks to it.
- The AmneziaWG endpoint is resolved through the relay, and UDP is filtered to that endpoint at connect.
- The kill switch says when it could not block (notification and Home), and a revoked VPN is reported.
- The in-app ipcheck.ing WebView gives the proxy password only to the session's own local proxy, cannot reach
  loopback or private addresses, can only open ipcheck.ing and its sign-in pages, and has "Sign out & clear data".

## Residual risks

- **Local ports without a password.** Some cores still listen on 127.0.0.1 with no authentication, so any app on the
  phone could use them as a proxy while they run: Tor, Geph, Aether (WARP), Psiphon, Lantern, the Firefox VPN core
  (Arman VPN), and Xray's internal relay port. Their ports are random, and they are open only while that way is
  connected, but a local app that scans ports can find them.
- **Public exit pool trust.** Public configs come from third-party lists. Their operators can see and change
  unencrypted traffic, log what you visit, and report fake quality scores about themselves. The pool limits how
  much of the list one host or subnet can fill, leaves out configs that skip certificate checks or point at
  private addresses, and treats scores as broad bands rather than exact ranks (inside a band the ping
  measured here decides, so a faked perfect score cannot buy a fixed first place), but none of that makes a public
  exit trustworthy. Use HTTPS, and don't sign in to important accounts through a public exit.
- **Storage.** Your configs, subscription URLs, account/API keys, starred exits and the pinned public exit are
  encrypted with a key in the Android Keystore (AES-GCM); older plain copies are moved over on first start.
  If a value can't be decrypted (the Keystore key is gone), it looks empty but is kept untouched and never
  written over, and the app warns about it.
  Working files the cores themselves keep (their own state, logs, the public list) are still plain in the app's
  private storage. A rooted phone, a backup tool with root, or a forensic copy of the phone can read those, and
  a rooted phone can ask the Keystore to decrypt the rest while it runs.
- **Debug builds.** Test releases are debug-signed APKs. Check the SHA-256 on the release page before installing.
- **Kill switch limits.** The app's own kill switch can't block while another VPN app holds the VPN permission.
  After a restart it blocks and reconnects by itself only once Android has finished starting and unlocked the
  phone's storage; traffic before that point is not held back. For a block Android itself keeps, turn on
  Always-on VPN and "Block connections without VPN" for Bulldozer.
- **ipcheck.ing sign-in.** Its cookies are kept in the app's WebView until you use "Sign out & clear data".
