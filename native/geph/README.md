# Geph's client for Bulldozer

`libgeph.so` is **geph5-client**, Geph's own client, built in CI (`.github/get-geph.sh`) from Geph's public
source at the tag `geph5-client-v0.5.8` (commit `36d4053f051e3a3d9f462e387f8d879ced88cb2a`,
https://github.com/geph-official/geph5), with one change of Bulldozer's: `upstream-socks5.patch`.

- geph5-client is MPL-2.0; the Geph libraries it is built with are ISC or MPL-2.0 (their Cargo.toml files).
  The two files the patch changes stay MPL-2.0; their changed source is this patch applied to that commit.
- The change: with `GEPH_UPSTREAM_SOCKS5=127.0.0.1:<port>` set, every outbound TCP connection of the engine
  (bridges, exits, brokers) goes through that SOCKS5 port, so Geph can run inside another of Bulldozer's ways.
  Without the variable the engine is unchanged.
- Bulldozer runs it as a separate program with a JSON config (Geph.kt): a local SOCKS5 port, control on a unix
  socket in the app's own folder, no HTTP proxy, no direct connection to exits.

Geph is a trademark of its owners; Bulldozer is not made, sponsored or endorsed by Gephyra OÜ or the Geph project.
