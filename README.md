**Based on Bridge by m4hdisa: https://github.com/m4hdisa/Bridge-Android**

# Bulldozer for Android

[![Download the APK](https://img.shields.io/badge/Download-APK-16a34a?style=for-the-badge&logo=android&logoColor=white)](https://github.com/esbtc/Bridge-Android/releases)
[![Releases](https://img.shields.io/github/v/release/esbtc/Bridge-Android?include_prereleases&label=release&color=16a34a)](https://github.com/esbtc/Bridge-Android/releases)
[![License](https://img.shields.io/github/license/esbtc/Bridge-Android?color=64748b)](LICENSE)

**English** · [فارسی](README.fa.md)

Bulldozer is a changed version of Bridge. It is **not the official Bridge** and is not made or endorsed by Bridge's
author. It installs beside Bridge as its own app (`io.github.esbtc.bulldozer`).

## Download

Test builds are published as pre-releases on [**esbtc/Bridge-Android releases**](https://github.com/esbtc/Bridge-Android/releases).
For almost every phone take `app-arm64-v8a-debug.apk`; `armeabi-v7a` is for older 32-bit phones and `x86_64` for
emulators. Each release lists the APKs' SHA-256 checksums.

## What Bulldozer adds to Bridge

- **AmneziaWG and WireGuard configs of your own**: paste or pick a `.conf` on the Servers page (checked line by line, one peer).
- **AmneziaVPN `vpn://` keys**: a self-hosted key from AmneziaVPN's "Share", or an Amnezia Free key, for which Bulldozer
  makes its own WireGuard key and asks Amnezia's API for the config.
- **Geph**: a free account made by itself, or your own account code.
- **Public exits behind WARP**, ranked by an IP quality score; every way's exit gets the same score, per ipcheck.ing's method.
- **Kill switch**, favorite exits, connection sounds, and a check on ipcheck.ing inside the app through the tunnel.

Everything else (Free WARP, Firefox VPN, the SNI finder, your own V2Ray / Xray / sing-box servers) comes from Bridge;
see [Bridge's README](https://github.com/m4hdisa/Bridge-Android#readme) for how those work.

## Privacy and security

Your servers and settings stay on the phone. To score exits, Bulldozer sends the exit's IP address (not yours) to
IP-check services, through the tunnel. Known limits are listed in [docs/SECURITY.md](docs/SECURITY.md).

## License and credits

Bulldozer keeps Bridge's [license](LICENSE). Its parts (sing-box, Xray-core, Aether, Psiphon, Geph, Lantern,
Arman VPN's core and others) keep their own licenses. Geph, Amnezia, Mozilla, Cloudflare and the config list makers
have not endorsed Bulldozer.
