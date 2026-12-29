#!/usr/bin/env bash
# Builds Geph's client, geph5-client (MPL-2.0, github.com/geph-official/geph5), from its public source at a
# pinned tag and commit, with Bulldozer's small change (native/geph/upstream-socks5.patch: an upstream SOCKS5
# for running inside another way), for each Android ABI, into geph-out/<abi>/libgeph.so, with its notice.
# Needs rustup, cargo-ndk and ANDROID_NDK_HOME.
set -euo pipefail
tag=geph5-client-v0.5.8
commit=36d4053f051e3a3d9f462e387f8d879ced88cb2a
rust=1.101.0
root=$(pwd)
out=$root/geph-out
src=$(mktemp -d)/geph5
git clone -q --depth 1 --branch "$tag" https://github.com/geph-official/geph5.git "$src"
test "$(git -C "$src" rev-parse HEAD)" = "$commit"
git -C "$src" apply "$root/native/geph/upstream-socks5.patch"
rustup toolchain install "$rust" --profile minimal --target aarch64-linux-android,armv7-linux-androideabi,x86_64-linux-android
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
export PATH="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH"
(cd "$src" && cargo "+$rust" ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 24 build --release --locked -p geph5-client --bin geph5-client)
strip=$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip
for pair in arm64-v8a:aarch64-linux-android armeabi-v7a:armv7-linux-androideabi x86_64:x86_64-linux-android; do
  abi=${pair%%:*}; target=${pair#*:}
  mkdir -p "$out/$abi"
  install -m 755 "$src/target/$target/release/geph5-client" "$out/$abi/libgeph.so"
  "$strip" --strip-unneeded "$out/$abi/libgeph.so"
done
cp "$root/licenses/MPL-2.0.txt" "$out/LICENSE-MPL-2.0-geph.txt"
cat > "$out/GEPH-SOURCE.txt" <<NOTE
libgeph.so: geph5-client, Geph's own client (MPL-2.0; its Geph libraries ISC or MPL-2.0), built from
  https://github.com/geph-official/geph5 at $tag (commit $commit), with Bulldozer's change
  native/geph/upstream-socks5.patch (in Bulldozer's source) to bound_dialer.rs and china/mod.rs, which stay
  MPL-2.0: GEPH_UPSTREAM_SOCKS5 sends its connections through another way's SOCKS port. MPL-2.0 text: LICENSE-MPL-2.0-geph.txt.
Its other parts are open-source crates (Apache-2.0, MIT, BSD, ISC), as listed in that commit's Cargo.lock;
  vendored OpenSSL (Apache-2.0) and SQLite (public domain) are built in.
Geph is a trademark of its owners; Bulldozer is not made, sponsored or endorsed by Gephyra OÜ or the Geph project.
NOTE
rm -rf "$src"
ls -l "$out"/*/libgeph.so
