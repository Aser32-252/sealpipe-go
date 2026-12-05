# Maintainer: Aser32-252
pkgname=sealpipe-go
pkgver=2.4.4
pkgrel=2
pkgdesc='Go implementation of the SealPipe core transport, multi-hop proxy, and L3 TUN gateway'
arch=('x86_64' 'aarch64')
url='https://github.com/Aser32-252/sealpipe-go'
license=('AGPL-3.0-only')
options=('!debug')
makedepends=('git' 'go')
optdepends=(
  'ca-certificates: trust system certificate authorities for TLS connections'
  'iproute2: configure routes when using Linux TUN mode'
  'systemd: resolvectl DNS integration when using TUN mode'
)
source=()
sha256sums=()

pkgver() {
  cd "$startdir"
  git describe --tags --abbrev=0 | sed 's/^v//;s/\([^-]*-g\)/r\1/;s/-/./g'
}

build() {
  cd "$startdir"
  export CGO_ENABLED=0
  export GOTOOLCHAIN=local
  export GOFLAGS="-v"
  export GOPROXY=off

  go build \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w" \
    -o "$srcdir/build/" \
    ./cmd/...
}

check() {
  cd "$startdir"
  export CGO_ENABLED=0
  export GOTOOLCHAIN=local
  go test -count=1 ./core ./proxy ./cmd/...
}

package() {
  cd "$startdir"

  install -Dm755 "$srcdir/build/sealpipe" "$pkgdir/usr/bin/sealpipe"
  install -Dm755 "$srcdir/build/sealpipe-proxy" "$pkgdir/usr/bin/sealpipe-proxy"

  install -dm755 "$pkgdir/etc/sealpipe"
  install -Dm644 examples/relay.jsonc "$pkgdir/etc/sealpipe/relay.jsonc.example"
  install -Dm644 examples/exit.jsonc "$pkgdir/etc/sealpipe/exit.jsonc.example"
  install -Dm644 examples/client.jsonc "$pkgdir/etc/sealpipe/client.jsonc.example"

  install -Dm644 "$startdir/systemd/sealpipe-proxy@.service" \
    "$pkgdir/usr/lib/systemd/system/sealpipe-proxy@.service"

  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"

  install -d "$pkgdir/usr/share/doc/$pkgname/examples"
  install -m644 examples/*.jsonc "$pkgdir/usr/share/doc/$pkgname/examples/"
}
