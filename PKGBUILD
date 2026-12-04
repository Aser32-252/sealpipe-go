# Maintainer: Aser32-252
pkgname=sealpipe-go
pkgver=2.4.4
pkgrel=1
pkgdesc='Go implementation of the SealPipe core transport, multi-hop proxy, and L3 TUN gateway'
arch=('x86_64' 'aarch64')
url='https://github.com/Aser32-252/sealpipe-go'
license=('AGPL-3.0-only')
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
  git describe --tags --abbrev=7 | sed 's/^v//;s/\([^-]*-g\)/r\1/;s/-/./g'
}

build() {
  cd "$startdir"
  export CGO_ENABLED=0
  export GOTOOLCHAIN=local
  export GOFLAGS="-buildmode=pie -trimpath -mod=readonly -modcacherw"

  go build \
    -buildvcs=false \
    -ldflags="-compressdwarf=false -linkmode=external -extldflags \"${LDFLAGS}\"" \
    -o "$srcdir/build/" \
    ./cmd/...
}

check() {
  cd "$startdir"
  export CGO_ENABLED=0
  export GOTOOLCHAIN=local
  go test -count=1 ./...
}

package() {
  cd "$startdir"

  install -Dm755 "$srcdir/build/sealpipe" "$pkgdir/usr/bin/sealpipe"
  install -Dm755 "$srcdir/build/sealpipe-proxy" "$pkgdir/usr/bin/sealpipe-proxy"

  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"

  install -d "$pkgdir/usr/share/doc/$pkgname/examples"
  install -m644 examples/*.jsonc "$pkgdir/usr/share/doc/$pkgname/examples/"
}
