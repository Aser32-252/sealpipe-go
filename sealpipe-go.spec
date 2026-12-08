Name:           sealpipe-go
Version:        2.4.8
Release:        1%{?dist}
Summary:        Go implementation of the SealPipe core transport, multi-hop proxy, and L3 TUN gateway

License:        AGPL-3.0-only
URL:            https://github.com/Aser32-252/sealpipe-go
Source0:        %{url}/archive/refs/tags/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  golang >= 1.22
BuildRequires:  systemd-rpm-macros
Requires:       ca-certificates
Requires:       iproute

%description
Go implementation of the SealPipe multi-hop proxy and L3 TUN gateway
with zero external dependencies.

%prep
%autosetup -n %{name}-%{version}

%build
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOPROXY=off

mkdir -p _build
go build -trimpath -buildvcs=false -ldflags="-s -w" -o _build/ ./cmd/...

%check
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export GOPROXY=off
go test -count=1 ./core ./proxy ./cmd/...

%install
install -dm0755 %{buildroot}%{_bindir}
install -Dm0755 _build/sealpipe %{buildroot}%{_bindir}/sealpipe
install -Dm0755 _build/sealpipe-proxy %{buildroot}%{_bindir}/sealpipe-proxy

install -dm0755 %{buildroot}%{_sysconfdir}/sealpipe
install -Dm0644 examples/relay.jsonc %{buildroot}%{_sysconfdir}/sealpipe/relay.jsonc.example
install -Dm0644 examples/exit.jsonc %{buildroot}%{_sysconfdir}/sealpipe/exit.jsonc.example
install -Dm0644 examples/client.jsonc %{buildroot}%{_sysconfdir}/sealpipe/client.jsonc.example

install -Dm0644 systemd/sealpipe@.service \
    %{buildroot}%{_unitdir}/sealpipe@.service

install -Dm0644 README.md %{buildroot}%{_docdir}/%{name}/README.md
install -Dm0644 LICENSE %{buildroot}%{_datadir}/licenses/%{name}/LICENSE

install -dm0755 %{buildroot}%{_docdir}/%{name}/examples
install -m0644 examples/*.jsonc %{buildroot}%{_docdir}/%{name}/examples/

%post
%systemd_post sealpipe@.service

%preun
%systemd_preun sealpipe@.service

%postun
%systemd_postun_with_restart sealpipe@.service

%files
%license LICENSE
%doc README.md examples/*.jsonc
%{_bindir}/sealpipe
%{_bindir}/sealpipe-proxy
%dir %{_sysconfdir}/sealpipe
%{_sysconfdir}/sealpipe/relay.jsonc.example
%{_sysconfdir}/sealpipe/exit.jsonc.example
%{_sysconfdir}/sealpipe/client.jsonc.example
%{_unitdir}/sealpipe@.service

%changelog
* Fri Dec 04 2026 Aser32-252 - 2.4.4
- Initial for sealpipe and sealpipe-proxy.
* Fri Dec 04 2026 Aser32-252 - 2.4.5
- Add Arch packaging and Gentoo overlay.
* Fri Dec 04 2026 Aser32-252 - 2.4.6
- Add Debian and RHEL packaging.
* Mon Dec 07 2026 Aser32-252 - 2.4.7
- Security hardening for Windows Wintun/Named Pipes, MuxDgram bounds, and exit --deny-private.
* Tue Dec 08 2026 Aser32-252 - 2.4.8
- Security hardening from v2.4.7 audit: relay IPC/SSRF controls, TUN GatewayIP/route/denyPrivate, FrameParser race, Mux/DNS/WS/Windows fixes.
