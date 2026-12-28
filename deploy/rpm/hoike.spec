%global crate_version 0.4.0

# hoike builds with the shipped feature set, not cargo's defaults: a plain
# `cargo build --release` produces a responder with no management plane at all
# (no admin/metrics TLS, no /metrics, no directory source, no HSM, no web UI).
# `embed-webui` is deliberately omitted here — it needs a Node toolchain at
# build time, which an RPM build root should not require. Package the UI
# separately or serve it from the container image.
%global hoike_features tls,metrics,pkcs11,dogtag-sync

Name:           hoike
Version:        %{crate_version}
Release:        1%{?dist}
Summary:        OCSP responder serving pre-signed ahu bundles

# The workspace is split: the `ahu` crate is Apache-2.0 OR MIT so other
# implementations can build against the reference reader; everything that
# ships in this package links the GPL-3.0-or-later server crates.
License:        GPL-3.0-or-later
URL:            https://github.com/czinda/hoike
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.89
BuildRequires:  rust >= 1.89
BuildRequires:  gcc
BuildRequires:  cmake
BuildRequires:  pkgconfig
# PKCS#11 support links against a C library at build time.
BuildRequires:  pkgconfig(p11-kit-1)
BuildRequires:  systemd-rpm-macros

# `hoike serve` holds an exclusive flock on its state directory and writes
# through it; nothing here needs a daemon of its own.
Requires(pre):  shadow-utils
%{?systemd_requires}

%description
hoike is an OCSP responder that serves pre-signed responses from ahu bundles.
Signing (which holds the keys) is separated from serving (which does not), so
the serving tier is keyless and horizontally scalable: a compromised edge
cannot forge a GOOD response for a revoked certificate, because it has nothing
to sign with.

This package installs both binaries, systemd units for the edge, signer and
combined profiles, and a reference configuration. Bundles are not included;
produce them with `hoike sign` on a signer host and install them with
`hoike import`.

%package -n ahu
Summary:        Tooling for the ahu pre-signed OCSP bundle format
License:        Apache-2.0 OR MIT

%description -n ahu
The `ahu` command inspects, verifies, diffs and materializes ahu bundles. The
format and its reference reader are licensed Apache-2.0 OR MIT so that other
responders can implement against them.

%prep
%autosetup -n %{name}-%{version}

%build
# --locked: the committed Cargo.lock is the dependency evidence the audit and
# licence gates ran against. A build that resolves differently is not the
# build that was reviewed.
cargo build --release --locked --features %{hoike_features}

%install
install -Dpm 0755 target/release/hoike %{buildroot}%{_bindir}/hoike
install -Dpm 0755 target/release/ahu   %{buildroot}%{_bindir}/ahu

install -Dpm 0644 deploy/systemd/hoike-edge.service     %{buildroot}%{_unitdir}/hoike-edge.service
install -Dpm 0644 deploy/systemd/hoike-signer.service   %{buildroot}%{_unitdir}/hoike-signer.service
install -Dpm 0644 deploy/systemd/hoike-combined.service %{buildroot}%{_unitdir}/hoike-combined.service
install -Dpm 0644 deploy/systemd/hoike.sysusers.conf    %{buildroot}%{_sysusersdir}/hoike.conf
install -Dpm 0644 deploy/systemd/hoike.tmpfiles.conf    %{buildroot}%{_tmpfilesdir}/hoike.conf

# The configuration is a template, not a working deployment: it has no CA
# scope, so `hoike check` refuses it until an operator fills one in. That is
# deliberate — a default that happens to serve something is worse than one
# that will not start.
install -Dpm 0640 deploy/rpm/hoike.toml %{buildroot}%{_sysconfdir}/hoike/hoike.toml

install -d -m 0700 %{buildroot}%{_sharedstatedir}/hoike
install -d -m 0700 %{buildroot}%{_sharedstatedir}/hoike/state
install -d -m 0750 %{buildroot}%{_sharedstatedir}/hoike/bundles

install -Dpm 0644 deploy/prometheus/hoike.rules.yml \
    %{buildroot}%{_datadir}/%{name}/prometheus/hoike.rules.yml
install -Dpm 0644 deploy/grafana/hoike-dashboard.json \
    %{buildroot}%{_datadir}/%{name}/grafana/hoike-dashboard.json

%pre
%sysusers_create_compat %{SOURCE0}

%post
%systemd_post hoike-edge.service hoike-signer.service hoike-combined.service
%tmpfiles_create_compat %{_tmpfilesdir}/hoike.conf

%preun
%systemd_preun hoike-edge.service hoike-signer.service hoike-combined.service

%postun
# No automatic restart: a restart drops and retakes the exclusive writer lock,
# and `hoike check` should pass before the new binary serves. Upgrades are an
# operator decision.
%systemd_postun hoike-edge.service hoike-signer.service hoike-combined.service

%files
%license LICENSE
%doc README.md CHANGELOG.md hoike-design.md docs/operations.md
%{_bindir}/hoike
%{_unitdir}/hoike-edge.service
%{_unitdir}/hoike-signer.service
%{_unitdir}/hoike-combined.service
%{_sysusersdir}/hoike.conf
%{_tmpfilesdir}/hoike.conf
%dir %attr(0750,root,hoike) %{_sysconfdir}/hoike
%config(noreplace) %attr(0640,root,hoike) %{_sysconfdir}/hoike/hoike.toml
%dir %attr(0700,hoike,hoike) %{_sharedstatedir}/hoike
%dir %attr(0700,hoike,hoike) %{_sharedstatedir}/hoike/state
%dir %attr(0750,hoike,hoike) %{_sharedstatedir}/hoike/bundles
%{_datadir}/%{name}/prometheus/hoike.rules.yml
%{_datadir}/%{name}/grafana/hoike-dashboard.json

%files -n ahu
%license LICENSE-APACHE LICENSE-MIT
%doc ahu-format-spec.md
%{_bindir}/ahu

%changelog
* Mon Dec 28 2026 hoike maintainers <noreply@example.invalid> - 0.4.0-1
- Version 0.4.0: standby signers and a signer lease, delta generations,
  bundles pulled over gossip, CRL sources by URL and from a directory, health
  probes, a chained audit file, and fixes to miss handling and CertID matching.
- Less work for each request answered from a bundle. Security: the
  hoike_certid_hash_alg_total metric label no longer takes its value from
  requests.

* Thu Dec 17 2026 hoike maintainers <noreply@example.invalid> - 0.3.2-1
- Version 0.3.2: ML-DSA and RSA bundle-seal keys, `[crypto]` policy applied to
  the seal key, and ML-DSA signing keys in the encoding OpenSSL writes.

* Thu Dec 17 2026 hoike maintainers <noreply@example.invalid> - 0.3.1-1
- Version 0.3.1: RSA, P-384 and P-521 OCSP signing, PKCS#11 signing and live
  nonce signing for every algorithm, and token probing in `hoike check`.

* Wed Dec 16 2026 hoike maintainers <noreply@example.invalid> - 0.3.0-1
- Initial reference spec. Builds with the shipped feature set
  (tls,metrics,pkcs11,dogtag-sync); embed-webui is omitted because it needs a
  Node toolchain in the build root.
- Not yet built or installed on a RHEL 9 host: this spec is reviewed, not
  qualified. See docs/operations.md.
