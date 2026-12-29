# zenoh-pq-crl

[![Build](https://img.shields.io/github/actions/workflow/status/lk-risb/zenoh-pq-crl/image.yml?branch=main&label=build)](https://github.com/lk-risb/zenoh-pq-crl/actions/workflows/image.yml)
[![Version](https://img.shields.io/github/v/tag/lk-risb/zenoh-pq-crl?label=version)](https://github.com/lk-risb/zenoh-pq-crl/tags)
[![zenoh](https://img.shields.io/badge/zenoh-1.10.2-004990)](https://github.com/eclipse-zenoh/zenoh/releases/tag/1.10.2)
[![Key exchange](https://img.shields.io/badge/key%20exchange-X25519MLKEM768-004990)](#post-quantum-key-exchange)
[![Platform](https://img.shields.io/badge/platform-linux%2Famd64-lightgrey)](#use)
[![Licence](https://img.shields.io/badge/licence-EPL--2.0%20OR%20Apache--2.0-blue)](LICENSE)

An unofficial build of the [Eclipse zenoh](https://github.com/eclipse-zenoh/zenoh) router, `zenohd` 1.10.2, with nine patches. It adds:

- post-quantum key exchange on TLS and QUIC links
- certificate revocation lists (CRLs) on TLS and QUIC links
- fixes for the router and its access rules

It is not made or supported by the Eclipse zenoh project. Without the new settings it works as the official router, and it connects to official routers and programs.

## How long this is needed

Until zenoh has both features itself. Its developers have open proposals:

- CRLs: [#2749](https://github.com/eclipse-zenoh/zenoh/pull/2749)
- the `aws-lc-rs` library, which post-quantum key exchange needs: [#2983](https://github.com/eclipse-zenoh/zenoh/issues/2983) (request) and [#2986](https://github.com/eclipse-zenoh/zenoh/pull/2986) (code)

When a zenoh version has them, use that version. The setting for the lists has another name in that proposal: `crl`.

## Use

```sh
docker run --network host -v ./zenohd.json5:/config.json5:ro ghcr.io/lk-risb/zenoh-pq-crl:1.10.2-1 -c /config.json5
```

The image is for `linux/amd64`. The router runs as user 10001: certificates, keys and lists must be readable by it.

Check that the image was built from this repository:

```sh
gh attestation verify oci://ghcr.io/lk-risb/zenoh-pq-crl:1.10.2-1 --repo lk-risb/zenoh-pq-crl
```

Build it yourself (about 4 GB of memory):

```sh
docker build -t zenoh-pq-crl:test .
```

## Post-quantum key exchange

It is always on. A link uses `X25519MLKEM768` when both ends can. If not, it uses `X25519`, as before.

`EFDI_ZENOH_KX_PQ_ONLY=true` in the environment of the container refuses every link without it. Set it only when all routers and programs that connect can do it. Certificates stay as they are: only the key exchange is
post-quantum, not the signatures.

## Revocation lists

```json5
{ transport: { link: { tls: { enable_mtls: true, revocation_list: "/etc/zenoh/crl.pem" } } } }
```

- The file holds one or more CRLs, of any certificate authority, in PEM. Several lists are written one after the other.
- The router does not download anything. Another program, for example a timer with `curl`, puts the lists there.
- Each certificate of the chain is checked, on incoming and outgoing links, TLS and QUIC.
- A listener reads the file when the router starts. **Restart the router after a new list.** A link that exists already stays.
- A certificate is accepted when the file has no list of its authority.
- A list after its "next update" date still counts, so that a site without a network keeps working. Watch that date yourself.
- The router does not start when the file is missing or holds no list.
- A list with an "issuing distribution point" covers only certificates with the same distribution point, or with none.

## Patches

| File in `patches/` | What it does |
|---|---|
| `zenohd-pq` and `zenohd-pq-…-Cargo.lock` | post-quantum key exchange, with the `aws-lc-rs` library, and newer `rustls` and `rustls-webpki` (RUSTSEC-2026-0349, RUSTSEC-2026-0382) |
| `zenohd-revocation` | the setting `transport.link.tls.revocation_list` |
| `zenohd-acl-deny-overlap` | a deny rule also stops a put, a delete, a reply or a liveliness token with a wildcard that only overlaps the rule: `a/*/c` with a deny on `a/b/**` |
| `quic-accept-no-throttle-on-handshake-failure` | one failed QUIC handshake does not pause the others |
| `upstream-2919-tls-accept-backport` | the same for TLS, from [#2919](https://github.com/eclipse-zenoh/zenoh/pull/2919) |
| `upstream-2910-tls-stream-mutex` | a read and a write do not enter one TLS connection at the same time, [#2910](https://github.com/eclipse-zenoh/zenoh/pull/2910). The newer `rustls` needs it |
| `upstream-2829-cancelled-open` | a link whose opening ran out of time is closed, [#2829](https://github.com/eclipse-zenoh/zenoh/pull/2829). Without it the other side can refuse each new link until a restart |
| `upstream-2619-adminspace-reply-lock` | a query to the admin space cannot stop the router for good, [#2619](https://github.com/eclipse-zenoh/zenoh/pull/2619) |

#2910 and #2919 are in the main branch of zenoh. A later zenoh version makes those patches unnecessary.

## Tests

```sh
python3 -m venv .venv && .venv/bin/pip install -r tests/requirements.txt
.venv/bin/python -m pytest tests
```

They start real routers in Docker: key exchange, revocation, the access rule and failed TLS handshakes. #2829, #2619 and the QUIC pause have no test here. With `ZENOH_IMAGE=eclipse/zenoh:1.10.2` the tests run on the
official image and fail.

## Versions

`1.10.2-1` is zenoh 1.10.2 and the first set of patches. A signed tag `v1.10.2-1` starts the build. GitHub runs the tests, publishes the image and signs a statement of where it comes from.

## Licence

The same as zenoh: Eclipse Public License 2.0 or Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md). Eclipse zenoh is a trademark of the Eclipse Foundation.
