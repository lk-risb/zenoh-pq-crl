"""The patches on a real router: the image runs, and programs connect to it. Needs docker and the packages of requirements.txt.

ZENOH_IMAGE names the image, "zenoh-pq-crl:test" when it is not set. Run with the official image (eclipse/zenoh:1.10.2) to see which tests need the patches.
"""
import datetime
import ipaddress
import json
import os
import socket
import subprocess
import time

import pytest
import zenoh
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

IMAGE = os.environ.get("ZENOH_IMAGE", "zenoh-pq-crl:test")
OPENSSL = "zenoh-pq-crl-openssl:test"      # OpenSSL 3.5 of Debian 13: the first one with ML-KEM
NOW = datetime.datetime.now(datetime.timezone.utc)
ROUTER, UPSTREAM, UPSTREAM_REVOKED, DIALER = 17700, 17701, 17702, 17703


class Authority:
    """A certificate authority in one folder: <name>.pem and <name>-key.pem of everything it signs."""

    def __init__(self, folder, name, parent=None):
        self.folder, self.name, self.key = folder, name, ec.generate_private_key(ec.SECP256R1())
        self.cert = (parent or self)._sign(name, self.key, ca=True)
        self._write(name, self.key, self.cert)

    def _write(self, name, key, *certs):
        pem = serialization.Encoding.PEM
        (self.folder / f"{name}.pem").write_bytes(b"".join(c.public_bytes(pem) for c in certs))
        (self.folder / f"{name}-key.pem").write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        for file in (f"{name}.pem", f"{name}-key.pem"):      # throwaway keys: the router reads them as another user
            (self.folder / file).chmod(0o644)

    def _sign(self, name, key, ca):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        issuer = self.cert.subject if hasattr(self, "cert") else subject
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOW - datetime.timedelta(hours=1)).not_valid_after(NOW + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False))
        if ca:
            cert = cert.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        else:
            cert = (cert.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False))
        return cert.sign(self.key, hashes.SHA256())

    def leaf(self, name, chain=()):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = self._sign(name, key, ca=False)
        self._write(name, key, cert, *chain)
        return cert

    def crl(self, *revoked):
        """With the critical extension that step-ca puts into its lists."""
        point = x509.IssuingDistributionPoint([x509.UniformResourceIdentifier("http://ca.example.org/crl")], None, False, False, None, False, False)
        crl = (x509.CertificateRevocationListBuilder().issuer_name(self.cert.subject).last_update(NOW - datetime.timedelta(minutes=5))
               .next_update(NOW + datetime.timedelta(days=1)).add_extension(x509.CRLNumber(1), critical=False).add_extension(point, critical=True)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False))
        for cert in revoked:
            crl = crl.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(NOW).build())
        return crl.sign(self.key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def free_of(session):
    return list(session.info.routers_zid()) + list(session.info.peers_zid())


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    folder = tmp_path_factory.mktemp("pki")
    folder.chmod(0o755)
    ours, unlisted = Authority(folder, "ours"), Authority(folder, "unlisted")
    site, lost_site = Authority(folder, "site", ours), Authority(folder, "lost-site", ours)
    for name in ("router", "good", "upstream"):
        ours.leaf(name)
    revoked = [ours.leaf("revoked"), ours.leaf("upstream-revoked"), lost_site.cert]
    site.leaf("site-good", [site.cert])
    lost_site.leaf("lost-site-good", [lost_site.cert])
    site_revoked = site.leaf("site-revoked", [site.cert])
    unlisted.leaf("no-list")
    (folder / "roots.pem").write_bytes((folder / "ours.pem").read_bytes() + (folder / "unlisted.pem").read_bytes())
    (folder / "crl.pem").write_bytes(ours.crl(*revoked) + site.crl(site_revoked))
    for file in ("roots.pem", "crl.pem"):
        (folder / file).chmod(0o644)
    return folder


def tls(revocation=True, **more):
    pki = "/pki"
    lists = {"revocation_list": f"{pki}/crl.pem"} if revocation else {}
    return {"root_ca_certificate": f"{pki}/roots.pem", "listen_certificate": f"{pki}/router.pem", "listen_private_key": f"{pki}/router-key.pem",
            "connect_certificate": f"{pki}/router.pem", "connect_private_key": f"{pki}/router-key.pem", "enable_mtls": True, **lists, **more}


@pytest.fixture
def router(pki, tmp_path):
    """Starts routers, and says with the logs why one does not run."""
    names = []

    def start(listen, connect=(), env=(), **config):
        name = f"zenoh-pq-crl-test-{os.getpid()}-{len(names)}"
        names.append(name)
        file = tmp_path / f"{name}.json5"
        file.write_text(json.dumps({"mode": "router", "listen": {"endpoints": listen}, "connect": {"endpoints": list(connect)},
                                    "scouting": {"multicast": {"enabled": False}, "gossip": {"enabled": False}}, **config}))
        file.chmod(0o644)
        subprocess.run(["docker", "run", "-d", "--name", name, "--network", "host", *(f"--env={e}" for e in env), "-v", f"{file}:/config.json5:ro",
                        "-v", f"{pki}:/pki:ro", IMAGE, "-c", "/config.json5"], check=True, capture_output=True)
        for _ in range(60):
            log = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
            if "can be reached at" in log.stdout + log.stderr:
                return name
            time.sleep(0.25)
        pytest.fail(f"the router does not start: {(log.stdout + log.stderr)[-600:]}")

    yield start
    for name in names:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def config(mode, pki, cert, **more):
    c = zenoh.Config()
    values = {"mode": mode, "scouting/multicast/enabled": False, **more}
    if cert:
        values |= {"transport/link/tls": {"root_ca_certificate": str(pki / "roots.pem"), "enable_mtls": True, "verify_name_on_connect": False,
                                          **{f"{side}_{kind}": str(pki / f"{cert}{end}") for side in ("listen", "connect")
                                             for kind, end in (("certificate", ".pem"), ("private_key", "-key.pem"))}}}
    for key, value in values.items():
        c.insert_json5(key, json.dumps(value))
    return c


def connects(pki, cert, endpoint):
    try:
        session = zenoh.open(config("client", pki, cert, **{"connect/endpoints": [endpoint]}))
    except zenoh.ZError:
        return False
    try:
        return bool(free_of(session))
    finally:
        session.close()


@pytest.fixture(scope="module")
def openssl():
    subprocess.run(["docker", "build", "-q", "-t", OPENSSL, "-"], check=True, capture_output=True, text=True,
                   input="FROM debian:trixie-slim\nRUN apt-get update && apt-get install -y --no-install-recommends openssl\n")

    def handshake(pki, group, port=ROUTER):
        """What a TLS client that offers only this key exchange gets."""
        done = subprocess.run(["docker", "run", "--rm", "-i", "--network", "host", "-v", f"{pki}:/pki:ro", OPENSSL, "openssl", "s_client", "-connect", f"127.0.0.1:{port}",
                               "-groups", group, "-CAfile", "/pki/roots.pem", "-cert", "/pki/good.pem", "-key", "/pki/good-key.pem"], input="", capture_output=True, text=True)
        return "Verify return code: 0" in done.stdout and "Cipher is TLS_" in done.stdout

    return handshake


# ── zenohd-pq: post-quantum key exchange ──

def test_a_link_can_use_post_quantum_key_exchange(router, pki, openssl):
    router([f"tls/127.0.0.1:{ROUTER}"], transport={"link": {"tls": tls(revocation=False)}})
    assert openssl(pki, "X25519"), "a program without post-quantum key exchange still connects"
    assert openssl(pki, "X25519MLKEM768")
    assert openssl(pki, "SecP256r1MLKEM768")


def test_a_router_can_refuse_every_other_key_exchange(router, pki, openssl):
    router([f"tls/127.0.0.1:{ROUTER}"], env=["EFDI_ZENOH_KX_PQ_ONLY=true"], transport={"link": {"tls": tls(revocation=False)}})
    assert openssl(pki, "X25519MLKEM768") and not openssl(pki, "X25519")


# ── zenohd-revocation: transport.link.tls.revocation_list ──

@pytest.mark.parametrize("protocol", ["tls", "quic"])
def test_a_listener_refuses_revoked_certificates(router, pki, protocol):
    at = f"{protocol}/127.0.0.1:{ROUTER}"
    router([at], transport={"link": {"tls": tls()}})
    seen = {cert: connects(pki, cert, at) for cert in ("good", "site-good", "no-list", "revoked", "site-revoked", "lost-site-good")}
    assert seen == {"good": True, "site-good": True, "no-list": True,      # an authority without a list in the file is accepted
                    "revoked": False, "site-revoked": False, "lost-site-good": False}      # the last one: its authority is revoked


@pytest.mark.parametrize("protocol", ["tls", "quic"])
def test_a_router_does_not_connect_to_a_revoked_one(router, pki, protocol):
    ends = {"upstream": f"{protocol}/127.0.0.1:{UPSTREAM}", "upstream-revoked": f"{protocol}/127.0.0.1:{UPSTREAM_REVOKED}"}
    sessions = {cert: zenoh.open(config("peer", pki, cert, **{"listen/endpoints": [end]})) for cert, end in ends.items()}
    try:
        router([f"tcp/127.0.0.1:{DIALER}"], connect=ends.values(), transport={"link": {"tls": tls()}})
        time.sleep(3)
        assert {cert: bool(free_of(s)) for cert, s in sessions.items()} == {"upstream": True, "upstream-revoked": False}
    finally:
        for session in sessions.values():
            session.close()


# ── zenohd-acl-deny-overlap: a deny rule also stops a key that only overlaps it ──

def test_a_wildcard_does_not_pass_a_deny_rule(router, pki):
    router([f"tcp/127.0.0.1:{ROUTER}"], access_control={
        "enabled": True, "default_permission": "allow", "subjects": [{"id": "all"}], "policies": [{"rules": ["no"], "subjects": ["all"]}],
        "rules": [{"id": "no", "permission": "deny", "flows": ["ingress"], "messages": ["put", "delete"], "key_exprs": ["a/b/**"]}]})
    at = {"connect/endpoints": [f"tcp/127.0.0.1:{ROUTER}"]}
    with zenoh.open(config("client", pki, None, **at)) as reader, zenoh.open(config("client", pki, None, **at)) as writer:
        seen = []
        reader.declare_subscriber("a/**", lambda sample: seen.append(str(sample.key_expr)))
        time.sleep(1)
        for key in ("a/b/c", "a/*/c", "a/x/c"):
            writer.put(key, "x")
        time.sleep(1)
    assert seen == ["a/x/c"]


# ── upstream-2919 and quic-accept-no-throttle: one failed handshake does not stop the others ──

def test_failed_handshakes_do_not_slow_the_next_program_down(router, pki):
    at = f"tls/127.0.0.1:{ROUTER}"
    router([at], transport={"link": {"tls": tls(revocation=False)}})
    assert connects(pki, "good", at)
    for _ in range(30):
        with socket.create_connection(("127.0.0.1", ROUTER)) as s:
            s.sendall(b"this is not TLS\r\n\r\n")
    start = time.monotonic()
    assert connects(pki, "good", at) and time.monotonic() - start < 1.5      # the official router waits 0.1 s for each of the 30
