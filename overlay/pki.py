"""Offline demo CA and node certificates bound to persistent Ed25519 identities.

Runtime nodes do not get the CA private key. Admission is controlled by the
operator who runs the provisioning tool, not by accepting self-signed peers.
"""
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .identity import Identity, node_id

NODE_URI_PREFIX = "urn:secure-p2p:node:"


def raw_public(key):
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("certificate public key must be Ed25519")
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def private_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def atomic_bytes(path, data, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    name = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".tls-", dir=path.parent)
        name = Path(tmp)
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if name is not None and name.exists():
            name.unlink()


def cert_bytes(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def read_certificate(path):
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def identity_from_certificate(cert):
    pub = raw_public(cert.public_key())
    nid = node_id(pub)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    uris = names.get_values_for_type(x509.UniformResourceIdentifier)
    if uris != [NODE_URI_PREFIX + nid]:
        raise ValueError("certificate URI does not match NodeID")
    if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError("CA certificate cannot be a node certificate")
    return nid, pub.hex()


class Authority:
    def __init__(self, path, key, cert):
        self.path, self.key, self.cert = Path(path), key, cert

    @classmethod
    def load_or_create(cls, directory):
        path = Path(directory)
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        key_path, cert_path = path / "ca.key", path / "ca.crt"
        if key_path.exists() != cert_path.exists():
            raise ValueError("incomplete CA state; restore it rather than silently replacing trust")
        if key_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            cert = read_certificate(cert_path)
            if (not isinstance(key, Ed25519PrivateKey)
                    or raw_public(key.public_key()) != raw_public(cert.public_key())
                    or not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca):
                raise ValueError("CA key/certificate mismatch")
            return cls(path, key, cert)
        key = Ed25519PrivateKey.generate()
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Secure P2P educational CA")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False, key_agreement=False,
                    key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
                .sign(key, None))
        atomic_bytes(key_path, private_pem(key))
        atomic_bytes(cert_path, cert_bytes(cert), 0o644)
        return cls(path, key, cert)

    def issue(self, directory, host):
        """Operator provisions the identity's leaf for one concrete IP."""
        identity = Identity.load_or_create(directory)
        directory = Path(directory)
        ip = ipaddress.ip_address(host)
        now = datetime.now(timezone.utc)
        if self.cert.not_valid_after_utc <= now + timedelta(hours=1):
            raise ValueError("CA expired or near expiration")
        leaf = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity.node_id)]))
                .issuer_name(self.cert.subject).public_key(identity.private.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(min(now + timedelta(days=30), self.cert.not_valid_after_utc))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip),
                    x509.UniformResourceIdentifier(NODE_URI_PREFIX + identity.node_id)]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                    ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False, key_agreement=False,
                    key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(identity.private.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False)
                .sign(self.key, None))
        # Provisioning is performed while the target node is stopped.
        # Only the public CA certificate is copied to runtime state.
        atomic_bytes(directory / "tls.key", private_pem(identity.private))
        atomic_bytes(directory / "node.crt", cert_bytes(leaf), 0o644)
        atomic_bytes(directory / "ca.crt", cert_bytes(self.cert), 0o644)
        return identity
