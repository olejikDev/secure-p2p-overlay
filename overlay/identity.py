"""Persistent Ed25519 identity; only the public key is sent to peers."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def node_id(public: bytes) -> str:
    if len(public) != 32:
        raise ValueError("Ed25519 public key must have 32 bytes")
    return hashlib.sha256(public).hexdigest()


@dataclass(frozen=True)
class Identity:
    private: Ed25519PrivateKey

    @property
    def public_key(self) -> bytes:
        return self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def node_id(self) -> str:
        return node_id(self.public_key)

    @classmethod
    def load_or_create(cls, directory):
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = directory / "identity.key"
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            key = Ed25519PrivateKey.generate()
            raw = key.private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            # Never overwrite an existing identity. Each running node must own
            # its state directory; an interrupted initial write fails closed.
            try:
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
                    file.write(raw)
                    file.flush()
                    os.fsync(file.fileno())
            except FileExistsError:
                raw = path.read_bytes()
        if len(raw) != 32:
            raise ValueError(f"Invalid identity key in {directory}; refusing regeneration")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))
