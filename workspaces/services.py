import hashlib
import secrets

from workspaces.models import APIKey

KEY_PREFIX_HEAD = "whk_"
KEY_PREFIX_RANDOM_BYTES = 6
KEY_PREFIX_LENGTH = len(KEY_PREFIX_HEAD) + KEY_PREFIX_RANDOM_BYTES * 2


def hash_api_key(raw_key: str) -> str:
    """Return the SHA-256 hex digest for a raw API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def extract_key_prefix(raw_key: str) -> str:
    """Extract the fixed-length lookup prefix from a raw API key."""
    if len(raw_key) < KEY_PREFIX_LENGTH:
        return ""
    return raw_key[:KEY_PREFIX_LENGTH]


def create_api_key(workspace, name: str, expires_at=None) -> tuple[APIKey, str]:
    """Generate, hash, and persist a new APIKey, returning (instance, raw_key)."""
    prefix = f"{KEY_PREFIX_HEAD}{secrets.token_hex(KEY_PREFIX_RANDOM_BYTES)}"
    raw_key = f"{prefix}_{secrets.token_urlsafe(32)}"
    api_key = APIKey.objects.create(
        workspace=workspace,
        name=name,
        prefix=prefix,
        key_hash=hash_api_key(raw_key),
        expires_at=expires_at,
    )
    return api_key, raw_key

