import secrets
import hashlib
def create_api_key(workspace, name, expires_at=None):
    return secrets.token_urlsafe(32)
    

def hash_api_key(raw_key:str, stored_hash:str | None = None):
    computed_hash = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
    if stored_hash is None:
        return computed_hash
    return (secrets.compare_digest(computed_hash,stored_hash), raw_key)



