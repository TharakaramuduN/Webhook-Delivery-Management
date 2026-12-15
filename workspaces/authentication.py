from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed

from workspaces.models import APIKey
from workspaces.services import hash_api_key


class CustomAuthentication(BaseAuthentication):
    """Authenticate requests using an API key passed in the X-API-Key header."""

    header_name = "X-API-Key"

    def authenticate(self, request):
        raw_key = self._extract_key(request)
        if raw_key is None:
            return None

        key_hash = hash_api_key(raw_key)
        try:
            api_key = APIKey.objects.select_related(
                "workspace", "workspace__owner"
            ).get(key_hash=key_hash)
        except APIKey.DoesNotExist:
            raise AuthenticationFailed("Invalid API key.")

        is_valid_hash, _ = hash_api_key(raw_key, api_key.key_hash)
        if not is_valid_hash:
            raise AuthenticationFailed("Invalid API key.")

        if not api_key.is_active:
            raise AuthenticationFailed("API key is inactive.")

        now = timezone.now()
        if api_key.expires_at is not None and api_key.expires_at <= now:
            raise AuthenticationFailed("API key has expired.")

        user = api_key.workspace.owner
        if not user.is_active:
            raise AuthenticationFailed("User account is inactive.")

        APIKey.objects.filter(pk=api_key.pk).update(last_used_at=now)
        api_key.last_used_at = now

        return (user, api_key)

    def authenticate_header(self, request):
        return self.header_name

    def _extract_key(self, request):
        auth_header = request.headers.get(self.header_name)
        if auth_header is None:
            return None

        raw_key = auth_header.strip()
        if not raw_key:
            return None

        parts = raw_key.split(None, 1)
        if parts[0].lower() == "bearer":
            if len(parts) < 2 or not parts[1].strip():
                raise AuthenticationFailed("Invalid API key.")
            raw_key = parts[1].strip()

        return raw_key