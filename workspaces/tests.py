from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from workspaces.models import Workspace
from workspaces.services import create_api_key, hash_api_key

User = get_user_model()
WORKSPACE_ME_URL = "/api/v1/workspaces/me/"


@pytest.fixture
def api_client():
    return APIClient()


@pytest.fixture
def workspace_owner(db):
    return User.objects.create_user(
        email="owner@example.com",
        password="strong-password-123",
    )


@pytest.fixture
def workspace(workspace_owner):
    return Workspace.objects.create(
        name="Production Workspace",
        owner=workspace_owner,
    )


@pytest.mark.django_db
def test_missing_api_key_returns_401(api_client):
    response = api_client.get(WORKSPACE_ME_URL)
    assert response.status_code == 401


@pytest.mark.django_db
def test_invalid_api_key_returns_401(api_client):
    response = api_client.get(
        WORKSPACE_ME_URL,
        HTTP_X_API_KEY="whk_000000000000_nonexistent_secret",
    )
    assert response.status_code == 401


@pytest.mark.django_db
def test_tampered_api_key_returns_401(api_client, workspace):
    api_key, raw_key = create_api_key(workspace, name="Production Backend")
    assert api_key.key_hash == hash_api_key(raw_key)
    assert api_key.key_hash != raw_key

    tampered_key = f"{raw_key[:-4]}XXXX"
    response = api_client.get(
        WORKSPACE_ME_URL,
        HTTP_X_API_KEY=tampered_key,
    )
    assert response.status_code == 401


@pytest.mark.django_db
def test_inactive_api_key_returns_401(api_client, workspace):
    api_key, raw_key = create_api_key(workspace, name="Revoked Key")
    api_key.is_active = False
    api_key.save(update_fields=["is_active"])

    response = api_client.get(
        WORKSPACE_ME_URL,
        HTTP_X_API_KEY=raw_key,
    )
    assert response.status_code == 401


@pytest.mark.django_db
def test_expired_api_key_returns_401(api_client, workspace):
    _, raw_key = create_api_key(
        workspace,
        name="Expired Key",
        expires_at=timezone.now() - timedelta(minutes=5),
    )

    response = api_client.get(
        WORKSPACE_ME_URL,
        HTTP_X_API_KEY=raw_key,
    )
    assert response.status_code == 401


@pytest.mark.django_db
def test_valid_api_key_returns_workspace_details(api_client, workspace):
    api_key, raw_key = create_api_key(
        workspace,
        name="Production Backend",
        expires_at=timezone.now() + timedelta(days=30),
    )
    assert api_key.last_used_at is None

    response = api_client.get(
        WORKSPACE_ME_URL,
        HTTP_X_API_KEY=raw_key,
    )
    assert response.status_code == 200
    assert response.json() == {
        "id": str(workspace.id),
        "name": workspace.name,
    }

    api_key.refresh_from_db()
    assert api_key.last_used_at is not None
