import uuid
from django.db import models
from django.contrib.auth.models import AbstractUser, BaseUserManager

# 1. The Custom Manager to handle email-based creation
class CustomUserManager(BaseUserManager):
    def create_user(self, email, password=None, **extra_fields):
        if not email:
            raise ValueError('The Email field must be set')
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        extra_fields.setdefault('is_staff', True)
        extra_fields.setdefault('is_superuser', True)
        return self.create_user(email, password, **extra_fields)

# 2. The User Model
class CustomUser(AbstractUser):
    username = None  # Completely remove the username field
    email = models.EmailField('email address', unique=True)
    
    # AbstractUser already includes is_active, is_staff, and is_superuser
    # so we don't need to redefine them manually.

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = [] # Email & Password are required by default

    objects = CustomUserManager() # Link the manager

    def __str__(self):
        return self.email

# 3. The Workspace (Tenant) Model
class Workspace(models.Model):
    # Security: Use UUIDs for tenants so they are unguessable
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    
    # The Relationship: One User can own Many Workspaces
    owner = models.ForeignKey(CustomUser, on_delete=models.CASCADE, related_name='owned_workspaces')
    
    # Audit timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return self.name

class APIKey(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    workspace = models.ForeignKey(Workspace, on_delete=models.CASCADE, related_name='api_keys')
    name = models.CharField(max_length=255)
    prefix = models.CharField(max_length=32, unique=True, db_index=True)
    key_hash = models.CharField(max_length=64)
    is_active = models.BooleanField(default=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.name} ({self.prefix})"
