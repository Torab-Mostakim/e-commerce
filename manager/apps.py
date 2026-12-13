"""Django application configuration for seller review APIs."""

from django.apps import AppConfig


class ManagerConfig(AppConfig):
    """Configure manager-only seller review endpoints."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "manager"
