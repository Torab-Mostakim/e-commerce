"""Reusable response definitions for documented API errors."""

from rest_framework import serializers
from drf_spectacular.utils import OpenApiExample, OpenApiResponse


class ErrorResponseSerializer(serializers.Serializer):
    """Common error payload returned by Django REST Framework."""

    detail = serializers.CharField()
    wait = serializers.FloatField(required=False)


COMMON_ERROR_RESPONSES = {
    400: OpenApiResponse(
        response=ErrorResponseSerializer,
        description="Invalid request.",
        examples=[
            OpenApiExample(
                "Bad request",
                value={"detail": "The submitted data is invalid."},
                response_only=True,
                status_codes=["400"],
            )
        ],
    ),
    401: OpenApiResponse(
        response=ErrorResponseSerializer,
        description="Authentication failed.",
        examples=[
            OpenApiExample(
                "Unauthorized",
                value={"detail": "Invalid email or password."},
                response_only=True,
                status_codes=["401"],
            )
        ],
    ),
    403: OpenApiResponse(
        response=ErrorResponseSerializer,
        description="The account is not permitted to perform this action.",
        examples=[
            OpenApiExample(
                "Forbidden",
                value={"detail": "Email verification is required."},
                response_only=True,
                status_codes=["403"],
            )
        ],
    ),
    429: OpenApiResponse(
        response=ErrorResponseSerializer,
        description="Request rate limit exceeded.",
        examples=[
            OpenApiExample(
                "Rate limited",
                value={"detail": "Request was throttled.", "wait": 60.0},
                response_only=True,
                status_codes=["429"],
            )
        ],
    ),
}
