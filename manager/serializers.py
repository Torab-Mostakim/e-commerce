"""Serializers for manager seller review endpoints."""

from rest_framework import serializers

from accounts.models import SellerProfile


class SellerReviewSerializer(serializers.Serializer):
    """Require a reason when a manager rejects a seller application."""

    reason = serializers.CharField(max_length=2000, trim_whitespace=True)

    def validate_reason(self, value):
        """Reject empty or whitespace-only rejection reasons."""
        if not value.strip():
            raise serializers.ValidationError("A rejection reason is required.")
        return value


class ReviewedSellerSerializer(serializers.ModelSerializer):
    """Expose seller profile details and the associated user identity."""

    email = serializers.EmailField(source="user.email", read_only=True)
    name = serializers.CharField(source="user.name", read_only=True)
    is_verified = serializers.BooleanField(source="user.is_verified", read_only=True)

    class Meta:
        model = SellerProfile
        fields = [
            "id",
            "email",
            "name",
            "is_verified",
            "shop_name",
            "phone",
            "address",
            "trade_license",
            "drug_license",
            "status",
            "rejection_reason",
            "reviewed_at",
            "created_at",
            "updated_at",
        ]


class SellerPageSerializer(serializers.Serializer):
    """Represent the paginated manager seller-list response."""

    count = serializers.IntegerField()
    next = serializers.URLField(allow_null=True)
    previous = serializers.URLField(allow_null=True)
    results = ReviewedSellerSerializer(many=True)
