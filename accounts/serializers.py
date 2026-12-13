"""Request and response serializers for account and profile APIs."""

from django.contrib.auth import password_validation
from django.contrib.auth.tokens import PasswordResetTokenGenerator
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from rest_framework import serializers

from accounts.models import CustomerProfile, EmailOTP, MyUser, SellerProfile


class CustomerProfileSerializer(serializers.ModelSerializer):
    """Publicly editable customer contact fields."""

    class Meta:
        model = CustomerProfile
        fields = ["phone", "address"]


class SellerProfileSerializer(serializers.ModelSerializer):
    """Seller profile fields with manager-controlled review fields read-only."""

    class Meta:
        model = SellerProfile
        fields = [
            "shop_name",
            "phone",
            "address",
            "trade_license",
            "drug_license",
            "status",
            "rejection_reason",
            "reviewed_at",
        ]
        read_only_fields = ["status", "rejection_reason", "reviewed_at"]


class RegistrationSerializer(serializers.Serializer):
    """Validate shared registration fields without performing side effects."""

    email = serializers.EmailField()
    name = serializers.CharField(max_length=255)
    tc = serializers.BooleanField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)
    password_confirm = serializers.CharField(write_only=True, trim_whitespace=False)

    role = MyUser.Role.CUSTOMER

    def validate_tc(self, value):
        """Require affirmative terms acceptance for new registrations."""
        if value is not True:
            raise serializers.ValidationError("You must accept the terms and conditions.")
        return value

    def validate_password(self, value):
        """Apply the configured Django password validators."""
        try:
            password_validation.validate_password(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages)) from exc
        return value

    def validate(self, attrs):
        """Check password confirmation while keeping validation side-effect free."""
        if attrs["password"] != attrs["password_confirm"]:
            raise serializers.ValidationError(
                {"password_confirm": "Passwords do not match."}
            )
        return attrs

    @transaction.atomic
    def create(self, validated_data):
        """Create a role-fixed user and corresponding profile atomically."""
        validated_data.pop("password_confirm")
        user = MyUser.objects.create_user(
            email=validated_data.pop("email"),
            name=validated_data.pop("name"),
            tc=validated_data.pop("tc"),
            password=validated_data.pop("password"),
            role=self.role,
            is_verified=False,
        )
        self.create_profile(user, validated_data)
        return user

    def create_profile(self, user, profile_data):
        """Create the profile belonging to this registration serializer."""
        raise NotImplementedError


class CustomerRegistrationSerializer(RegistrationSerializer):
    """Register a customer without accepting a role from request data."""

    phone = serializers.CharField(max_length=32, required=False, allow_blank=True)
    address = serializers.CharField(required=False, allow_blank=True)

    def create_profile(self, user, profile_data):
        CustomerProfile.objects.create(user=user, **profile_data)


class SellerRegistrationSerializer(RegistrationSerializer):
    """Register a pending seller with required business details."""

    role = MyUser.Role.SELLER
    shop_name = serializers.CharField(max_length=255)
    phone = serializers.CharField(max_length=32)
    address = serializers.CharField()
    trade_license = serializers.CharField(max_length=255)
    drug_license = serializers.CharField(max_length=255, required=False, allow_blank=True)

    def create_profile(self, user, profile_data):
        SellerProfile.objects.create(
            user=user,
            status=SellerProfile.Status.PENDING,
            **profile_data,
        )


class EmailSerializer(serializers.Serializer):
    """Validate an email address used by public account operations."""

    email = serializers.EmailField()


class OTPVerificationSerializer(EmailSerializer):
    """Validate the six-digit OTP input shape."""

    otp = serializers.RegexField(r"^\d{6}$")


class LoginSerializer(EmailSerializer):
    """Validate email and password supplied to the unified login endpoint."""

    password = serializers.CharField(write_only=True, trim_whitespace=False)


class LoginResponseSerializer(serializers.Serializer):
    """Shape of a successful login or OTP-verification response."""

    access = serializers.CharField()
    refresh = serializers.CharField()
    role = serializers.ChoiceField(choices=MyUser.Role.choices)
    seller_status = serializers.ChoiceField(
        choices=SellerProfile.Status.choices,
        required=False,
    )


class MessageResponseSerializer(serializers.Serializer):
    """Simple message response returned by account operations."""

    message = serializers.CharField()


class ProfileSerializer(serializers.ModelSerializer):
    """Represent a user and allow updates only to their own profile fields."""

    customer_profile = CustomerProfileSerializer(required=False)
    seller_profile = SellerProfileSerializer(required=False)

    class Meta:
        model = MyUser
        fields = [
            "id",
            "email",
            "name",
            "role",
            "is_verified",
            "customer_profile",
            "seller_profile",
        ]
        read_only_fields = ["id", "email", "role", "is_verified"]

    def validate(self, attrs):
        """Prevent cross-role profile writes."""
        user = self.instance
        if user and user.is_customer and "seller_profile" in attrs:
            raise serializers.ValidationError(
                {"seller_profile": "Customers cannot update seller details."}
            )
        if user and user.is_seller and "customer_profile" in attrs:
            raise serializers.ValidationError(
                {"customer_profile": "Sellers cannot update customer details."}
            )
        return attrs

    def update(self, instance, validated_data):
        """Update account and nested role-specific profile data."""
        customer_data = validated_data.pop("customer_profile", None)
        seller_data = validated_data.pop("seller_profile", None)
        for field, value in validated_data.items():
            setattr(instance, field, value)
        instance.save()

        if customer_data is not None and instance.is_customer:
            CustomerProfile.objects.update_or_create(
                user=instance,
                defaults=customer_data,
            )
        if seller_data is not None and instance.is_seller:
            SellerProfile.objects.filter(user=instance).update(**seller_data)
        return instance


class ChangePasswordSerializer(serializers.Serializer):
    """Validate a current password and its replacement."""

    old_password = serializers.CharField(write_only=True, trim_whitespace=False)
    password = serializers.CharField(write_only=True, trim_whitespace=False)
    password_confirm = serializers.CharField(write_only=True, trim_whitespace=False)

    def validate(self, attrs):
        """Check old credentials, confirmation, and password policy."""
        user = self.context["request"].user
        if not user.check_password(attrs["old_password"]):
            raise serializers.ValidationError(
                {"old_password": "The current password is incorrect."}
            )
        if attrs["password"] != attrs["password_confirm"]:
            raise serializers.ValidationError(
                {"password_confirm": "Passwords do not match."}
            )
        try:
            password_validation.validate_password(attrs["password"], user=user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(
                {"password": list(exc.messages)}
            ) from exc
        return attrs


class LogoutSerializer(serializers.Serializer):
    """Validate a refresh token submitted for blacklist logout."""

    refresh = serializers.CharField()


class RefreshTokenRequestSerializer(serializers.Serializer):
    """Validate refresh-token requests in the OpenAPI contract."""

    refresh = serializers.CharField()


class RefreshTokenResponseSerializer(serializers.Serializer):
    """Represent rotated access and refresh tokens."""

    access = serializers.CharField()
    refresh = serializers.CharField(required=False)


class PasswordResetVerifySerializer(OTPVerificationSerializer):
    """Request the one-time signed reset token after OTP verification."""


class PasswordResetConfirmSerializer(serializers.Serializer):
    """Validate and apply a password reset authorized by an OTP-derived token."""

    email = serializers.EmailField()
    reset_token = serializers.CharField()
    password = serializers.CharField(write_only=True, trim_whitespace=False)
    password_confirm = serializers.CharField(write_only=True, trim_whitespace=False)

    def validate(self, attrs):
        """Validate reset authorization and the replacement password."""
        user = MyUser.objects.filter(email__iexact=attrs["email"]).first()
        token_generator = PasswordResetTokenGenerator()
        if not user or not token_generator.check_token(user, attrs["reset_token"]):
            raise serializers.ValidationError(
                {"reset_token": "The password reset authorization is invalid or expired."}
            )
        if attrs["password"] != attrs["password_confirm"]:
            raise serializers.ValidationError(
                {"password_confirm": "Passwords do not match."}
            )
        try:
            password_validation.validate_password(attrs["password"], user=user)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(
                {"password": list(exc.messages)}
            ) from exc
        attrs["user"] = user
        return attrs

    @transaction.atomic
    def create(self, validated_data):
        """Set the new password and invalidate all outstanding email codes."""
        user = validated_data["user"]
        user.set_password(validated_data["password"])
        user.save(update_fields=["password", "last_login", "updated_at"])
        EmailOTP.objects.filter(user=user, is_used=False).update(is_used=True)
        return user
