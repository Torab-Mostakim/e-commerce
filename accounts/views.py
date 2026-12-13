"""Authentication, verification, profile, and account-recovery API views."""

import logging

from django.contrib.auth.tokens import PasswordResetTokenGenerator
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenRefreshView
from drf_spectacular.utils import extend_schema

from accounts.models import EmailOTP, MyUser, SellerProfile
from accounts.otp import (
    EmailDeliveryError,
    issue_email_otp,
    resend_email_otp,
    verify_email_otp,
)
from accounts.permissions import IsVerifiedActive
from accounts.schema import COMMON_ERROR_RESPONSES
from accounts.serializers import (
    ChangePasswordSerializer,
    CustomerRegistrationSerializer,
    EmailSerializer,
    LoginResponseSerializer,
    LoginSerializer,
    LogoutSerializer,
    MessageResponseSerializer,
    OTPVerificationSerializer,
    PasswordResetConfirmSerializer,
    PasswordResetVerifySerializer,
    ProfileSerializer,
    RefreshTokenRequestSerializer,
    RefreshTokenResponseSerializer,
    SellerRegistrationSerializer,
)
from accounts.throttles import (
    LoginRateThrottle,
    OTPRateThrottle,
    PasswordResetRateThrottle,
    RegisterRateThrottle,
)


GENERIC_OTP_MESSAGE = (
    "If the account is eligible, a verification code has been sent."
)
GENERIC_RESET_MESSAGE = (
    "If an account exists for this email, password reset instructions have been sent."
)
logger = logging.getLogger(__name__)


def build_token_response(user):
    """Create JWTs with the user's role and display name as custom claims."""
    refresh = RefreshToken.for_user(user)
    refresh["role"] = user.role
    refresh["name"] = user.name
    response = {
        "access": str(refresh.access_token),
        "refresh": str(refresh),
        "role": user.role,
    }
    if user.is_seller:
        seller = SellerProfile.objects.filter(user=user).first()
        response["seller_status"] = (
            seller.status if seller else SellerProfile.Status.PENDING
        )
    return response


class RegisterCustomerView(APIView):
    """Create a customer account and send its verification OTP."""

    permission_classes = [AllowAny]
    throttle_classes = [RegisterRateThrottle]
    serializer_class = CustomerRegistrationSerializer

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Register a customer",
        description="Creates an unverified customer and sends a five-minute email OTP. No JWT is issued.",
        request=CustomerRegistrationSerializer,
        responses={201: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = self.serializer_class(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        issue_email_otp(user, EmailOTP.Purpose.REGISTER)
        return Response(
            {"message": "Registration successful. Verify your email to continue."},
            status=status.HTTP_201_CREATED,
        )


class RegisterSellerView(RegisterCustomerView):
    """Create a pending seller account and send its verification OTP."""

    serializer_class = SellerRegistrationSerializer

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Register a seller",
        description="Creates an unverified seller with a pending SellerProfile. Manager approval is separate from email verification.",
        request=SellerRegistrationSerializer,
        responses={201: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = self.serializer_class(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        issue_email_otp(user, EmailOTP.Purpose.REGISTER)
        return Response(
            {"message": "Registration successful. Verify your email to continue."},
            status=status.HTTP_201_CREATED,
        )


class VerifyOTPView(APIView):
    """Verify a registration OTP and issue JWTs after successful verification."""

    permission_classes = [AllowAny]
    throttle_classes = [OTPRateThrottle]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Verify an email OTP",
        description="Consumes a registration OTP and returns role-aware JWT tokens.",
        request=OTPVerificationSerializer,
        responses={200: LoginResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = OTPVerificationSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = MyUser.objects.filter(
            email__iexact=serializer.validated_data["email"],
        ).first()
        if not user or user.is_verified:
            return Response(
                {"detail": "The verification code is invalid or expired."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not verify_email_otp(
            user,
            EmailOTP.Purpose.REGISTER,
            serializer.validated_data["otp"],
        ):
            return Response(
                {"detail": "The verification code is invalid or expired."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        user.is_verified = True
        user.save(update_fields=["is_verified", "updated_at"])
        return Response(build_token_response(user), status=status.HTTP_200_OK)


class ResendOTPView(APIView):
    """Resend registration OTP while keeping account existence confidential."""

    permission_classes = [AllowAny]
    throttle_classes = [OTPRateThrottle]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Resend a verification OTP",
        description="Resends an OTP only for eligible unverified accounts and enforces a 60-second cooldown.",
        request=EmailSerializer,
        responses={200: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = MyUser.objects.filter(
            email__iexact=serializer.validated_data["email"],
            is_verified=False,
            is_active=True,
        ).first()
        if user:
            try:
                resend_email_otp(user, EmailOTP.Purpose.REGISTER)
            except EmailDeliveryError:
                logger.exception("Unable to deliver registration OTP for user_id=%s", user.pk)
        return Response({"message": GENERIC_OTP_MESSAGE}, status=status.HTTP_200_OK)


class LoginView(APIView):
    """Authenticate verified active users across all roles."""

    permission_classes = [AllowAny]
    throttle_classes = [LoginRateThrottle]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Log in",
        description="Authenticates any role using email and password. Sellers also receive their review status.",
        request=LoginSerializer,
        responses={200: LoginResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = MyUser.objects.filter(
            email__iexact=serializer.validated_data["email"],
        ).first()
        if not user or not user.check_password(serializer.validated_data["password"]):
            return Response(
                {"detail": "Invalid email or password."},
                status=status.HTTP_401_UNAUTHORIZED,
            )
        if not user.is_active:
            return Response(
                {"detail": "This account is inactive."},
                status=status.HTTP_403_FORBIDDEN,
            )
        if not user.is_verified:
            return Response(
                {"detail": "Email verification is required."},
                status=status.HTTP_403_FORBIDDEN,
            )
        return Response(build_token_response(user), status=status.HTTP_200_OK)


class RefreshTokenView(TokenRefreshView):
    """Rotate a refresh token and return a new access token."""

    permission_classes = [AllowAny]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Refresh JWT tokens",
        description="Rotates the refresh token and blacklists the previous token.",
        request=RefreshTokenRequestSerializer,
        responses={200: RefreshTokenResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request, *args, **kwargs):
        return super().post(request, *args, **kwargs)


class LogoutView(APIView):
    """Blacklist the authenticated user's refresh token."""

    permission_classes = [IsVerifiedActive]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Log out",
        description="Blacklists the supplied refresh token belonging to the authenticated user.",
        request=LogoutSerializer,
        responses={200: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            token = RefreshToken(serializer.validated_data["refresh"])
            if str(token.get("user_id")) != str(request.user.pk):
                raise TokenError("Token does not belong to the authenticated user.")
            token.blacklist()
        except TokenError:
            return Response(
                {"detail": "The refresh token is invalid."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response({"message": "Logged out successfully."}, status=status.HTTP_200_OK)


class ProfileView(APIView):
    """Return and partially update the authenticated user's role-specific profile."""

    permission_classes = [IsVerifiedActive]

    @extend_schema(
        tags=["Customer", "Seller"],
        summary="Get profile",
        description="Returns user details and the role-specific customer or seller profile.",
        responses={200: ProfileSerializer, **COMMON_ERROR_RESPONSES},
    )
    def get(self, request):
        return Response(ProfileSerializer(request.user).data, status=status.HTTP_200_OK)

    @extend_schema(
        tags=["Customer", "Seller"],
        summary="Update profile",
        description="Updates the name and role-specific profile fields; email, role, and verification state are read-only.",
        request=ProfileSerializer,
        responses={200: ProfileSerializer, **COMMON_ERROR_RESPONSES},
    )
    def patch(self, request):
        serializer = ProfileSerializer(
            request.user,
            data=request.data,
            partial=True,
        )
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(serializer.data, status=status.HTTP_200_OK)


class ChangePasswordView(APIView):
    """Change the authenticated user's password after checking the old password."""

    permission_classes = [IsVerifiedActive]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Change password",
        description="Requires the current password and validates the new password with Django's configured validators.",
        request=ChangePasswordSerializer,
        responses={200: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = ChangePasswordSerializer(
            data=request.data,
            context={"request": request},
        )
        serializer.is_valid(raise_exception=True)
        request.user.set_password(serializer.validated_data["password"])
        request.user.save(update_fields=["password", "last_login", "updated_at"])
        return Response(
            {"message": "Password changed successfully."},
            status=status.HTTP_200_OK,
        )


class PasswordResetRequestView(APIView):
    """Request a reset OTP using an account-enumeration-safe response."""

    permission_classes = [AllowAny]
    throttle_classes = [PasswordResetRateThrottle]

    @extend_schema(
        auth=[],
        tags=["Auth"],
        summary="Request password reset",
        description="Sends a reset OTP when the email belongs to an account; response content is identical otherwise.",
        request=EmailSerializer,
        responses={200: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = EmailSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = MyUser.objects.filter(
            email__iexact=serializer.validated_data["email"],
        ).first()
        if user:
            try:
                issue_email_otp(user, EmailOTP.Purpose.RESET)
            except EmailDeliveryError:
                logger.exception("Unable to deliver password reset OTP for user_id=%s", user.pk)
        return Response(
            {"message": GENERIC_RESET_MESSAGE},
            status=status.HTTP_200_OK,
        )


class PasswordResetVerifyOTPView(APIView):
    """Consume a password-reset OTP and issue a short-lived reset token."""

    permission_classes = [AllowAny]
    throttle_classes = [PasswordResetRateThrottle]

    @extend_schema(
        tags=["Auth"],
        summary="Verify password-reset OTP",
        description="Consumes a reset OTP and returns a token valid for five minutes for password confirmation.",
        request=PasswordResetVerifySerializer,
        responses={
            200: {"type": "object", "properties": {"reset_token": {"type": "string"}}},
            **COMMON_ERROR_RESPONSES,
        },
    )
    def post(self, request):
        serializer = PasswordResetVerifySerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = MyUser.objects.filter(
            email__iexact=serializer.validated_data["email"],
        ).first()
        if not user or not verify_email_otp(
            user,
            EmailOTP.Purpose.RESET,
            serializer.validated_data["otp"],
        ):
            return Response(
                {"detail": "The verification code is invalid or expired."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        token = PasswordResetTokenGenerator().make_token(user)
        return Response({"reset_token": token}, status=status.HTTP_200_OK)


class PasswordResetConfirmView(APIView):
    """Set a new password authorized by a verified reset OTP."""

    permission_classes = [AllowAny]
    throttle_classes = [PasswordResetRateThrottle]

    @extend_schema(
        tags=["Auth"],
        summary="Confirm password reset",
        description="Sets a policy-compliant password using the short-lived token issued after OTP verification.",
        request=PasswordResetConfirmSerializer,
        responses={200: MessageResponseSerializer, **COMMON_ERROR_RESPONSES},
    )
    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(
            {"message": "Password reset successfully."},
            status=status.HTTP_200_OK,
        )
