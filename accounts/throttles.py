"""Scoped API rate limits for authentication and account recovery."""

from rest_framework.throttling import ScopedRateThrottle


class LoginRateThrottle(ScopedRateThrottle):
    """Apply the login-specific rate limit."""

    scope = "login"


class OTPRateThrottle(ScopedRateThrottle):
    """Apply the OTP-specific rate limit."""

    scope = "otp"


class PasswordResetRateThrottle(ScopedRateThrottle):
    """Apply the password-reset-specific rate limit."""

    scope = "password_reset"


class RegisterRateThrottle(ScopedRateThrottle):
    """Apply the registration-specific rate limit."""

    scope = "register"
