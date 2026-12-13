"""Email OTP creation, delivery, throttling, and atomic verification services."""

import secrets
import smtplib
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core import mail
from django.core.mail import EmailMessage
from django.db import transaction
from django.utils import timezone

from accounts.models import EmailOTP, MyUser

OTP_LENGTH = 6
OTP_LIFETIME = timedelta(minutes=5)
OTP_RESEND_COOLDOWN = timedelta(seconds=60)
OTP_MAX_ATTEMPTS = 5


class EmailDeliveryError(Exception):
    """Raised when an email backend cannot deliver an account message."""


def send_account_email(*, subject, body, recipient):
    """Deliver an account message through the configured email backend.

    Keeping delivery behind one function makes it possible to replace email
    with an SMS or another notification gateway without changing callers.
    """
    message = EmailMessage(
        subject=subject,
        body=body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[recipient],
    )
    try:
        if hasattr(mail, "mailers"):
            return mail.mailers["default"].send_messages([message])
        return message.send(fail_silently=False)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("The account email could not be delivered.") from exc


def issue_email_otp(user: MyUser, purpose: str) -> EmailOTP:
    """Invalidate previous codes and send a new, hashed six-digit OTP."""
    code = f"{secrets.randbelow(10**OTP_LENGTH):0{OTP_LENGTH}d}"
    now = timezone.now()
    with transaction.atomic():
        EmailOTP.objects.filter(
            user=user,
            purpose=purpose,
            is_used=False,
        ).update(is_used=True)
        otp = EmailOTP.objects.create(
            user=user,
            purpose=purpose,
            code_hash=make_password(code),
            expires_at=now + OTP_LIFETIME,
        )

    subject = (
        "Verify your ShareBondhon account"
        if purpose == EmailOTP.Purpose.REGISTER
        else "Reset your ShareBondhon password"
    )
    send_account_email(
        subject=subject,
        body=f"Your verification code is {code}. It expires in 5 minutes.",
        recipient=user.email,
    )
    return otp


def resend_email_otp(user: MyUser, purpose: str) -> bool:
    """Send a new OTP only when the latest code is past the resend cooldown."""
    latest = EmailOTP.objects.filter(user=user, purpose=purpose).first()
    if latest and timezone.now() - latest.created_at < OTP_RESEND_COOLDOWN:
        return False
    issue_email_otp(user, purpose)
    return True


@transaction.atomic
def verify_email_otp(user: MyUser, purpose: str, code: str) -> bool:
    """Verify one OTP while holding its row lock and count failed attempts."""
    otp = (
        EmailOTP.objects.select_for_update()
        .filter(user=user, purpose=purpose, is_used=False)
        .order_by("-created_at")
        .first()
    )
    if otp is None:
        return False

    now = timezone.now()
    if otp.expires_at <= now or otp.attempts >= OTP_MAX_ATTEMPTS:
        otp.is_used = True
        otp.save(update_fields=["is_used"])
        return False

    if not check_password(code, otp.code_hash):
        otp.attempts += 1
        if otp.attempts >= OTP_MAX_ATTEMPTS:
            otp.is_used = True
        otp.save(update_fields=["attempts", "is_used"])
        return False

    otp.is_used = True
    otp.save(update_fields=["is_used"])
    return True
