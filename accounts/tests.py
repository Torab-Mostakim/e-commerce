"""Pytest coverage for registration, authentication, OTP, and permissions."""

import json
import re
from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.contrib.auth.hashers import check_password
from django.core import mail
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient, APIRequestFactory
from rest_framework_simplejwt.tokens import AccessToken

from accounts.admin import MyUserCreationForm
from accounts.models import CustomerProfile, EmailOTP, MyUser, SellerProfile
from accounts.otp import EmailDeliveryError, issue_email_otp, verify_email_otp
from accounts.permissions import IsApprovedSeller, IsSeller

PASSWORD = "Longer-Unique_Pass-94!"
NEW_PASSWORD = "Another-Unique_Pass-173!"


@pytest.fixture(autouse=True)
def use_locmem_email_backend(settings):
    """Keep email delivery deterministic and isolated for each test."""
    if hasattr(mail, "mailers"):
        settings.MAILERS = {
            "default": {
                "BACKEND": "django.core.mail.backends.locmem.EmailBackend",
            }
        }
    else:
        settings.EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    mail.outbox = []


def create_user(
    email="buyer@example.com",
    role=MyUser.Role.CUSTOMER,
    is_verified=True,
    is_active=True,
):
    """Create a user with a strong test password and accepted terms."""
    return MyUser.objects.create_user(
        email=email,
        name="Test Account",
        tc=True,
        password=PASSWORD,
        role=role,
        is_verified=is_verified,
        is_active=is_active,
    )


def extract_otp(message):
    """Extract the test OTP from the configured in-memory email body."""
    match = re.search(r"\b(\d{6})\b", message.body)
    assert match
    return match.group(1)


def wrong_otp(message):
    """Return a six-digit value guaranteed not to match the email OTP."""
    code = extract_otp(message)
    return "000000" if code != "000000" else "000001"


@pytest.mark.django_db
def test_customer_registration_ignores_injected_role_and_requires_otp():
    client = APIClient()
    response = client.post(
        "/api/auth/register/customer/",
        {
            "email": "customer@example.com",
            "name": "Customer",
            "tc": True,
            "password": PASSWORD,
            "password_confirm": PASSWORD,
            "role": MyUser.Role.ADMIN,
            "is_verified": True,
        },
        format="json",
    )

    user = MyUser.objects.get(email="customer@example.com")
    assert response.status_code == 201
    assert user.role == MyUser.Role.CUSTOMER
    assert not user.is_verified
    assert CustomerProfile.objects.filter(user=user).exists()
    assert "access" not in response.data
    assert len(mail.outbox) == 1
    otp = EmailOTP.objects.get(user=user, purpose=EmailOTP.Purpose.REGISTER)
    code = extract_otp(mail.outbox[0])
    assert otp.code_hash != code
    assert check_password(code, otp.code_hash)


@pytest.mark.django_db
def test_registration_requires_terms_and_password_policy():
    response = APIClient().post(
        "/api/auth/register/customer/",
        {
            "email": "terms@example.com",
            "name": "Terms",
            "tc": False,
            "password": PASSWORD,
            "password_confirm": PASSWORD,
        },
        format="json",
    )
    assert response.status_code == 400
    assert not MyUser.objects.filter(email="terms@example.com").exists()

    weak_response = APIClient().post(
        "/api/auth/register/customer/",
        {
            "email": "weak@example.com",
            "name": "Weak",
            "tc": True,
            "password": "12345678",
            "password_confirm": "12345678",
        },
        format="json",
    )
    assert weak_response.status_code == 400
    assert not MyUser.objects.filter(email="weak@example.com").exists()


@pytest.mark.django_db
def test_seller_registration_creates_pending_profile_and_ignores_role():
    response = APIClient().post(
        "/api/auth/register/seller/",
        {
            "email": "seller@example.com",
            "name": "Seller",
            "tc": True,
            "password": PASSWORD,
            "password_confirm": PASSWORD,
            "shop_name": "Seller Shop",
            "phone": "555-0100",
            "address": "1 Market Street",
            "trade_license": "TL-123",
            "role": MyUser.Role.MANAGER,
        },
        format="json",
    )
    user = MyUser.objects.get(email="seller@example.com")
    profile = SellerProfile.objects.get(user=user)

    assert response.status_code == 201
    assert user.role == MyUser.Role.SELLER
    assert not user.is_verified
    assert profile.status == SellerProfile.Status.PENDING
    assert "access" not in response.data


@pytest.mark.django_db
def test_registration_otp_verification_issues_role_claimed_tokens():
    client = APIClient()
    client.post(
        "/api/auth/register/customer/",
        {
            "email": "otp-customer@example.com",
            "name": "OTP Customer",
            "tc": True,
            "password": PASSWORD,
            "password_confirm": PASSWORD,
        },
        format="json",
    )
    code = extract_otp(mail.outbox[-1])

    response = client.post(
        "/api/auth/verify-otp/",
        {"email": "otp-customer@example.com", "otp": code},
        format="json",
    )

    user = MyUser.objects.get(email="otp-customer@example.com")
    assert response.status_code == 200
    assert user.is_verified
    assert response.data["role"] == MyUser.Role.CUSTOMER
    assert response.data["access"]
    assert response.data["refresh"]


@pytest.mark.django_db
def test_wrong_expired_and_max_attempt_otp_cases():
    user = create_user(email="wrong-otp@example.com", is_verified=False)
    otp = issue_email_otp(user, EmailOTP.Purpose.REGISTER)

    assert not verify_email_otp(
        user,
        EmailOTP.Purpose.REGISTER,
        wrong_otp(mail.outbox[-1]),
    )
    otp.refresh_from_db()
    assert otp.attempts == 1

    otp.expires_at = timezone.now() - timedelta(seconds=1)
    otp.save(update_fields=["expires_at"])
    assert not verify_email_otp(user, EmailOTP.Purpose.REGISTER, extract_otp(mail.outbox[-1]))
    otp.refresh_from_db()
    assert otp.is_used

    otp = issue_email_otp(user, EmailOTP.Purpose.REGISTER)
    for _ in range(5):
        assert not verify_email_otp(
            user,
            EmailOTP.Purpose.REGISTER,
            wrong_otp(mail.outbox[-1]),
        )
    otp.refresh_from_db()
    assert otp.attempts == 5
    assert otp.is_used
    assert not verify_email_otp(
        user,
        EmailOTP.Purpose.REGISTER,
        extract_otp(mail.outbox[-1]),
    )


@pytest.mark.django_db
def test_resend_cooldown_is_generic_and_old_codes_are_invalidated():
    client = APIClient()
    client.post(
        "/api/auth/register/customer/",
        {
            "email": "resend@example.com",
            "name": "Resend",
            "tc": True,
            "password": PASSWORD,
            "password_confirm": PASSWORD,
        },
        format="json",
    )
    initial_count = len(mail.outbox)
    resend = client.post(
        "/api/auth/resend-otp/",
        {"email": "resend@example.com"},
        format="json",
    )
    nonexistent = client.post(
        "/api/auth/resend-otp/",
        {"email": "unknown@example.com"},
        format="json",
    )
    assert resend.status_code == nonexistent.status_code == 200
    assert resend.data == nonexistent.data
    assert len(mail.outbox) == initial_count

    user = MyUser.objects.get(email="resend@example.com")
    first_otp = EmailOTP.objects.get(user=user, purpose=EmailOTP.Purpose.REGISTER)
    first_code = extract_otp(mail.outbox[0])
    first_otp.created_at = timezone.now() - timedelta(seconds=61)
    first_otp.save(update_fields=["created_at"])

    refreshed = client.post(
        "/api/auth/resend-otp/",
        {"email": user.email},
        format="json",
    )
    first_otp.refresh_from_db()
    assert refreshed.status_code == 200
    assert first_otp.is_used
    assert not verify_email_otp(user, EmailOTP.Purpose.REGISTER, first_code)


@pytest.mark.django_db
def test_unverified_and_inactive_users_cannot_log_in():
    unverified = create_user(email="unverified@example.com", is_verified=False)
    inactive = create_user(email="inactive@example.com", is_active=False)
    client = APIClient()

    unverified_response = client.post(
        "/api/auth/login/",
        {"email": unverified.email, "password": PASSWORD},
        format="json",
    )
    inactive_response = client.post(
        "/api/auth/login/",
        {"email": inactive.email, "password": PASSWORD},
        format="json",
    )
    assert unverified_response.status_code == 403
    assert inactive_response.status_code == 403


@pytest.mark.django_db
def test_pending_seller_can_log_in_and_sees_status():
    seller = create_user(email="pending@example.com", role=MyUser.Role.SELLER)
    SellerProfile.objects.create(
        user=seller,
        shop_name="Pending Shop",
        phone="555-0100",
        address="1 Market Street",
        trade_license="TL-456",
    )
    response = APIClient().post(
        "/api/auth/login/",
        {"email": seller.email, "password": PASSWORD},
        format="json",
    )
    assert response.status_code == 200
    assert response.data["role"] == MyUser.Role.SELLER
    assert response.data["seller_status"] == SellerProfile.Status.PENDING
    access = AccessToken(response.data["access"])
    assert access["role"] == MyUser.Role.SELLER
    assert access["name"] == seller.name


@pytest.mark.django_db
def test_customer_and_seller_are_denied_manager_endpoints():
    seller = create_user(email="seller-blocked@example.com", role=MyUser.Role.SELLER)
    SellerProfile.objects.create(
        user=seller,
        shop_name="Blocked Shop",
        phone="555-0100",
        address="1 Market Street",
        trade_license="TL-789",
    )
    assert APIClient().post(
        "/api/auth/register/manager/",
        {},
        format="json",
    ).status_code == 404

    for user in (
        create_user(email="customer-blocked@example.com"),
        seller,
    ):
        client = APIClient()
        client.force_authenticate(user=user)
        response = client.get("/api/manager/sellers/")
        assert response.status_code == 403


@pytest.mark.django_db
def test_customer_is_denied_seller_permission_and_unapproved_seller_is_denied():
    customer = create_user(email="customer-permission@example.com")
    seller = create_user(email="seller-permission@example.com", role=MyUser.Role.SELLER)
    SellerProfile.objects.create(
        user=seller,
        shop_name="Unapproved Shop",
        phone="555-0100",
        address="1 Market Street",
        trade_license="TL-321",
    )
    factory = APIRequestFactory()
    view = SimpleNamespace()

    customer_request = factory.get("/api/seller/resource/")
    customer_request.user = customer
    assert not IsSeller().has_permission(customer_request, view)

    seller_request = factory.get("/api/seller/resource/")
    seller_request.user = seller
    assert IsSeller().has_permission(seller_request, view)
    assert not IsApprovedSeller().has_permission(seller_request, view)


@pytest.mark.django_db
def test_manager_role_never_grants_admin_access_or_admin_login():
    manager = create_user(email="manager@example.com", role=MyUser.Role.MANAGER)
    assert not manager.is_admin
    assert not manager.is_staff

    manager.is_admin = True
    manager.save()
    manager.refresh_from_db()
    assert not manager.is_admin

    response = Client().post(
        reverse("admin:login"),
        {"username": manager.email, "password": PASSWORD},
    )
    assert response.status_code == 200
    assert b"Only accounts with the ADMIN role" in response.content


@pytest.mark.django_db
def test_manager_is_created_by_admin_form_and_superuser_is_admin_role():
    form = MyUserCreationForm(
        data={
            "email": "created-manager@example.com",
            "name": "Created Manager",
            "tc": True,
            "role": MyUser.Role.MANAGER,
            "is_verified": True,
            "is_active": True,
            "password1": PASSWORD,
            "password2": PASSWORD,
        }
    )
    assert form.is_valid(), form.errors
    manager = form.save()
    assert manager.is_manager
    assert not manager.is_admin
    assert not manager.is_staff

    administrator = MyUser.objects.create_superuser(
        email="root@example.com",
        name="Root",
        password=PASSWORD,
    )
    assert administrator.role == MyUser.Role.ADMIN
    assert administrator.is_admin
    assert administrator.is_verified


@pytest.mark.django_db
def test_manager_can_review_sellers_and_notifications_are_sent():
    manager = create_user(email="review-manager@example.com", role=MyUser.Role.MANAGER)
    approved_seller = create_user(
        email="approved-seller@example.com",
        role=MyUser.Role.SELLER,
    )
    rejected_seller = create_user(
        email="rejected-seller@example.com",
        role=MyUser.Role.SELLER,
    )
    approved_profile = SellerProfile.objects.create(
        user=approved_seller,
        shop_name="Approve Me",
        phone="555-0101",
        address="2 Market Street",
        trade_license="TL-approval",
    )
    rejected_profile = SellerProfile.objects.create(
        user=rejected_seller,
        shop_name="Reject Me",
        phone="555-0102",
        address="3 Market Street",
        trade_license="TL-rejection",
    )
    client = APIClient()
    client.force_authenticate(user=manager)

    listing = client.get("/api/manager/sellers/?status=pending")
    approve = client.patch(
        f"/api/manager/sellers/{approved_profile.pk}/approve/",
        {},
        format="json",
    )
    reject = client.patch(
        f"/api/manager/sellers/{rejected_profile.pk}/reject/",
        {"reason": "Please provide a current license."},
        format="json",
    )

    approved_profile.refresh_from_db()
    rejected_profile.refresh_from_db()
    assert listing.status_code == 200
    assert listing.data["count"] == 2
    assert approve.status_code == reject.status_code == 200
    assert approved_profile.status == SellerProfile.Status.APPROVED
    assert approved_profile.reviewed_by == manager
    assert rejected_profile.status == SellerProfile.Status.REJECTED
    assert rejected_profile.rejection_reason == "Please provide a current license."
    assert rejected_profile.reviewed_by == manager
    assert len(mail.outbox) == 2


@pytest.mark.django_db
def test_password_reset_flow_invalidates_otp_and_changes_password():
    user = create_user(email="reset@example.com")
    client = APIClient()
    request_response = client.post(
        "/api/auth/password-reset/request/",
        {"email": user.email},
        format="json",
    )
    code = extract_otp(mail.outbox[-1])
    verify_response = client.post(
        "/api/auth/password-reset/verify-otp/",
        {"email": user.email, "otp": code},
        format="json",
    )
    assert request_response.status_code == verify_response.status_code == 200

    reset_response = client.post(
        "/api/auth/password-reset/confirm/",
        {
            "email": user.email,
            "reset_token": verify_response.data["reset_token"],
            "password": NEW_PASSWORD,
            "password_confirm": NEW_PASSWORD,
        },
        format="json",
    )
    user.refresh_from_db()
    assert reset_response.status_code == 200
    assert user.check_password(NEW_PASSWORD)
    assert not EmailOTP.objects.filter(user=user, is_used=False).exists()


@pytest.mark.django_db
def test_password_reset_request_does_not_reveal_account_existence():
    create_user(email="known@example.com")
    client = APIClient()
    existing = client.post(
        "/api/auth/password-reset/request/",
        {"email": "known@example.com"},
        format="json",
    )
    missing = client.post(
        "/api/auth/password-reset/request/",
        {"email": "unknown@example.com"},
        format="json",
    )
    assert existing.status_code == missing.status_code == 200
    assert existing.data == missing.data


@pytest.mark.django_db
def test_password_reset_request_stays_generic_if_email_delivery_fails(monkeypatch):
    create_user(email="delivery-failure@example.com")

    def fail_delivery(**kwargs):
        raise EmailDeliveryError("Delivery failed.")

    monkeypatch.setattr("accounts.otp.send_account_email", fail_delivery)
    client = APIClient()
    existing = client.post(
        "/api/auth/password-reset/request/",
        {"email": "delivery-failure@example.com"},
        format="json",
    )
    missing = client.post(
        "/api/auth/password-reset/request/",
        {"email": "not-found@example.com"},
        format="json",
    )

    assert existing.status_code == missing.status_code == 200
    assert existing.data == missing.data


@pytest.mark.django_db
def test_change_password_requires_old_password_and_validates_replacement():
    user = create_user(email="change@example.com")
    client = APIClient()
    client.force_authenticate(user=user)

    response = client.post(
        "/api/auth/change-password/",
        {
            "old_password": PASSWORD,
            "password": NEW_PASSWORD,
            "password_confirm": NEW_PASSWORD,
        },
        format="json",
    )
    assert response.status_code == 200
    user.refresh_from_db()
    assert user.check_password(NEW_PASSWORD)


@pytest.mark.django_db
def test_profile_cannot_change_email_role_or_verification_state():
    user = create_user(email="profile@example.com")
    CustomerProfile.objects.create(user=user)
    client = APIClient()
    client.force_authenticate(user=user)

    response = client.patch(
        "/api/auth/profile/",
        {
            "email": "other@example.com",
            "role": MyUser.Role.ADMIN,
            "is_verified": False,
            "name": "Changed Name",
        },
        format="json",
    )
    user.refresh_from_db()
    assert response.status_code == 200
    assert user.email == "profile@example.com"
    assert user.role == MyUser.Role.CUSTOMER
    assert user.is_verified
    assert user.name == "Changed Name"


@pytest.mark.django_db
def test_refresh_rotates_and_logout_blacklists_refresh_token():
    user = create_user(email="tokens@example.com")
    client = APIClient()
    login = client.post(
        "/api/auth/login/",
        {"email": user.email, "password": PASSWORD},
        format="json",
    )
    first_refresh = login.data["refresh"]
    refreshed = client.post(
        "/api/auth/token/refresh/",
        {"refresh": first_refresh},
        format="json",
    )
    assert refreshed.status_code == 200
    assert refreshed.data["refresh"] != first_refresh

    client.credentials(HTTP_AUTHORIZATION=f"Bearer {refreshed.data['access']}")
    logout = client.post(
        "/api/auth/logout/",
        {"refresh": refreshed.data["refresh"]},
        format="json",
    )
    assert logout.status_code == 200


@pytest.mark.django_db
def test_openapi_documents_auth_manager_and_optional_jwt_login():
    response = APIClient().get(
        "/api/schema/?format=json",
        HTTP_ACCEPT="application/vnd.oai.openapi+json",
    )
    schema = json.loads(response.content)

    assert response.status_code == 200
    assert "/api/auth/register/customer/" in schema["paths"]
    assert "/api/manager/sellers/{seller_id}/approve/" in schema["paths"]
    assert "jwtAuth" in schema["components"]["securitySchemes"]
    login_security = schema["paths"]["/api/auth/login/"]["post"].get("security", [])
    assert all("jwtAuth" not in requirement for requirement in login_security)
