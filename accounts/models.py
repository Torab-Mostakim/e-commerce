"""Custom account, profile, and email-verification models."""

from django.contrib.auth.base_user import BaseUserManager
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.models import AbstractBaseUser
from django.db import models
from django.utils import timezone


class MyUserManager(BaseUserManager):
    """Create users using their email address as the unique identifier."""

    use_in_migrations = True

    def create_user(
        self,
        email,
        name,
        tc,
        password=None,
        role="CUSTOMER",
        is_verified=False,
        **extra_fields,
    ):
        """Create a user, hashing its password and defaulting to customer role."""
        if not email:
            raise ValueError("An email address is required.")
        if not name:
            raise ValueError("A name is required.")

        user = self.model(
            email=self.normalize_email(email),
            name=name,
            tc=tc,
            role=role,
            is_verified=is_verified,
            **extra_fields,
        )
        if password is not None:
            validate_password(password, user=user)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, name, tc=True, password=None, **extra_fields):
        """Create the sole administrative role used by Django's admin site."""
        extra_fields.pop("role", None)
        extra_fields.pop("is_verified", None)
        extra_fields["is_active"] = True
        return self.create_user(
            email=email,
            name=name,
            tc=tc,
            password=password,
            role=MyUser.Role.ADMIN,
            is_verified=True,
            **extra_fields,
        )


class MyUser(AbstractBaseUser):
    """Email-authenticated user with distinct customer, seller, and staff roles."""

    class Role(models.TextChoices):
        CUSTOMER = "CUSTOMER", "Customer"
        SELLER = "SELLER", "Seller"
        MANAGER = "MANAGER", "Manager"
        ADMIN = "ADMIN", "Admin"

    email = models.EmailField(max_length=255, unique=True)
    name = models.CharField(max_length=255)
    tc = models.BooleanField(default=False)
    role = models.CharField(
        max_length=10,
        choices=Role.choices,
        default=Role.CUSTOMER,
        db_index=True,
    )
    is_verified = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    is_admin = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = MyUserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["name", "tc"]

    class Meta:
        ordering = ["email"]

    def save(self, *args, **kwargs):
        """Keep admin access derived exclusively from the ADMIN role."""
        self.is_admin = self.role == self.Role.ADMIN
        super().save(*args, **kwargs)

    def __str__(self):
        return self.email

    @property
    def is_staff(self):
        """Grant Django admin staff status only to active admin-role users."""
        return self.is_admin and self.is_active

    @property
    def is_customer(self):
        """Return whether this account has the customer role."""
        return self.role == self.Role.CUSTOMER

    @property
    def is_seller(self):
        """Return whether this account has the seller role."""
        return self.role == self.Role.SELLER

    @property
    def is_manager(self):
        """Return whether this account has the manager role."""
        return self.role == self.Role.MANAGER

    def has_perm(self, perm, obj=None):
        """Limit Django permissions to active admin-role users."""
        return self.is_admin and self.is_active

    def has_module_perms(self, app_label):
        """Limit Django app-module access to active admin-role users."""
        return self.is_admin and self.is_active


class CustomerProfile(models.Model):
    """Contact and delivery details associated with a customer account."""

    user = models.OneToOneField(
        MyUser,
        on_delete=models.CASCADE,
        related_name="customer_profile",
    )
    phone = models.CharField(max_length=32, blank=True)
    address = models.TextField(blank=True)

    def __str__(self):
        return f"Customer profile: {self.user.email}"


class SellerProfile(models.Model):
    """Seller shop details and manager review state."""

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        APPROVED = "approved", "Approved"
        REJECTED = "rejected", "Rejected"

    user = models.OneToOneField(
        MyUser,
        on_delete=models.CASCADE,
        related_name="seller_profile",
    )
    shop_name = models.CharField(max_length=255)
    phone = models.CharField(max_length=32)
    address = models.TextField()
    trade_license = models.CharField(max_length=255)
    drug_license = models.CharField(max_length=255, blank=True)
    status = models.CharField(
        max_length=10,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    rejection_reason = models.TextField(blank=True)
    reviewed_by = models.ForeignKey(
        MyUser,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="reviewed_seller_profiles",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    reviewed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at", "id"]

    def __str__(self):
        return f"{self.shop_name} ({self.status})"


class EmailOTP(models.Model):
    """Hashed, expiring, single-use email verification or password reset code."""

    class Purpose(models.TextChoices):
        REGISTER = "register", "Registration"
        RESET = "reset", "Password reset"

    user = models.ForeignKey(
        MyUser,
        on_delete=models.CASCADE,
        related_name="email_otps",
    )
    purpose = models.CharField(max_length=10, choices=Purpose.choices, db_index=True)
    code_hash = models.CharField(max_length=128)
    attempts = models.PositiveSmallIntegerField(default=0)
    is_used = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "purpose", "is_used"]),
        ]

    def __str__(self):
        return f"{self.purpose} OTP for {self.user.email}"
