"""Restricted Django admin for administrator-managed accounts and profiles."""

from django import forms
from django.contrib import admin
from django.contrib.admin import AdminSite
from django.contrib.auth import password_validation
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.contrib.auth.forms import AuthenticationForm, ReadOnlyPasswordHashField
from django.core.exceptions import ValidationError

from accounts.models import CustomerProfile, EmailOTP, MyUser, SellerProfile


class AdminRoleAuthenticationForm(AuthenticationForm):
    """Provide an explicit denial message to non-admin role accounts."""

    username = forms.EmailField(label="Email")

    def confirm_login_allowed(self, user):
        super().confirm_login_allowed(user)
        if not user.is_admin:
            raise ValidationError(
                "Only accounts with the ADMIN role may access the Django admin.",
                code="admin_role_required",
            )


class RestrictedAdminSite(AdminSite):
    """Allow only active ADMIN-role accounts into the Django admin."""

    login_form = AdminRoleAuthenticationForm
    site_header = "ShareBondhon administration"
    site_title = "ShareBondhon admin"
    index_title = "Administration"

    def has_permission(self, request):
        user = request.user
        return bool(user.is_active and user.is_admin)


admin_site = RestrictedAdminSite(name="admin")


class MyUserCreationForm(forms.ModelForm):
    """Create accounts with hashed, policy-compliant passwords."""

    password1 = forms.CharField(label="Password", widget=forms.PasswordInput)
    password2 = forms.CharField(label="Confirm password", widget=forms.PasswordInput)

    class Meta:
        model = MyUser
        fields = ("email", "name", "tc", "role", "is_verified", "is_active")

    def clean_password2(self):
        password1 = self.cleaned_data.get("password1")
        password2 = self.cleaned_data.get("password2")
        if password1 and password2 and password1 != password2:
            raise ValidationError("The two password fields did not match.")
        if password2:
            try:
                password_validation.validate_password(password2)
            except ValidationError as exc:
                raise ValidationError(exc.messages) from exc
        return password2

    def save(self, commit=True):
        user = super().save(commit=False)
        user.set_password(self.cleaned_data["password1"])
        if commit:
            user.save()
        return user


class MyUserChangeForm(forms.ModelForm):
    """Display password hashes safely and edit account metadata."""

    password = ReadOnlyPasswordHashField()

    class Meta:
        model = MyUser
        fields = (
            "email",
            "name",
            "password",
            "tc",
            "role",
            "is_verified",
            "is_active",
            "is_admin",
        )

    def clean_password(self):
        return self.initial["password"]


class MyUserAdmin(BaseUserAdmin):
    """Admin configuration for the email-based custom user."""

    form = MyUserChangeForm
    add_form = MyUserCreationForm
    filter_horizontal = ()
    list_display = (
        "id",
        "email",
        "name",
        "role",
        "is_verified",
        "is_active",
        "is_admin",
        "created_at",
    )
    list_filter = ("role", "is_verified", "is_active")
    search_fields = ("email", "name")
    ordering = ("email",)
    readonly_fields = ("created_at", "updated_at")
    fieldsets = (
        ("Credentials", {"fields": ("email", "password")}),
        ("Personal information", {"fields": ("name", "tc")}),
        ("Role and account state", {"fields": ("role", "is_verified", "is_active")}),
        ("Admin status", {"fields": ("is_admin",)}),
        ("Timestamps", {"fields": ("created_at", "updated_at")}),
    )
    add_fieldsets = (
        (
            None,
            {
                "classes": ("wide",),
                "fields": (
                    "email",
                    "name",
                    "tc",
                    "role",
                    "is_verified",
                    "is_active",
                    "password1",
                    "password2",
                ),
            },
        ),
    )


class ReadOnlyEmailOTPAdmin(admin.ModelAdmin):
    """Expose OTP audit metadata without allowing inspection of code hashes."""

    list_display = ("user", "purpose", "attempts", "is_used", "created_at", "expires_at")
    list_filter = ("purpose", "is_used")
    search_fields = ("user__email",)
    readonly_fields = (
        "user",
        "purpose",
        "code_hash",
        "attempts",
        "is_used",
        "created_at",
        "expires_at",
    )

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


admin_site.register(MyUser, MyUserAdmin)
admin_site.register(CustomerProfile)
admin_site.register(SellerProfile)
admin_site.register(EmailOTP, ReadOnlyEmailOTPAdmin)
