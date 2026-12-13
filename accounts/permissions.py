"""Role and account-state permissions shared across API applications."""

from rest_framework.permissions import BasePermission

from accounts.models import MyUser, SellerProfile


class VerifiedActiveRolePermission(BasePermission):
    """Require an active, verified user with the subclass's role."""

    role = None
    message = "An active, verified account with the required role is required."

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and user.is_verified
            and user.role == self.role
        )


class IsCustomer(VerifiedActiveRolePermission):
    """Allow verified active customer accounts."""

    role = MyUser.Role.CUSTOMER


class IsSeller(VerifiedActiveRolePermission):
    """Allow verified active seller accounts, regardless of review status."""

    role = MyUser.Role.SELLER


class IsApprovedSeller(VerifiedActiveRolePermission):
    """Allow verified active sellers whose profile has been approved."""

    role = MyUser.Role.SELLER
    message = "An approved seller account is required."

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        return SellerProfile.objects.filter(
            user=request.user,
            status=SellerProfile.Status.APPROVED,
        ).exists()


class IsManager(VerifiedActiveRolePermission):
    """Allow verified active manager accounts."""

    role = MyUser.Role.MANAGER


class IsAdminRole(VerifiedActiveRolePermission):
    """Allow verified active users assigned to the separate admin role."""

    role = MyUser.Role.ADMIN

    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.is_admin


class IsVerifiedActive(BasePermission):
    """Require a verified and active authenticated account."""

    message = "An active, verified account is required."

    def has_permission(self, request, view):
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.is_active
            and user.is_verified
        )
