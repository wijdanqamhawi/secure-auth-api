from rest_framework.permissions import BasePermission
from .models import User

class IsAdmin(BasePermission):
    """Allow active authenticated users whose database role is ADMIN."""
    def has_permission(self, request, view):
        user = request.user
        return bool(user and user.is_authenticated and user.is_active and user.role == User.Role.ADMIN)

class IsSpecialist(BasePermission):
    """Allow active authenticated users whose database role is SPECIALIST."""
    def has_permission(self, request, view):
        user = request.user
        return bool(user and user.is_authenticated and user.is_active and user.role == User.Role.SPECIALIST)

