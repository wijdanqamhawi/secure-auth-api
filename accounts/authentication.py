from rest_framework_simplejwt.authentication import JWTAuthentication

class DatabaseRoleJWTAuthentication(JWTAuthentication):
    """SimpleJWT authentication loads the user from the database for every request.

    Role permissions therefore use the current user row, not a potentially stale JWT role claim.
    """
    def get_user(self, validated_token):
        user = super().get_user(validated_token)
        if not user.is_active:
            from rest_framework_simplejwt.exceptions import AuthenticationFailed
            raise AuthenticationFailed("User is inactive", code="user_inactive")
        return user

