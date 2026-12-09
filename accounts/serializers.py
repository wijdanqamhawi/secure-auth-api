from django.contrib.auth import authenticate
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer, TokenRefreshSerializer
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.exceptions import TokenError
from .models import User

class RegistrationSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, trim_whitespace=False, style={"input_type": "password"})

    class Meta:
        model = User
        fields = ("email", "password")

    def to_internal_value(self, data):
        prohibited = {"role", "is_staff", "is_superuser", "is_active", "groups", "user_permissions"}
        attempted = prohibited.intersection(data.keys()) if hasattr(data, "keys") else set()
        if attempted:
            raise serializers.ValidationError({key: ["This field is not allowed."] for key in sorted(attempted)})
        return super().to_internal_value(data)

    def validate_email(self, value):
        normalized = User.objects.normalize_email(value).strip().lower()
        if User.objects.filter(email__iexact=normalized).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return normalized

    def validate_password(self, value):
        try:
            validate_password(value, user=User(email=self.initial_data.get("email", "")))
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages))
        return value

    def create(self, validated_data):
        try:
            with transaction.atomic():
                return User.objects.create_user(role=User.Role.SPECIALIST, **validated_data)
        except IntegrityError:
            # A concurrent request may insert the same normalized email after
            # serializer validation but before this database insert.
            if User.objects.filter(email__iexact=validated_data["email"]).exists():
                raise serializers.ValidationError({"email": ["A user with this email already exists."]})
            raise

class LoginSerializer(TokenObtainPairSerializer):
    username_field = User.USERNAME_FIELD

    def validate(self, attrs):
        # One generic response for unknown email, wrong password, and inactive accounts.
        email = User.objects.normalize_email(attrs.get(User.USERNAME_FIELD, "")).strip().lower()
        credentials = {User.USERNAME_FIELD: email, "password": attrs.get("password", "")}
        user = authenticate(self.context.get("request"), **credentials)
        if not user or not user.is_active:
            raise AuthenticationFailed("Invalid email or password.", code="authentication_failed")
        refresh = self.get_token(user)
        return {"access": str(refresh.access_token), "refresh": str(refresh)}

    @classmethod
    def get_token(cls, user):
        token = super().get_token(user)
        token["role"] = user.role
        token["user_id"] = user.pk
        return token

class SecureTokenRefreshSerializer(TokenRefreshSerializer):
    def validate(self, attrs):
        # Check account state before the parent serializer rotates and blacklists the token.
        try:
            token = RefreshToken(attrs["refresh"])
        except TokenError as exc:
            raise serializers.ValidationError({"refresh": ["Token is invalid or expired."]}) from exc
        user_id = token.get("user_id")
        if user_id is None:
            raise serializers.ValidationError({"refresh": ["Token is invalid or expired."]})
        try:
            user = User.objects.get(pk=user_id)
        except (User.DoesNotExist, TypeError, ValueError):
            raise serializers.ValidationError({"refresh": ["Token is invalid or expired."]})
        if not user.is_active:
            raise serializers.ValidationError({"refresh": ["Token is invalid or expired."]})
        data = super().validate(attrs)
        # The rotated refresh token inherits old claims; replace its role with
        # the database value and construct the access token from that refresh.
        try:
            user = User.objects.get(pk=user_id)
        except (User.DoesNotExist, TypeError, ValueError):
            raise serializers.ValidationError({"refresh": ["Token is invalid or expired."]})
        if not user.is_active:
            raise serializers.ValidationError({"refresh": ["Token is invalid or expired."]})
        refresh = RefreshToken(data["refresh"])
        refresh["role"] = user.role
        refresh["user_id"] = user.pk
        data["refresh"] = str(refresh)
        data["access"] = str(refresh.access_token)
        return data

class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField(write_only=True)

    def validate_refresh(self, value):
        try:
            token = RefreshToken(value)
            token_user_id = token.get("user_id")
            if str(token_user_id) != str(self.context["request"].user.pk):
                raise serializers.ValidationError("Token is invalid or expired.")
        except Exception as exc:
            if isinstance(exc, serializers.ValidationError):
                raise
            raise serializers.ValidationError("Token is invalid or expired.")
        return value

    def save(self, **kwargs):
        RefreshToken(self.validated_data["refresh"]).blacklist()

class TokenPairResponseSerializer(serializers.Serializer):
    access = serializers.CharField()
    refresh = serializers.CharField()

class RegistrationResponseSerializer(serializers.Serializer):
    user_id = serializers.IntegerField()
    email = serializers.EmailField()
    role = serializers.ChoiceField(choices=User.Role.choices)

class MessageResponseSerializer(serializers.Serializer):
    detail = serializers.CharField()

class PingResponseSerializer(serializers.Serializer):
    message = serializers.CharField()
    role = serializers.ChoiceField(choices=User.Role.choices)

class ErrorBodySerializer(serializers.Serializer):
    code = serializers.CharField()
    message = serializers.CharField()
    fields = serializers.DictField()

class ErrorEnvelopeSerializer(serializers.Serializer):
    error = ErrorBodySerializer()

