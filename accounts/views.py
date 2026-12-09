from rest_framework import generics, permissions, status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView
from drf_spectacular.utils import extend_schema, OpenApiExample, OpenApiResponse
from .models import User
from .permissions import IsAdmin, IsSpecialist
from .serializers import (RegistrationSerializer, LoginSerializer, SecureTokenRefreshSerializer, LogoutSerializer,
                          RegistrationResponseSerializer, TokenPairResponseSerializer, MessageResponseSerializer,
                          PingResponseSerializer, ErrorEnvelopeSerializer)

ERROR_400 = OpenApiResponse(ErrorEnvelopeSerializer, description="Invalid input or token.")
ERROR_401 = OpenApiResponse(ErrorEnvelopeSerializer, description="Authentication is missing or invalid.")
ERROR_403 = OpenApiResponse(ErrorEnvelopeSerializer, description="The authenticated user lacks the required role.")
ERROR_429 = OpenApiResponse(ErrorEnvelopeSerializer, description="Request rate limit exceeded.")
from .throttles import LoginThrottle, RegistrationThrottle

class RegisterView(generics.CreateAPIView):
    serializer_class = RegistrationSerializer
    permission_classes = [permissions.IsAuthenticated, IsAdmin]
    throttle_classes = [RegistrationThrottle]

    @extend_schema(
        summary="Register a specialist", request=RegistrationSerializer,
        responses={201: RegistrationResponseSerializer, 400: ERROR_400, 401: ERROR_401, 403: ERROR_403, 429: ERROR_429},
        examples=[
            OpenApiExample("Specialist registration", value={"email": "specialist@example.test", "password": "Use-a-strong-password-2026!"}, request_only=True),
            OpenApiExample("Created specialist", value={"user_id": 42, "email": "specialist@example.test", "role": "SPECIALIST"}, response_only=True, status_codes=["201"]),
        ],
    )
    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        return Response({"user_id": user.pk, "email": user.email, "role": user.role}, status=status.HTTP_201_CREATED)

class LoginView(TokenObtainPairView):
    serializer_class = LoginSerializer
    permission_classes = [permissions.AllowAny]
    authentication_classes = []
    throttle_classes = [LoginThrottle]

    @extend_schema(
        request=LoginSerializer, responses={200: TokenPairResponseSerializer, 400: ERROR_400, 401: ERROR_401, 429: ERROR_429},
        summary="Log in with email and password",
        examples=[
            OpenApiExample("Login request", value={"email": "admin@example.test", "password": "Use-a-strong-password-2026!"}, request_only=True),
            OpenApiExample("Token pair", value={"access": "<access-token>", "refresh": "<refresh-token>"}, response_only=True, status_codes=["200"]),
        ],
    )
    def post(self, request, *args, **kwargs):
        return super().post(request, *args, **kwargs)

class RefreshView(TokenRefreshView):
    serializer_class = SecureTokenRefreshSerializer
    permission_classes = [permissions.AllowAny]
    authentication_classes = []

    @extend_schema(
        request=SecureTokenRefreshSerializer, responses={200: TokenPairResponseSerializer, 400: ERROR_400, 401: ERROR_401},
        summary="Rotate refresh token",
        description="Rotation returns new access and refresh tokens. Both tokens use the user's current database role claim; API authorization still checks the database user.",
        examples=[OpenApiExample("Refresh request", value={"refresh": "<refresh-token>"}, request_only=True),
                  OpenApiExample("Rotated token pair", value={"access": "<new-access-token>", "refresh": "<new-refresh-token>"}, response_only=True, status_codes=["200"])],
    )
    def post(self, request, *args, **kwargs):
        return super().post(request, *args, **kwargs)

class LogoutView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    @extend_schema(
        request=LogoutSerializer, responses={200: MessageResponseSerializer, 400: ERROR_400, 401: ERROR_401},
        description="Blacklists the submitted refresh token. Already-issued access tokens remain valid until their 10-minute expiry.",
        examples=[OpenApiExample("Logout request", value={"refresh": "<refresh-token>"}, request_only=True),
                  OpenApiExample("Logout response", value={"detail": "Successfully logged out."}, response_only=True, status_codes=["200"])],
    )
    def post(self, request):
        serializer = LogoutSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response({"detail": "Successfully logged out."}, status=status.HTTP_200_OK)

class AdminPingView(APIView):
    permission_classes = [permissions.IsAuthenticated, IsAdmin]
    @extend_schema(responses={200: PingResponseSerializer, 401: ERROR_401, 403: ERROR_403})
    def get(self, request):
        return Response({"message": "Admin access confirmed.", "role": User.Role.ADMIN})

class SpecialistPingView(APIView):
    permission_classes = [permissions.IsAuthenticated, IsSpecialist]
    @extend_schema(responses={200: PingResponseSerializer, 401: ERROR_401, 403: ERROR_403})
    def get(self, request):
        return Response({"message": "Specialist access confirmed.", "role": User.Role.SPECIALIST})

