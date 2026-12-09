import logging

from rest_framework.views import exception_handler
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError, Throttled, AuthenticationFailed, NotAuthenticated, PermissionDenied
from rest_framework_simplejwt.exceptions import TokenError

logger = logging.getLogger("django.request")

def api_exception_handler(exc, context):
    response = exception_handler(exc, context)
    if response is None:
        # Log only the exception class: exception text and tracebacks may embed
        # attacker-controlled bodies, credentials, tokens, or database values.
        logger.error("Unhandled API exception (class=%s)", type(exc).__name__)
        return Response({"error": {"code": "internal_error", "message": "The request could not be completed.", "fields": {}}}, status=500)
    data = response.data
    if isinstance(exc, ValidationError):
        code, message, fields = "validation_error", "Request validation failed.", data
    elif isinstance(exc, Throttled):
        code, message, fields = "throttled", "Too many requests. Please try again later.", {"detail": ["Request was throttled."]}
    elif isinstance(exc, (AuthenticationFailed, NotAuthenticated, TokenError)):
        code, message, fields = "authentication_error", "Authentication failed.", {"detail": ["Authentication credentials were missing or invalid."]}
    elif isinstance(exc, PermissionDenied):
        code, message, fields = "permission_denied", "You do not have permission to perform this action.", {"detail": ["Permission denied."]}
    else:
        code = getattr(exc, "default_code", "api_error")
        message = "The request could not be completed."
        fields = data if isinstance(data, dict) else {"detail": data}
    response.data = {"error": {"code": str(code), "message": message, "fields": fields}}
    return response

