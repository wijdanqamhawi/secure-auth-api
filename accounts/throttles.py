from rest_framework.throttling import AnonRateThrottle, UserRateThrottle

class LoginThrottle(AnonRateThrottle):
    scope = "login"

class RegistrationThrottle(UserRateThrottle):
    scope = "registration"

