from drf_spectacular.extensions import OpenApiAuthenticationExtension

class BearerJWTAuthenticationScheme(OpenApiAuthenticationExtension):
    target_class = "accounts.authentication.DatabaseRoleJWTAuthentication"
    name = "BearerAuth"

    def get_security_definition(self, auto_schema):
        return {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
