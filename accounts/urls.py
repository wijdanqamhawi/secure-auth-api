from django.urls import path
from .views import RegisterView, LoginView, RefreshView, LogoutView, AdminPingView, SpecialistPingView

urlpatterns = [
    path("auth/register/", RegisterView.as_view(), name="register"),
    path("auth/login/", LoginView.as_view(), name="login"),
    path("auth/token/refresh/", RefreshView.as_view(), name="token-refresh"),
    path("auth/logout/", LogoutView.as_view(), name="logout"),
    path("admin/ping/", AdminPingView.as_view(), name="admin-ping"),
    path("specialist/ping/", SpecialistPingView.as_view(), name="specialist-ping"),
]

