from django.urls import path
from . import views
from .views import collect_fingerprint
from .views import admin_panel


urlpatterns = [
    path('', views.dashboard_view, name='dashboard'),
    path('settings/', views.settings_view, name='settings'),
    path('devices/', views.device_list_view, name='device_list'),
    path('devices/trust/<int:device_id>/', views.trust_device_view, name='trust_device'),
    path('devices/remove/<int:device_id>/', views.remove_device_view, name='remove_device'),

    path("alerts/", views.alert_list_view, name="alert_list"),
    path('alerts/resolve/<int:alert_id>/', views.resolve_alert_view, name='resolve_alert'),
    path("api/fingerprint/", collect_fingerprint, name="collect_fingerprint"),
    path("fingerprints/", views.fingerprint_list, name="fingerprint_list"),
    path("logins/", views.login_history_view, name="login_history"),

    path("login-history/export/csv/", views.export_logins_csv, name="export_fingerprints_csv"),
    path("login-history/export/json/", views.export_logins_json, name="export_logins_json"),

    path("admin-panel/", admin_panel, name="admin_panel"),

]
