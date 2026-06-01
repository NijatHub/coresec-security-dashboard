from django.contrib import admin
from .models import LoginEvent, Device, Alert


@admin.register(LoginEvent)
class LoginEventAdmin(admin.ModelAdmin):
    list_display = ('user_display', 'ip_address', 'timestamp', 'was_successful')
    list_filter = ('was_successful', 'timestamp', 'ip_address')

    def user_display(self, obj):
        return obj.user.username if obj.user else "Unknown"

    user_display.short_description = "User"


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ('user', 'device_id', 'is_trusted', 'first_seen_at', 'last_seen_at')


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ('alert_type', 'user_display', 'created_at', 'is_resolved')

    def user_display(self, obj):
        return obj.user.username if obj.user else "Unknown"

    user_display.short_description = "User"



