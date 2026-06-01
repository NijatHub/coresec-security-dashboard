from django.db import models

from django.db import models
from django.contrib.auth.models import User


class Device(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    device_id = models.CharField(max_length=255)

    fingerprint = models.CharField(max_length=255, db_index=True)

    os_name = models.CharField(max_length=50, blank=True)
    os_version = models.CharField(max_length=50, blank=True)
    browser_name = models.CharField(max_length=50, blank=True)
    browser_version = models.CharField(max_length=50, blank=True)
    device_type = models.CharField(max_length=20, blank=True)

    first_seen_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)
    is_trusted = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.user} - {self.device_id}"


class LoginEvent(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    ip_address = models.CharField(max_length=255)
    user_agent = models.TextField()
    was_successful = models.BooleanField(default=False)
    device = models.ForeignKey(Device, on_delete=models.SET_NULL, null=True, blank=True)

    def __str__(self):
        return f"Login by {self.user} at {self.timestamp}"


class Alert(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    alert_type = models.CharField(max_length=100)
    message = models.TextField()
    is_resolved = models.BooleanField(default=False)

    def __str__(self):
        user_display = self.user.username if self.user else "Unknown User"
        return f"{self.alert_type} - {user_display}"

class Fingerprint(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)

    fingerprint = models.CharField(max_length=255)

    ip = models.GenericIPAddressField(null=True)
    country = models.CharField(max_length=100, blank=True, null=True)
    city = models.CharField(max_length=100, blank=True, null=True)
    timezone = models.CharField(max_length=100, blank=True, null=True)

    isp = models.CharField(max_length=100, blank=True, null=True)
    asn = models.CharField(max_length=50, blank=True, null=True)
    is_vpn = models.BooleanField(default=False)

    browser = models.CharField(max_length=100, blank=True, null=True)
    os = models.CharField(max_length=100, blank=True, null=True)

    raw = models.JSONField(default=dict, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)  # first seen
    last_seen = models.DateTimeField(auto_now=True)  # 🔥 updates every time

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["user", "fingerprint"],
                name="unique_user_fingerprint"
            )
        ]

    def __str__(self):
        return f"{self.user} - {self.fingerprint}"