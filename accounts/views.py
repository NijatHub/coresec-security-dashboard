from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib import messages
from dashboard.models import LoginEvent, Device, Alert, Fingerprint
from django.utils import timezone

from dashboard.utils import enrich_device_from_user_agent

FAILED_LOGIN_THRESHOLD = 3

def login_view(request):
    if request.method == "POST":
        username = request.POST.get("username")
        password = request.POST.get("password")

        ip = request.META.get("REMOTE_ADDR")
        agent = request.META.get("HTTP_USER_AGENT", "unknown")

        # The JS sends this device fingerprint ID
        fp_id = request.POST.get("fingerprint", None)

        user = authenticate(request, username=username, password=password)

        if user:
            login(request, user)

            # ------------------------------
            # 1️⃣ DEVICE HANDLING
            # ------------------------------
            if fp_id:
                # Use fingerprint ID as device_id (MUCH better than user-agent)
                device, created = Device.objects.get_or_create(
                    user=user,
                    device_id=fp_id
                )
            else:
                # fallback if no fingerprint sent
                device, created = Device.objects.get_or_create(
                    user=user,
                    device_id=agent
                )

            # enrich OS & Browser
            enrich_device_from_user_agent(device, agent)

            if created:
                Alert.objects.create(
                    user=user,
                    alert_type="New Device",
                    message=f"New device detected: {device.os_name} / {device.browser_name}"
                )

            # ------------------------------
            # 2️⃣ Create NEW Fingerprint record every login
            # ------------------------------
            Fingerprint.objects.create(
                user=user,
                ip=ip,
                country="Local Machine",
                city="Localhost",
                isp="Unknown",
                asn="Unknown",
                is_vpn=False,
                browser=device.browser_name,
                os=device.os_name,
                raw={"user_agent": agent, "fingerprint": fp_id},
            )

            # ------------------------------
            # 3️⃣ Log Login Event
            # ------------------------------
            LoginEvent.objects.create(
                user=user,
                ip_address=ip,
                user_agent=agent,
                was_successful=True,
                device=device
            )

            return redirect("/dashboard/")

        # ------------------------------
        # ❌ FAILED LOGIN
        # ------------------------------
        targeted_user = User.objects.filter(username=username).first()

        LoginEvent.objects.create(
            user=targeted_user,
            ip_address=ip,
            user_agent=agent,
            was_successful=False
        )

        # brute force alert
        recent_fails = LoginEvent.objects.filter(
            ip_address=ip, was_successful=False
        ).count()
        if recent_fails >= FAILED_LOGIN_THRESHOLD:
            Alert.objects.create(
                user=targeted_user,
                alert_type="Brute Force Warning",
                message=f"Multiple failed login attempts from IP: {ip}"
            )

        messages.error(request, "Invalid username or password!")
        return redirect("/accounts/login/")

    return render(request, "accounts/login.html")


def logout_view(request):
    logout(request)
    return redirect('/accounts/login')


def register_view(request):
    if request.method == "POST":
        username = request.POST.get("username", "").strip()
        email = request.POST.get("email", "").strip()
        password = request.POST.get("password", "")
        confirm_password = request.POST.get("confirm_password", "")

        # --------------------
        # BASIC VALIDATION
        # --------------------
        if not username or not email or not password or not confirm_password:
            messages.error(request, "All fields are required.")
            return redirect("register")

        if password != confirm_password:
            messages.error(request, "Passwords do not match.")
            return redirect("register")

        if len(password) < 8:
            messages.error(request, "Password must be at least 8 characters.")
            return redirect("register")

        # --------------------
        # DUPLICATE CHECKS
        # --------------------
        if User.objects.filter(username=username).exists():
            messages.error(request, "Username already exists.")
            return redirect("register")

        if User.objects.filter(email=email).exists():
            messages.error(request, "Email already registered.")
            return redirect("register")

        # --------------------
        # CREATE USER
        # --------------------
        User.objects.create_user(
            username=username,
            email=email,
            password=password
        )

        messages.success(request, "Account created successfully. Please log in.")
        return redirect("login")

    return render(request, "accounts/register.html")
