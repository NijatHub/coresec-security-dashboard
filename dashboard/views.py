from collections import defaultdict
from datetime import timedelta
import csv
from operator import truediv

from django.contrib.auth.models import User
from django.contrib.messages.api import success
from django.http import HttpResponse


from django.http import JsonResponse
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.db import models
from user_agents import parse as parse_ua


from dashboard.models import LoginEvent, Alert, Device
from django.contrib.auth.decorators import login_required, user_passes_test
from django.db.models.functions import TruncDate
from django.db.models import Count, Q
import json

from .utils import get_network_info
from .models import Fingerprint


# @login_required
# def dashboard_view(request):
#     events = LoginEvent.objects.filter(user=request.user).order_by('-timestamp')[:15]
#
#     alerts = Alert.objects.filter(user=request.user, is_resolved=False).order_by('-created_at')
#
#     events_last_7 = LoginEvent.objects.filter(
#         user=request.user,
#         timestamp__gte=timezone.now() - timezone.timedelta(days=7)
#     ).annotate(
#         date=TruncDate('timestamp')
#     ).values('date').annotate(
#         success_count=Count('id', filter=models.Q(was_successful=True)),
#         fail_count=Count('id', filter=models.Q(was_successful=False)),
#     ).order_by('date')
#
#     dates = [e['date'].strftime('%Y-%m-%d') for e in events_last_7]
#     success_counts = [e['success_count'] for e in events_last_7]
#     fail_counts = [e['fail_count'] for e in events_last_7]
#
#     context = {
#         'events': events,
#         'alerts': alerts,
#         'dates': dates,
#         'success_counts': success_counts,
#         'fail_counts': fail_counts,
#         'total_success': LoginEvent.objects.filter(user=request.user, was_successful=True).count(),
#         'total_fail': LoginEvent.objects.filter(user=request.user, was_successful=False).count(),
#         'total_logins': LoginEvent.objects.filter(user=request.user).count(),
#         'active_alerts': alerts.count(),
#     }
#     return render(request, 'dashboard/dashboard.html', context)

@login_required
def device_list_view(request):
    current_fp = request.session.get("fingerprint")

    # get client IP (works with proxy / Cloudflare / normal)
    ip = (
        request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")[0]
        or request.META.get("REMOTE_ADDR")
    )

    devices = Device.objects.filter(user=request.user)

    for d in devices:
        # mark current session
        d.is_current = (d.fingerprint == current_fp)

        # attach IP dynamically (not saved to DB)
        d.ip_address = ip

    return render(request, "dashboard/devices.html", {"devices": devices})



@login_required
def trust_device_view(request, device_id):
    device = Device.objects.get(id=device_id, user=request.user)
    device.is_trusted = True
    device.save()
    return redirect('device_list')


@login_required
def remove_device_view(request, device_id):
    device = Device.objects.get(id=device_id, user=request.user)
    device.delete()
    return redirect('device_list')


@login_required
def settings_view(request):
    return render(request, 'dashboard/settings.html')

@login_required
def resolve_alert_view(request, alert_id):
    alert = get_object_or_404(
        Alert,
        id=alert_id,
        user=request.user,
        is_resolved=False
    )

    alert.is_resolved = True
    alert.save()

    return redirect("/dashboard/")

@login_required
def alert_list_view(request):
    alerts = Alert.objects.filter(user=request.user).order_by('-created_at')
    return render(request, "dashboard/alerts.html", {"alerts": alerts})

@login_required
def collect_fingerprint(request):
    if request.method != "POST":
        return JsonResponse({"error": "Invalid method"}, status=405)

    try:
        data = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid JSON"}, status=400)

    ua_string = data.get("user_agent", "") or data.get("user_agent", "")
    ua = parse_ua(ua_string)

    browser = f"{ua.browser.family} {ua.browser.version_string}"
    os = f"{ua.os.family} {ua.os.version_string}"

    ip = (
        request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")[0]
        or request.META.get("REMOTE_ADDR")
    )

    net = get_network_info(ip)

    fingerprint_id = data.get("fingerprint")
    components = data.get("components", {})

    # ✅ ADD #3
    if not fingerprint_id:
        return JsonResponse({"error": "Missing fingerprint"}, status=400)

    # ✅ ADD #1
    request.session["fingerprint"] = fingerprint_id

    # You currently want a NEW record each login / session → use create()
    fp, created = Fingerprint.objects.get_or_create(
        user=request.user,
        fingerprint=fingerprint_id,
        defaults={
            "ip": ip,
            "country": net.get("country", "Unknown"),
            "city": net.get("city", "Unknown"),
            "timezone": data.get("timezone"),
            "isp": net.get("isp", ""),
            "asn": net.get("asn", ""),
            "is_vpn": net.get("vpn", False),
            "browser": browser,
            "os": os,
            "raw": data,
        }
    )

    # Always update dynamic fields
    fp.ip = ip
    fp.browser = browser
    fp.os = os
    fp.country = net.get("country", "Unknown")
    fp.city = net.get("city", "Unknown")
    fp.last_seen_at = timezone.now()
    fp.save()

    # ✅ ADD #2
    device_name = (
        ua.device.family
        if ua.device.family and ua.device.family != "Other"
        else f"{ua.os.family} Device"
    )

    device, created = Device.objects.get_or_create(
        user=request.user,
        fingerprint=fingerprint_id,
        defaults={
            "browser": browser,
            "os": os,
            "ip_address": ip,
            "country": net.get("country", ""),
            "city": net.get("city", ""),
            "device_name": f"{ua.device.family or 'Unknown Device'}",
        }
    )

    # Always update last activity + network info
    device.browser = browser
    device.os = os
    device.ip_address = ip
    device.country = net.get("country", "")
    device.city = net.get("city", "")
    device.last_seen_at = timezone.now()
    device.save()

    return JsonResponse({"status": "created", "id": fp.id})

@login_required
def fingerprint_list(request):
    if request.user.is_superuser or request.user.is_staff:
        fingerprints = Fingerprint.objects.all().order_by('-created_at')
    else:
        fingerprints = Fingerprint.objects.filter(user=request.user).order_by('-created_at')

    q = request.GET.get("q")
    if q:
        fingerprints = fingerprints.filter(
            Q(ip__icontains=q) |
            Q(city__icontains=q) |
            Q(country__icontains=q) |
            Q(isp__icontains=q)
        )

    vpn = request.GET.get("vpn")
    if vpn == "1":
        fingerprints = fingerprints.filter(is_vpn=True)

    show_all = request.GET.get("all")

    if show_all == "1":
        context = {
            "fingerprints": fingerprints,
            "show_all": True
        }
    else:
        context = {
            "fingerprints": fingerprints[:10],
            "show_all": False
        }

    return render(request, "dashboard/fingerprints.html", context)

@login_required
def login_history_view(request):
    events = LoginEvent.objects.filter(user=request.user).order_by('-timestamp')
    return render(request, "dashboard/login_history.html", {"events": events})

@login_required
def export_logins_csv(request):
    events = LoginEvent.objects.filter(user=request.user).order_by("-timestamp")

    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="login_history.csv"'

    writer = csv.writer(response)
    writer.writerow(["Timestamp", "IP Address", "User Agent", "Status"])

    for e in events:
        writer.writerow([
            e.timestamp,
            e.ip_address,
            e.user_agent,
            "Success" if e.was_successful else "Failed"
        ])

    return response


@login_required
def export_logins_json(request):
    events = LoginEvent.objects.filter(user=request.user).order_by("-timestamp")

    data = [
        {
            "timestamp": e.timestamp,
            "ip": e.ip_address,
            "user_agent": e.user_agent,
            "status": "Success" if e.was_successful else "Failed",
        }
        for e in events
    ]

    return JsonResponse({"logins": data}, safe=False)

def is_admin(user):
    return user.is_superuser or user.is_staff


@user_passes_test(is_admin)
def admin_panel(request):
    # =============================
    # STATS
    # =============================
    total_users = User.objects.count()
    total_devices = Device.objects.count()
    total_logins = LoginEvent.objects.count()
    active_alerts = Alert.objects.filter(is_resolved=False).count()

    success_logins = LoginEvent.objects.filter(was_successful=True).count()
    failed_logins = LoginEvent.objects.filter(was_successful=False).count()

    # =============================
    # CHART STATS
    # =============================
    browser_stats = (
        Fingerprint.objects.values("browser")
        .annotate(count=Count("browser"))
        .order_by("-count")
    )

    os_stats = (
        Fingerprint.objects.values("os")
        .annotate(count=Count("os"))
        .order_by("-count")
    )

    locations = (
        Fingerprint.objects.values("country")
        .annotate(count=Count("country"))
        .order_by("-count")
    )

    recent_alerts = Alert.objects.order_by("-created_at")[:10]

    # =============================
    # GET PARAMETERS
    # =============================
    search = request.GET.get("q")
    status_filter = request.GET.get("status")
    days_filter = request.GET.get("days")

    # =============================
    # DETECT FILTER USAGE
    # =============================
    filters_applied = any([
        search not in [None, ""],
        status_filter not in [None, "", "all"],
        days_filter not in [None, "", "0", "7"],
    ])

    # =============================
    # BASE QUERY
    # =============================
    filtered_events = LoginEvent.objects.select_related("user").order_by("-timestamp")

    # 🔍 SEARCH BAR (username, ip, browser, os)
    if search:
        filtered_events = filtered_events.filter(
            Q(user__username__icontains=search) |
            Q(ip_address__icontains=search) |
            Q(user_agent__icontains=search)
        )

    # ⬇️ STATUS DROPDOWN
    if status_filter == "success":
        filtered_events = filtered_events.filter(was_successful=True)
    elif status_filter == "failed":
        filtered_events = filtered_events.filter(was_successful=False)

    # ⏱ DAYS FILTER
    if days_filter and days_filter.isdigit():
        days = int(days_filter)
        cutoff = timezone.now() - timezone.timedelta(days=days)
        filtered_events = filtered_events.filter(timestamp__gte=cutoff)

    # =============================
    # RENDER
    # =============================
    context = {
        "total_users": total_users,
        "total_devices": total_devices,
        "total_logins": total_logins,
        "active_alerts": active_alerts,

        "success_logins": success_logins,
        "failed_logins": failed_logins,

        "browser_stats": browser_stats,
        "os_stats": os_stats,
        "locations": locations,
        "recent_alerts": recent_alerts,

        "filters_applied": filters_applied,
        "events": filtered_events,
    }

    return render(request, "dashboard/admin_panel.html", context)

@login_required()
def dashboard_view(request):
    today = timezone.now().date()
    range_param = request.GET.get("range", "7")

    end_date = today

    if range_param == "30":
        start_date = today - timedelta(days=29)

    elif range_param == "custom":
        start = request.GET.get("start")
        end = request.GET.get("end")

        try:
            start_date = timezone.datetime.fromisoformat(start).date()
            end_date = timezone.datetime.fromisoformat(end).date()
        except Exception:
            start_date = today - timedelta(days=6)
            end_date = today
    else:
        start_date = today - timedelta(days=6)

    # ===============================
    # CHART DATA
    # ===============================
    events = LoginEvent.objects.filter(
        user=request.user,
        timestamp__date__range=(start_date, end_date)
    )

    success_map = defaultdict(int)
    fail_map = defaultdict(int)

    for e in events:
        day = e.timestamp.date().strftime("%a")
        if e.was_successful:
            success_map[day] += 1
        else:
            fail_map[day] += 1

    labels = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]

    success_counts = [success_map[d] for d in labels]
    fail_counts = [fail_map[d] for d in labels]

    # ===============================
    # RECENT 5 LOGIN EVENTS
    # ===============================
    recent_events = (
        LoginEvent.objects
        .select_related("user")
        .filter(user=request.user)
        .order_by("-timestamp")[:5]
    )

    # ===============================
    # CONTEXT
    # ===============================
    context = {
        "labels": labels,
        "success_counts": success_counts,
        "fail_counts": fail_counts,

        "total_success": sum(success_counts),
        "total_fail": sum(fail_counts),
        "total_logins": sum(success_counts) + sum(fail_counts),

        "alerts": Alert.objects.filter(
            user=request.user,
            is_resolved=False
        ).order_by("-created_at")[:3],

        "range": range_param,
        "recent_events": recent_events,
    }

    return render(request, "dashboard/dashboard.html", context)

