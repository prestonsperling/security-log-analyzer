
from detector import detect_suspicious_activity


def make_event(time, status, ip="192.0.2.10"):
    return {
        "timestamp": f"2026-12-16 {time}",
        "status": status,
        "ip_address": ip
    }


# Test 1: Five rapid failures
events = [
    make_event("10:00:00", "Failed"),
    make_event("10:00:10", "Failed"),
    make_event("10:00:20", "Failed"),
    make_event("10:00:30", "Failed"),
    make_event("10:00:40", "Failed")
]

alerts = detect_suspicious_activity(events)
assert len(alerts) == 1
assert alerts[0]["severity"] == "HIGH"
print("Test 1 passed: Brute-force detection")


# Test 2: Failures spread over a long period
events = [
    make_event("10:00:00", "Failed"),
    make_event("10:10:00", "Failed"),
    make_event("10:20:00", "Failed"),
    make_event("10:30:00", "Failed"),
    make_event("10:40:00", "Failed")
]

alerts = detect_suspicious_activity(events)
assert len(alerts) == 0
print("Test 2 passed: Time window works")


# Test 3: Successful login after failures
events = [
    make_event("10:00:00", "Failed"),
    make_event("10:00:10", "Failed"),
    make_event("10:00:20", "Failed"),
    make_event("10:00:30", "Accepted")
]

alerts = detect_suspicious_activity(events)
assert len(alerts) == 1
assert alerts[0]["severity"] == "MEDIUM"
print("Test 3 passed: Successful login after failures")


# Test 4: Normal login
events = [
    make_event("10:00:00", "Accepted")
]

alerts = detect_suspicious_activity(events)
assert len(alerts) == 0
print("Test 4 passed: Normal login")


# Test 5: Empty log
alerts = detect_suspicious_activity([])
assert len(alerts) == 0
print("Test 5 passed: Empty log")


print("\nAll detection tests passed!")
