
from analyzer import analyze_logs


def make_event(ip, status):
    return {
        "ip_address": ip,
        "status": status
    }


# Test 1: Mixed successful and failed attempts
events = [
    make_event("192.0.2.1", "Failed"),
    make_event("192.0.2.1", "Failed"),
    make_event("192.0.2.1", "Accepted"),
    make_event("192.0.2.2", "Accepted")
]

result = analyze_logs(events)

assert result["total"] == 4
assert result["successful"] == 2
assert result["failed"] == 2
assert result["failure_rate"] == 50.0
assert result["ip_stats"]["192.0.2.1"]["failed"] == 2

print("Test 1 passed: Mixed login attempts")


# Test 2: No login events
result = analyze_logs([])

assert result["total"] == 0
assert result["failure_rate"] == 0

print("Test 2 passed: Empty event list")


# Test 3: All failed attempts
events = [
    make_event("192.0.2.3", "Failed"),
    make_event("192.0.2.3", "Failed"),
    make_event("192.0.2.3", "Failed")
]

result = analyze_logs(events)

assert result["failed"] == 3
assert result["successful"] == 0
assert result["failure_rate"] == 100.0

print("Test 3 passed: All failed attempts")


print("\nAll analyzer tests passed!")
