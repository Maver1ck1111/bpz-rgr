import http.cookiejar, urllib.request, urllib.parse, urllib.error, json

BASE = "http://172.29.0.10:8080/WebGoat"
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def show(title, req):
    print(f"=== {title} ===")
    print(f">>> {req.get_method()} {req.full_url}")
    for k, v in req.header_items():
        print(f">>> {k}: {v}")
    if req.data:
        print(f">>> BODY: {req.data.decode('utf-8', errors='replace')[:200]}")
    try:
        with opener.open(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            print(f"<<< HTTP {resp.status} {resp.reason}")
            for k, v in resp.getheaders():
                print(f"<<< {k}: {v}")
            print("<<< BODY:", body[:450])
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        print(f"<<< HTTP {e.code} {e.reason}")
        print("<<< BODY:", body[:450])
    print()

# 1. Actuator env exposure check
show("1. Actuator /actuator/env (baseline exposure)", urllib.request.Request(f"{BASE}/actuator/env", method="GET"))

# 2. Synthetic user registration & session cookie check
reg_data = urllib.parse.urlencode({
    "username": "audituser01",
    "password": "AuditUser1",
    "matchingPassword": "AuditUser1",
    "agree": "agree"
}).encode()
show("2. Synthetic user registration", urllib.request.Request(
    f"{BASE}/register.mvc", data=reg_data,
    headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST"
))

# 3. Legitimate JSON comment on /xxe/content-type
show("3. Legitimate JSON comment (/xxe/content-type)", urllib.request.Request(
    f"{BASE}/xxe/content-type",
    data=b'{"text": "Baseline legitimate JSON comment"}',
    headers={"Content-Type": "application/json"}, method="POST"
))

# 4. Malformed XML error handling on /xxe/simple (CWE-209 stack trace check)
show("4. Malformed XML on /xxe/simple (CWE-209 stacktrace check)", urllib.request.Request(
    f"{BASE}/xxe/simple",
    data=b"not-valid-xml",
    headers={"Content-Type": "application/xml"}, method="POST"
))

# 5. Malformed XML on /xxe/content-type with Content-Type: application/xml (CWE-436 & CWE-209 check)
show("5. Content-Type XML handling on /xxe/content-type", urllib.request.Request(
    f"{BASE}/xxe/content-type",
    data=b"<comment><text>Baseline XML test</text></comment>",
    headers={"Content-Type": "application/xml"}, method="POST"
))

# 6. Legitimate XML contact on /VulnerableComponents/attack1
xstream_data = urllib.parse.urlencode({
    "payload": "<contact><id>1</id><firstName>Alice</firstName><lastName>Test</lastName><email>alice@example.local</email></contact>"
}).encode()
show("6. Legitimate Contact XML on /VulnerableComponents/attack1", urllib.request.Request(
    f"{BASE}/VulnerableComponents/attack1",
    data=xstream_data,
    headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST"
))

# 7. Unrestricted HTTP method check on /xxe/sampledtd
show("7. POST method accepted on /xxe/sampledtd", urllib.request.Request(
    f"{BASE}/xxe/sampledtd", data=b"", method="POST"
))
