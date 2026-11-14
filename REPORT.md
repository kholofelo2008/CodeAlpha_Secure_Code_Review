# Secure Code Review Report: StudentNotes (Python / Flask)

**Reviewer:** Kholofelo Maluleke · CodeAlpha Cyber Security Internship, Task 3 · November 2026
**Target:** `vulnerable/app.py`, a Flask web app for student notes (register, log in, search notes, download files, ping, import)
**Method:** manual line-by-line review against the OWASP Top 10 (2021), plus static analysis with **Bandit 1.9.4**, plus proof-of-concept exploit tests (`tests/test_exploits.py`)

## 1. Summary

| Severity | Count |
|---|---|
| Critical | 4 |
| High | 4 |
| Medium | 3 |
| **Total** | **11** |

Bandit flagged 13 issues (4 High, 5 Medium, 4 Low) in the original code. Manual review found three it **missed**: the missing authentication check (V6), the template injection / XSS (V7) and the path traversal (V8). Static tools are a starting point, not a full review.

After remediation, Bandit reports **0 High and 0 Medium** issues. The one Low left is the `subprocess` import, which is now used safely. All five exploit tests succeed against the original and are blocked by the fixed version.

## 2. Findings

| ID | Finding | Where | Severity | OWASP 2021 | Found by |
|---|---|---|---|---|---|
| V4 | SQL injection in register, login and search | lines 38, 47, 59 | **Critical** | A03 Injection | Bandit B608 + manual |
| V9 | OS command injection in `/ping` (`shell=True`) | line 74 | **Critical** | A03 Injection | Bandit B602 |
| V10 | Insecure deserialization with `pickle.loads` on request body | line 80 | **Critical** | A08 Integrity Failures | Bandit B301 |
| V7 | Server-side template injection and stored/reflected XSS | line 62 | **Critical** | A03 Injection | Manual |
| V8 | Path traversal in `/download` | line 68 | High | A01 Broken Access Control | Manual |
| V6 | `/notes` reachable without logging in | line 57 | High | A01 Broken Access Control | Manual |
| V11 | Flask debug mode on `0.0.0.0` (Werkzeug console = remote code execution) | line 86 | High | A05 Misconfiguration | Bandit B201, B104 |
| V3 | Passwords hashed with unsalted MD5 | lines 36, 46 | High | A02 Cryptographic Failures | Bandit B324 |
| V1 | Hard-coded Flask `secret_key` (sessions can be forged) | line 15 | Medium | A02 / A07 | Bandit B105 |
| V2 | Hard-coded admin backdoor password | line 17 | Medium | A07 Auth Failures | Bandit B105 |
| V5 | Username reflected in login error; no rate limiting | line 52 | Medium | A07 Auth Failures | Manual |

## 3. Details and remediation

### V4: SQL injection (Critical)
```python
query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + pw_hash + "'"
```
Entering `thabo' --` as the username comments out the password check and logs the attacker in as thabo. The same pattern in `/register` and `/notes` lets an attacker read or delete the whole database.
**Fix:** parameterised queries everywhere: `execute("... WHERE username = ?", (username,))`.

### V9: Command injection (Critical)
`subprocess.check_output("ping -c 1 " + host, shell=True)`: a host of `8.8.8.8; cat /etc/passwd` runs a second command on the server.
**Fix:** no shell. Pass arguments as a list (`["ping", "-c", "1", host]`), validate the host against an allow-list regex, reject values starting with `-`, and set a timeout.

### V10: Insecure deserialization (Critical)
`pickle.loads(request.data)` runs code embedded in the payload (`__reduce__`), so anyone can execute commands on the server.
**Fix:** accept JSON only, and validate the structure (a list of strings, each under 5,000 characters).

### V7: Template injection / XSS (Critical)
User input is formatted into the template string *before* rendering, so `{{7*7}}` returns `49` (SSTI, which can escalate to RCE), and `<script>` in a note runs in other users' browsers.
**Fix:** use a static template and pass data as variables so Jinja2 autoescapes it. Also add a `Content-Security-Policy` header.

### V8: Path traversal (High)
`send_file(os.path.join("uploads", name))` with `name=../../etc/passwd` reads any file the server can read.
**Fix:** `send_from_directory(UPLOAD_DIR, name)`, which refuses paths outside the folder. Require login.

### V6: Missing authentication (High)
`/notes` uses `session.get("user")` without checking it, so anonymous users can query the database.
**Fix:** a `@login_required` decorator on every private route.

### V11: Debug mode exposed (High)
`app.run(host="0.0.0.0", debug=True)` publishes the interactive Werkzeug debugger to the whole network.
**Fix:** bind to `127.0.0.1` and enable debug only through `FLASK_DEBUG=1` in development. Run production behind a WSGI server (gunicorn/waitress).

### V3: Weak password hashing (High)
Unsalted MD5 is cracked in seconds with rainbow tables or a GPU.
**Fix:** `werkzeug.security.generate_password_hash` (salted scrypt/PBKDF2) and `check_password_hash`. Enforce a minimum length of 10.

### V1 / V2: Hard-coded secrets (Medium)
The secret key and an admin password sit in source code (and therefore in Git history). A known secret key lets attackers forge session cookies.
**Fix:** load `SECRET_KEY` from an environment variable (with a random fallback), delete the backdoor password, and store roles in the database. Rotate any secret that was committed.

### V5: Information leakage and brute force (Medium)
The error message echoes the username (reflected-content risk and username enumeration), and there is no limit on login attempts.
**Fix:** a generic "Invalid username or password" message, `session.clear()` on login (prevents session fixation), secure cookie flags (`HttpOnly`, `SameSite`, `Secure` over HTTPS), and rate limiting (for example Flask-Limiter) in production.

## 4. Secure coding best practices
1. **Never build queries or shell commands with string concatenation.** Use parameters and argument lists.
2. **Treat all input as hostile:** validate with allow-lists, and encode output for its context (HTML, SQL, shell).
3. **Never deserialize untrusted data** with pickle, yaml.load or marshal. Use JSON plus schema validation.
4. **Keep secrets out of code.** Use environment variables or a secrets manager, and add a pre-commit secret scanner.
5. **Use proven crypto libraries** for password hashing (bcrypt, scrypt, Argon2). Never use MD5 or SHA-1 for passwords.
6. **Deny by default:** every route needs an explicit access check.
7. **Run safe defaults in production:** debug off, security headers, least-privilege service account.
8. **Automate it:** run Bandit and dependency scanning (`pip-audit`) in CI, so every push is checked.

## 5. Evidence
- `bandit_vulnerable.txt`: 13 issues (High 4, Medium 5, Low 4)
- `bandit_secure.txt`: 1 Low (subprocess import, used safely)
- `test_results.txt`: output of `python3 tests/test_exploits.py`

```
Attack                           vulnerable   secure
SQL injection login bypass       EXPLOITED    blocked
Notes without login              EXPLOITED    blocked
SSTI / XSS                       EXPLOITED    blocked
Path traversal                   EXPLOITED    blocked
Pickle deserialization           EXPLOITED    blocked
```
