# Secure Code Review

CodeAlpha Cyber Security internship, Task 3 (20 Oct – 20 Nov 2026).

I audited **StudentNotes**, a small Python/Flask app, to find its security holes and fix them. I used a manual review against the OWASP Top 10 and the **Bandit** static analyser. I found 11 vulnerabilities, including SQL injection, command injection, insecure deserialization and template injection. For each one I wrote an exploit test to prove it, then fixed it.

| File | What it is |
|---|---|
| `vulnerable/app.py` | The original code (deliberately insecure, don't deploy it) |
| `secure/app.py` | My fixed version, with each fix tagged by finding ID |
| `REPORT.md` | My full report: findings, severity, OWASP mapping and fixes |
| `tests/test_exploits.py` | The attacks, run against both versions |
| `bandit_*.txt`, `test_results.txt` | Tool output as evidence |

## Results
- Bandit before: 4 High, 5 Medium, 4 Low. After: 0 High, 0 Medium, 1 Low.
- 3 serious issues only showed up in my manual review (missing authentication, template injection/XSS, path traversal).
- All 5 exploits work on the original and are blocked on the fixed version.

## Run it
```bash
pip install -r requirements.txt
python3 -m bandit -r vulnerable
python3 tests/test_exploits.py
```

## What I learned
Tools are useful but they miss things. The scariest bugs I found came from reading the code myself and asking "what if someone sends something I didn't expect?"
