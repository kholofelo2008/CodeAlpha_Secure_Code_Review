# CodeAlpha_Secure_Code_Review

**CodeAlpha Cyber Security Internship · Task 3: Secure Coding Review**
Kholofelo Maluleke · Student ID CA/DF1/323445 · 20 Oct – 20 Nov 2026

A security audit of **StudentNotes**, a small Python/Flask web app, using manual review (OWASP Top 10) and the **Bandit** static analyser. The audit found 11 vulnerabilities, including SQL injection, command injection, insecure deserialization and template injection. Each one is proven with an exploit test and then fixed.

| Folder / file | What it is |
|---|---|
| `vulnerable/app.py` | Original code under review (intentionally insecure, **do not deploy**) |
| `secure/app.py` | Remediated version, each fix tagged with its finding ID |
| `REPORT.md` | **Full review report**: findings, severity, OWASP mapping, remediation, best practices |
| `tests/test_exploits.py` | Proof-of-concept attacks run against both versions |
| `bandit_*.txt`, `test_results.txt` | Tool output used as evidence |

## Results
- Bandit before: **4 High, 5 Medium, 4 Low**. After: **0 High, 0 Medium, 1 Low**.
- 3 serious issues were found only by manual review (missing auth, SSTI/XSS, path traversal).
- 5 out of 5 exploits work on the original and are blocked on the fixed version.

## Run it
```bash
pip install -r requirements.txt
python3 -m bandit -r vulnerable      # static analysis
python3 tests/test_exploits.py       # exploit before/after comparison
```
