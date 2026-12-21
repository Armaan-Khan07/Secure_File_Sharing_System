# SecureShare - Secure File Sharing System (Flask)
Network Security subject project.

## Run
```bash
python -m venv venv
venv\Scripts\activate          # Windows   (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python app.py                  # http://127.0.0.1:5000
```

## Optional: HTTPS (TLS)
```bash
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=localhost"
python app.py                  # https://127.0.0.1:5000
```
(Self-signed cert: browser warning is normal. Secure cookie + HSTS auto-enable.)

## Security features -> threat mapping
| Threat | Defence |
|---|---|
| Password theft from DB | scrypt salted hashing (Werkzeug) |
| Brute force / credential stuffing | Rate limiting + 5-fail account lockout |
| User enumeration / timing attack | Generic error + dummy hash check |
| Session fixation / hijacking | session.clear() on login, HttpOnly, SameSite, Secure, 30-min expiry |
| CSRF | Flask-WTF token on every POST |
| XSS / clickjacking / MIME sniffing | Jinja autoescape, CSP, X-Frame-Options, nosniff |
| Data theft from disk | AES-256-GCM encryption at rest, random 96-bit nonce per file |
| File tampering | GCM auth tag + SHA-256 check -> TAMPER_DETECTED logged |
| Malicious upload / path traversal | Extension whitelist, secure_filename, UUID stored name, 10 MB cap |
| IDOR (access other user's file) | Every query checks owner_id |
| Link guessing / reuse | 256-bit random token, expiry, download limit, atomic counter |
| Sniffing on network | TLS (HTTPS) |
| Repudiation | Audit log (user, IP, action, time) |

## Testing demo (for viva)
1. Register 2 users, upload file as user A, try `/download/<id>` as user B -> 404 (IDOR blocked).
2. Wrong password 5 times -> account locked 5 min.
3. Open `uploads/<uuid>` file in Notepad -> unreadable ciphertext.
4. Flip one byte in an uploaded file -> download fails, TAMPER_DETECTED in audit log.
5. Share link with 1 download -> second use gives 404. Expired link -> 404.
6. Remove csrf_token from a form via DevTools -> request rejected (400).

## Limitations / future work
Master key stored on disk (use KMS/HSM in production), no 2FA, no antivirus scan, SQLite and in-memory limiter (use Redis in production).
