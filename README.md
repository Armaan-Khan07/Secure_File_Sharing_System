# 🔐 SecureShare — Secure File Sharing System

A secure file sharing web app built with **Python Flask** as a **Network Security** project. Files are encrypted at rest with **AES-256-GCM**, verified with **SHA-256** on every download, and shared only through **expiring, download-limited, revocable links**.

---

## ✨ Features

- **User accounts**: register / login / logout with scrypt password hashing
- **Encrypted storage**: every file is encrypted with AES-256-GCM before it touches the disk
- **Integrity checks**: GCM authentication tag + SHA-256 hash verified on every download (tampering is detected and logged)
- **Secure share links**: random 256-bit tokens, custom expiry (1 min to 24 h), download limit (1 to 10)
- **Audit logs**: login, upload, download, share, delete and tamper events are recorded per user
- **Optional HTTPS**: runs on TLS automatically if certificates are present

---

## 📸 Screenshots

| Login | Dashboard |
|-------|-----------|
| ![Login](docs/screenshots/login.png) | ![Dashboard](docs/screenshots/dashboard.png) |

| Share Link | Audit Log |
|------------|-----------|
| ![Share link](docs/screenshots/share.png) | ![Audit log](docs/screenshots/logs.png) |

---

## 🛡️ Security Design

| # | Threat | Protection |
|---|--------|-----------|
| 1 | Password theft / weak storage | scrypt hashing (Werkzeug), strong-password rule |
| 2 | Brute-force login | Flask-Limiter + account lockout (5 fails = 5 min lock) |
| 3 | Username enumeration / timing | Generic error message + dummy hash check |
| 4 | CSRF | Flask-WTF CSRF token on every POST |
| 5 | Session fixation / hijacking | `session.clear()` on login, HttpOnly + SameSite cookies, 30 min lifetime |
| 6 | Data leak from disk | AES-256-GCM encryption at rest, random stored filenames |
| 7 | File tampering | GCM tag + SHA-256 check on every download |
| 8 | IDOR (accessing others' files) | Owner-only queries (`own_file_or_404`) |
| 9 | Malicious uploads | Extension whitelist, `secure_filename`, 10 MB size limit |
| 10 | Share-link abuse | Expiry, download cap, atomic counter update (no race condition) |
| 11 | XSS / clickjacking / sniffing | CSP, X-Frame-Options, nosniff, Referrer-Policy, no-store, HSTS |
| 12 | Sniffing in transit | HTTPS/TLS support |

---

## 🧰 Tech Stack

- **Backend**: Python, Flask
- **Crypto**: `cryptography` (AES-GCM), `hashlib` (SHA-256), Werkzeug (scrypt)
- **Security libs**: Flask-WTF (CSRF), Flask-Limiter (rate limiting)
- **Database**: SQLite
- **Frontend**: HTML, CSS (Jinja2 templates)

---

## 📁 Project Structure

```
Secure_File_Sharing_System/
├── app.py              # Main Flask application
├── requirements.txt    # Dependencies
├── templates/          # HTML pages (login, register, dashboard, share, logs)
├── static/             # CSS / assets
├── keys/               # Auto-generated keys (git-ignored)
├── uploads/            # Encrypted files (git-ignored)
├── certs/              # Optional TLS certificate (git-ignored)
└── secureshare.db      # SQLite database (git-ignored, auto-created)
```

---

## 🚀 Getting Started

```bash
# 1. Clone
git clone https://github.com/Armaan-Khan07/Secure_File_Sharing_System.git
cd Secure_File_Sharing_System

# 2. Create virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # Linux / Mac

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run
python app.py
```

Open **http://127.0.0.1:5000**

### Enable HTTPS (optional)

```bash
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=localhost"
python app.py
```

Now open **https://127.0.0.1:5000** (the browser will warn about the self-signed certificate, which is expected for local testing).

---

## 🧪 How It Works

1. **Upload**: the file is read, hashed (SHA-256), encrypted (AES-256-GCM with a random nonce) and saved under a random name.
2. **Download**: the file is decrypted, the GCM tag and SHA-256 hash are verified, and only then is it sent.
3. **Share**: the owner creates a link with an expiry time and download limit. Anyone with the link can download until it expires or the limit is reached.

---

## ⚠️ Limitations and Future Work

- Single master key for all files (could move to per-file keys or a KMS)
- Rate-limit storage is in memory (use Redis in production)
- SQLite is fine for a demo; use PostgreSQL for production
- Possible additions: 2FA/TOTP, antivirus scanning, share-link revocation UI, email notifications

---

## 📜 License

MIT License. Free to use for learning.

---

## 👤 Author

**Armaan** ([@Armaan-Khan07](https://github.com/Armaan-Khan07))
B.Tech AI & Data Science, CAHCET
