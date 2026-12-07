# 🪐 Saturn Secrets

A one-time secret sharing service built with **FastAPI**. Designed with a DevSecOps architecture to safely share passwords, API keys, and sensitive notes via self-destructing links.

---

## Features

* Encryption at Rest
* Burn-After-Reading & TTL
* Granular Access Control
* Hardened Authentication
* Self-Hosted Anti-Spam CAPTCHA
* Container & Network Isolation
* Infrastructure as Code (Ansible)

---

## Architecture

```text
[ Browser ]
     │  HTTPS (Port 443 / TLS 1.3)
     ▼
[ Nginx ]
     │  Internal Loopback (127.0.0.1:8000)
     ▼
[ Podman Container ] ──► [ Persistent Host Volume (SQLite) ]
```

---

## Quick Local Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/Trid147/saturn-secrets.git
   cd saturn-secrets
   ```

2. **Create a `.env` file:**
   ```env
   SECRET_KEY=your_jwt_secret_key
   HTTPS_ENABLED=false
   ```

3. **Run with Podman Compose:**
   ```bash
   mkdir -p data
   podman-compose up -d --build
   ```
   Open `http://127.0.0.1:8000` in your browser.

---

## Automated Production Deployment (Ansible)

Deploy or update the application on your server using the included Ansible playbook:

```bash
ansible-playbook -i inventory.ini playbook.yml
```

## License
[MIT](LICENSE)

Real-time working website: https://saturn-secrets.ru