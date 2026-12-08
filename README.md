# Credential Security Auditor

A local-first educational Python application for assessing password hygiene across user-provided test accounts.

## Features

- Password strength estimation using zxcvbn.
- Detection of identical passwords reused across saved accounts.
- Encrypted local vault using Fernet encryption and a key derived with Scrypt.
- Password generation using Python's `secrets` module.
- Pwned Passwords range API integration using k-anonymity.
- JSON security assessment report that excludes plaintext passwords.
- Local Flask dashboard with CSRF token checks.

## Important scope and safety notes

This is an educational portfolio project, not a production password manager or a substitute for a professional security audit. Use dummy credentials for demonstrations. Do not enter passwords for important personal accounts.

The application runs on `127.0.0.1` only. Do not expose Flask's development server to the internet. Keep `vault.enc` private and backed up securely. If the master password is lost, the vault cannot be decrypted.

The breach checker sends only the first five characters of a SHA-1 password hash to the Pwned Passwords range endpoint. The full password and full hash are not sent. SHA-1 is used here only to match the service's protocol; it is not used to store passwords.

## Windows setup

Open PowerShell in this project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
pip install -r requirements.txt
py app.py
```

If PowerShell blocks activation, run this for the current terminal only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Open http://127.0.0.1:5000 in your browser.

On first launch, create a strong master password of at least 12 characters. Remember it: there is no password-reset feature.

## Suggested demo

1. Create the vault using a strong master password.
2. Add `demo-one.test` with username `alice@example.test` and password `Summer2024!`.
3. Add `demo-two.test` with username `alice@example.test` and the same password.
4. Add another account with a different dummy password.
5. Observe the reuse and strength findings.
6. Try the password generator.
7. Export the JSON report and confirm it contains no plaintext passwords.
8. Test breach checking with a dummy password only.

## Project structure

```text
app.py                 Flask routes and application startup
vault.py               Encrypted local vault
password_tools.py      Password analysis and generation
breach_checker.py      Pwned Passwords range API client
auditor.py             Reuse detection and assessment report
templates/             HTML templates
static/style.css       Dashboard styling
reports/               Generated reports (ignored by Git)
```

## Limitations

- Account discovery across arbitrary websites is not possible through a universal public API.
- Password reuse is checked only among accounts the user has added to this local vault.
- Breach checking is optional and requires an internet connection.
- Password strength is an estimate, not a guarantee of account security.
- This app does not automatically log in to websites or change third-party account passwords.
- The current implementation is single-user and intended for local demonstration.

## Security concepts demonstrated

Password hygiene, password reuse, credential exposure, k-anonymity, symmetric encryption, key derivation, CSRF protection, secure random generation, and risk reporting.
