# StegoChat – Secure Messaging Web App Using Image Steganography

**Live demo:** https://stegochat-dazg.onrender.com
(free hosting — the first load after a quiet spell can take 30–60 seconds while the server wakes up)

Users register/log in, hide text messages inside images (LSB steganography, optional AES encryption
via a shared secret key), send them to other users, and keep a message history.

Mini project for *Secure Full Stack and Web Development* (CB3603-1), B.Tech CSE (Cyber Security),
NMAM Institute of Technology, Nitte.

## Features
- User authentication (hashed passwords, sessions)
- LSB steganography on RGB pixels (lossless PNG output) with a magic header + length prefix
- Optional secret key -> PBKDF2-HMAC-SHA256 (200k iterations) + Fernet (AES-128-CBC + HMAC) encryption
- Inbox (unread badge), Sent history, download stego image, standalone Decode page
- Access control: only sender/receiver can view an image; only the receiver can read the message

## Run locally
    pip install -r requirements.txt
    python app.py          # http://127.0.0.1:5000

## Deployment (Render, free)
Hosted on Render at https://stegochat-dazg.onrender.com using the `render.yaml` blueprint in this repo:
Render installs `requirements.txt`, generates a `SECRET_KEY` and starts the app with gunicorn.
To redeploy after changing the code, open the service in Render and use **Manual Deploy** (or let auto-deploy pick up new commits, if enabled).

Free-tier notes: the app sleeps after ~15 minutes idle (first load takes ~30–60 s), and the SQLite
database and uploaded images are reset whenever the service restarts or redeploys.

## Structure
    app.py        routes, auth, SQLite
    stego.py      encode / decode / encryption
    templates/    Jinja pages      static/style.css
    instance/     SQLite DB        uploads/  stego images
    render.yaml   Render deployment config
    extras/       caesar_cipher.py (classical cipher demo)

## Notes / limitations
- Stego images must stay PNG (JPEG compression destroys LSB data); avoid apps that recompress images.
- Steganography hides the message; encryption protects it. Use a secret key for real confidentiality.
