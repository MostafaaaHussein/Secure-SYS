"""
Secure Cookies and Digital Signature System
============================================
Part A : Cookie protection using HMAC-SHA256
Part B : RSA key-pair generation and digital signatures
Bonus  : Key-substitution and message-key-substitution attacks
"""

import os, hmac, hashlib, base64, json, time
from flask import (Flask, render_template, request, redirect,
                   url_for, session, make_response, flash, jsonify)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend

app = Flask(__name__)
app.secret_key = os.urandom(32)

UPLOAD_FOLDER = "uploads"
KEYS_FOLDER   = "keys"
SIG_FOLDER    = "signatures"
for d in [UPLOAD_FOLDER, KEYS_FOLDER, SIG_FOLDER]:
    os.makedirs(d, exist_ok=True)

# ═══════════════════════════════════════════════════════════════
# PART A  –  HMAC Cookie Protection
# ═══════════════════════════════════════════════════════════════
HMAC_SECRET_KEY = os.urandom(32)   # stays on server ONLY
COOKIE_NAME     = "secure_session"
COOKIE_EXPIRES  = 3600

USERS = {
    "alice": {"password": hashlib.sha256(b"alice123").hexdigest(), "role": "admin"},
    "bob":   {"password": hashlib.sha256(b"bob456").hexdigest(),   "role": "user"},
}

def build_payload(username, role):
    return {"username": username, "role": role,
            "expires_at": int(time.time()) + COOKIE_EXPIRES}

def sign_payload(payload):
    msg = json.dumps(payload, sort_keys=True).encode()
    tag = hmac.new(HMAC_SECRET_KEY, msg, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(tag).decode()

def verify_cookie(cookie_value):
    try:
        raw  = base64.urlsafe_b64decode(cookie_value + "==")
        data = json.loads(raw)
    except Exception:
        return False, None, "Cookie is malformed – cannot decode/parse"
    payload  = data.get("payload")
    received = data.get("mac")
    if payload is None or received is None:
        return False, None, "Cookie missing payload or MAC field"
    expected = sign_payload(payload)
    if not hmac.compare_digest(expected, received):
        return False, None, "MAC mismatch – tampering detected!"
    if int(time.time()) > payload.get("expires_at", 0):
        return False, None, "Cookie has expired"
    return True, payload, "OK"

def set_secure_cookie(resp, username, role):
    payload  = build_payload(username, role)
    mac      = sign_payload(payload)
    encoded  = base64.urlsafe_b64encode(
        json.dumps({"payload": payload, "mac": mac}).encode()
    ).decode().rstrip("=")
    resp.set_cookie(COOKIE_NAME, encoded, httponly=True, samesite="Lax")
    return encoded

@app.route("/", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","").strip()
        user     = USERS.get(username)
        pw_hash  = hashlib.sha256(password.encode()).hexdigest()
        if user and hmac.compare_digest(user["password"], pw_hash):
            resp       = make_response(redirect(url_for("dashboard")))
            cookie_raw = set_secure_cookie(resp, username, user["role"])
            session["last_cookie"] = cookie_raw
            session["username"]    = username
            flash("Login successful!", "success")
            return resp
        flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    valid, payload, reason = verify_cookie(request.cookies.get(COOKIE_NAME,""))
    return render_template("dashboard.html", valid=valid, payload=payload,
                           reason=reason, cookie_raw=request.cookies.get(COOKIE_NAME,""))

@app.route("/protected")
def protected():
    valid, payload, reason = verify_cookie(request.cookies.get(COOKIE_NAME,""))
    if not valid:
        flash(f"Access denied: {reason}", "danger")
        return redirect(url_for("login"))
    return render_template("protected.html", payload=payload)

@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie(COOKIE_NAME)
    session.clear()
    flash("Logged out.", "info")
    return resp

@app.route("/api/verify_cookie", methods=["POST"])
def api_verify_cookie():
    data = request.get_json()
    valid, payload, reason = verify_cookie(data.get("cookie",""))
    return jsonify({"valid": valid, "payload": payload, "reason": reason})

# ═══════════════════════════════════════════════════════════════
# PART B  –  RSA Key-Pair Generation & Digital Signatures
# ═══════════════════════════════════════════════════════════════
def gen_keypair(key_id):
    priv_key = generate_private_key(65537, 2048, default_backend())
    pub_key  = priv_key.public_key()
    priv_pem = priv_key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.PKCS8,
                  serialization.NoEncryption()).decode()
    pub_pem  = pub_key.public_bytes(serialization.Encoding.PEM,
                  serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    open(f"{KEYS_FOLDER}/{key_id}_private.pem","w").write(priv_pem)
    open(f"{KEYS_FOLDER}/{key_id}_public.pem","w").write(pub_pem)
    return priv_pem, pub_pem

def sign_file(file_bytes, priv_pem):
    priv = serialization.load_pem_private_key(priv_pem.encode(), None, default_backend())
    return priv.sign(file_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256())

def verify_sig(file_bytes, signature, pub_pem):
    try:
        pub = serialization.load_pem_public_key(pub_pem.encode(), default_backend())
        pub.verify(signature, file_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256())
        return True, "Signature is VALID – file is authentic and unmodified."
    except InvalidSignature:
        return False, "Signature is INVALID – file has been tampered with!"
    except Exception as e:
        return False, f"Error: {e}"

@app.route("/sign", methods=["GET","POST"])
def sign_page():
    KEY_ID       = "demo"
    priv_path    = f"{KEYS_FOLDER}/{KEY_ID}_private.pem"
    pub_path     = f"{KEYS_FOLDER}/{KEY_ID}_public.pem"
    keys_exist   = os.path.exists(priv_path) and os.path.exists(pub_path)
    pub_pem      = open(pub_path).read()  if keys_exist else ""
    priv_pem     = open(priv_path).read() if keys_exist else ""
    sig_path     = f"{SIG_FOLDER}/latest.sig"
    orig_path    = f"{UPLOAD_FOLDER}/latest_original.txt"
    sig_b64      = None
    file_content = None
    if os.path.exists(sig_path):
        sig_b64 = base64.b64encode(open(sig_path,"rb").read()).decode()
    if os.path.exists(orig_path):
        file_content = open(orig_path).read()

    if request.method == "POST":
        action = request.form.get("action")

        if action == "generate_keys":
            priv_pem, pub_pem = gen_keypair(KEY_ID)
            keys_exist = True
            flash("RSA 2048-bit key pair generated successfully.", "success")

        elif action == "sign_file":
            if not keys_exist:
                flash("Generate keys first!", "danger")
                return redirect(url_for("sign_page"))
            uploaded = request.files.get("file")
            if uploaded and uploaded.filename:
                file_bytes = uploaded.read()
            else:
                file_bytes = request.form.get("file_text","Hello, world!").encode()
            open(orig_path,"wb").write(file_bytes)
            file_content = file_bytes.decode(errors="replace")
            sig = sign_file(file_bytes, priv_pem)
            open(sig_path,"wb").write(sig)
            sig_b64 = base64.b64encode(sig).decode()
            flash("File signed with RSA private key (SHA-256 + PSS).", "success")

        elif action == "verify_original":
            if not os.path.exists(sig_path):
                flash("Sign a file first.", "danger")
                return redirect(url_for("sign_page"))
            fb   = open(orig_path,"rb").read()
            sig  = open(sig_path,"rb").read()
            ok, msg = verify_sig(fb, sig, pub_pem)
            flash(msg, "success" if ok else "danger")

        elif action == "tamper_and_verify":
            if not os.path.exists(sig_path):
                flash("Sign a file first.", "danger")
                return redirect(url_for("sign_page"))
            original = open(orig_path,"rb").read()
            sig      = open(sig_path,"rb").read()
            tampered = original + b"\n[TAMPERED: injected extra content!]"
            file_content = tampered.decode(errors="replace")
            ok, msg  = verify_sig(tampered, sig, pub_pem)
            flash(f"TAMPERED FILE: {msg}", "success" if ok else "danger")

    return render_template("sign.html", keys_exist=keys_exist,
        pub_pem=pub_pem, priv_pem=priv_pem, sig_b64=sig_b64, file_content=file_content)

# ═══════════════════════════════════════════════════════════════
# BONUS  –  Key-Substitution & Message-Key-Substitution Attacks
# ═══════════════════════════════════════════════════════════════
def small_keypair(p, q, e):
    n   = p * q
    phi = (p-1)*(q-1)
    d   = pow(e, -1, phi)
    return n, phi, e, d

@app.route("/bonus", methods=["GET","POST"])
def bonus_page():
    result = None
    if request.method == "POST":
        attack = request.form.get("attack","key_substitution")

        # Victim key pair (small for demo clarity)
        n, phi, e, d = small_keypair(61, 53, 17)  # n=3233, phi=3120
        msg_str = "Hi"
        M = int.from_bytes(msg_str.encode(), "big") % n   # 18537 → M < n
        S = pow(M, d, n)                                   # legitimate signature

        if attack == "key_substitution":
            # Attacker uses SAME n, picks different e2
            e2  = 23
            d2  = pow(e2, -1, phi)
            S2  = pow(M, d2, n)
            ok  = (pow(S2, e2, n) == M)
            result = {
                "type":  "Key Substitution Attack",
                "steps": [
                    ("Victim key",   f"e={e}, d={d}, n={n}"),
                    ("Original msg", f"M = '{msg_str}' → int {M}"),
                    ("Legit sig",    f"S = M^d mod n = {M}^{d} mod {n} = {S}"),
                    ("Attacker picks e2=23", f"d2 = 23⁻¹ mod {phi} = {d2}"),
                    ("Attacker re-signs",    f"S2 = M^d2 mod n = {M}^{d2} mod {n} = {S2}"),
                    ("Verify(M, S2, e2, n)", f"{S2}^{e2} mod {n} = {pow(S2,e2,n)} == M?  → {'✅ PASSES' if ok else '❌ FAILS'}"),
                ],
                "verdict": ok,
                "explanation": (
                    "The attacker chose the SAME modulus n but a different exponent pair (e2, d2). "
                    "Because they know the factorisation of n (possible only with small n), they "
                    "can compute d2 and re-sign the original message. Verification succeeds under "
                    "the attacker's public key (e2, n). In real RSA the 2048-bit n is unfactorable, "
                    "BUT if a system accepts ANY public key without certificate verification (PKI), "
                    "an attacker can substitute their own key and impersonate the signer."
                )
            }
        else:
            # Attacker's own key pair
            n_a, phi_a, e_a, d_a = small_keypair(71, 67, 13)  # n_a=4757
            S_prime = 999
            M_prime = pow(S_prime, e_a, n_a)        # attacker computes a matching message
            ok = (pow(S_prime, e_a, n_a) == M_prime)
            result = {
                "type":  "Message-Key Substitution Attack",
                "steps": [
                    ("Victim key",          f"e={e}, n={n}"),
                    ("Victim signed msg",   f"M='{msg_str}' (int {M}), S={S}"),
                    ("Attacker's key",      f"e_a={e_a}, d_a={d_a}, n_a={n_a}"),
                    ("Attacker picks S'=999", "arbitrary signature value"),
                    ("Compute M'",          f"M' = S'^e_a mod n_a = {S_prime}^{e_a} mod {n_a} = {M_prime}"),
                    ("Verify(M', S', e_a, n_a)", f"{S_prime}^{e_a} mod {n_a} = {pow(S_prime,e_a,n_a)} == M'={M_prime}?  → {'✅ PASSES' if ok else '❌ FAILS'}"),
                    ("Was M' ever signed?",  "❌ NO – the original signer never touched M'"),
                ],
                "verdict": ok,
                "explanation": (
                    "The attacker never interacted with the victim's key. They generated their OWN "
                    "RSA key pair (e_a, d_a, n_a) and chose a random S'. By computing "
                    "M' = S'^e_a mod n_a they get a value guaranteed to verify against (S', e_a, n_a). "
                    "This is an existential forgery: a valid (M', S', PK_attacker) triple that the "
                    "original signer never produced. The defence is PKI – the receiver must verify "
                    "that the public key belongs to the claimed sender before trusting the signature."
                )
            }

    return render_template("bonus.html", result=result)

if __name__ == "__main__":
    app.run(debug=True, port=5000)
