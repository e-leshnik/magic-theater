
import os
import json
import secrets
import hashlib
import base64

import requests
from dotenv import load_dotenv
from flask import (
    Flask, render_template, redirect,
    request, session, url_for, abort
)
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

app = Flask(__name__)

app.secret_key = os.environ["FLASK_SECRET_KEY"]

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_proto=1,
    x_host=1,
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("RENDER") == "true",
)

VK_CLIENT_ID = os.getenv("VK_CLIENT_ID")

# Адрес должен точно совпадать с VK ID
VK_REDIRECT_URI = (
    "https://evelina-magic-theater.onrender.com"
    "/auth/vk/callback"
)

VK_AUTH_URL = "https://id.vk.ru/authorize"
VK_TOKEN_URL = "https://id.vk.ru/oauth2/auth"
VK_USER_URL = "https://id.vk.ru/oauth2/user_info"


@app.route("/")
def home():
    return render_template("index.html")


# Начало авторизации
@app.route("/login")
def login():
    if "user_id" in session:
        return redirect(url_for("magic"))

    if not VK_CLIENT_ID:
        return "VK ID ещё не настроен", 503

    # Генерируем защитные параметры
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)

    challenge_bytes = hashlib.sha256(
        verifier.encode("ascii")
    ).digest()

    challenge = base64.urlsafe_b64encode(
        challenge_bytes
    ).rstrip(b"=").decode("ascii")

    session["vk_state"] = state
    session["vk_verifier"] = verifier

    params = {
        "client_id": VK_CLIENT_ID,
        "redirect_uri": VK_REDIRECT_URI,
        "response_type": "code",
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }

    from urllib.parse import urlencode

    return redirect(
        VK_AUTH_URL + "?" + urlencode(params)
    )


# Возврат из VK ID
@app.route("/auth/vk/callback")
def vk_callback():
    # VK может передать параметры по отдельности
    # или внутри JSON-параметра payload
    data = request.args.to_dict()

    if "payload" in data:
        try:
            payload = json.loads(data["payload"])
            if not isinstance(payload, dict):
                abort(400)
            data = payload
        except (ValueError, TypeError):
            abort(400)

    if data.get("error"):
        return "Вход через VK отклонён или отменён", 400

    saved_state = session.pop("vk_state", None)
    verifier = session.pop("vk_verifier", None)

    returned_state = data.get("state")

    if (
        not saved_state
        or not returned_state
        or not verifier
        or not secrets.compare_digest(
            saved_state, returned_state
        )
    ):
        abort(403)

    code = data.get("code")
    device_id = data.get("device_id")

    if not code or not device_id:
        return "VK не вернул code или device_id", 400

    try:
        # Обмен кода на токен
        token_response = requests.post(
            VK_TOKEN_URL,
            params={
                "grant_type": "authorization_code",
                "client_id": VK_CLIENT_ID,
                "redirect_uri": VK_REDIRECT_URI,
                "code_verifier": verifier,
                "device_id": device_id,
                "state": saved_state,
            },
            data={"code": code},
            timeout=15,
        )
        token_response.raise_for_status()
        token_data = token_response.json()

        # Проверяем state также в ответе VK
        token_state = token_data.get("state")

        if (
            not token_state
            or not secrets.compare_digest(
                saved_state, str(token_state)
            )
        ):
            abort(403)

        access_token = token_data["access_token"]

        # Запрашиваем профиль
        user_response = requests.post(
            VK_USER_URL,
            params={"client_id": VK_CLIENT_ID},
            data={"access_token": access_token},
            timeout=15,
        )
        user_response.raise_for_status()

        user_data = user_response.json()
        user = user_data["user"]

        user_id = user["user_id"]

    except (requests.RequestException, ValueError,
            KeyError, TypeError):
        app.logger.exception("Ошибка VK ID")
        return "Не удалось завершить вход через VK", 502

    # Создаём сессию только после успешной
    # проверки данных VK
    viewer_name = (
        user.get("first_name")
        or "Таинственный зритель"
    )

    session.clear()
    session["user_id"] = str(user_id)
    session["viewer_name"] = viewer_name

    return redirect(url_for("magic"))


# Защищённая страница
@app.route("/magic")
def magic():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "magic.html",
        viewer_name=session.get(
            "viewer_name",
            "Таинственный зритель"
        )
    )


# Выход
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
