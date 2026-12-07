import os
import secrets

import requests
from dotenv import load_dotenv
from flask import (
    Flask, render_template, redirect,
    request, session, url_for, abort
)
from werkzeug.middleware.proxy_fix import ProxyFix

load_dotenv()

app = Flask(__name__)

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_proto=1,
    x_host=1,
)

app.secret_key = os.environ["FLASK_SECRET_KEY"]

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("RENDER") == "true",
)

YANDEX_CLIENT_ID = os.getenv("YANDEX_CLIENT_ID")
YANDEX_CLIENT_SECRET = os.getenv("YANDEX_CLIENT_SECRET")

YANDEX_AUTH_URL = "https://oauth.yandex.ru/authorize"
YANDEX_TOKEN_URL = "https://oauth.yandex.ru/token"
YANDEX_USER_URL = "https://login.yandex.ru/info"


# Главная страница
@app.route("/")
def home():
    return render_template("index.html")


# Начало авторизации
@app.route("/login")
def login():
    if not YANDEX_CLIENT_ID or not YANDEX_CLIENT_SECRET:
        return "Авторизация ещё не настроена", 503

    # Защита от подмены OAuth-перехода
    state = secrets.token_urlsafe(32)
    session["oauth_state"] = state

    params = {
        "response_type": "code",
        "client_id": YANDEX_CLIENT_ID,
        "redirect_uri": url_for(
            "auth_callback", _external=True
        ),
        "state": state,
        "scope": "login:info",
    }

    from urllib.parse import urlencode

    return redirect(
        YANDEX_AUTH_URL + "?" + urlencode(params)
    )


# Возврат после авторизации Яндекса
@app.route("/auth/callback")
def auth_callback():
    if request.args.get("error"):
        return "Авторизация отменена или отклонена", 400

    saved_state = session.pop("oauth_state", None)
    returned_state = request.args.get("state")

    if (
        not saved_state
        or not returned_state
        or not secrets.compare_digest(
            saved_state, returned_state
        )
    ):
        abort(403)

    code = request.args.get("code")

    if not code:
        abort(400)

    redirect_uri = url_for(
        "auth_callback", _external=True
    )

    try:
        # Меняем код подтверждения на токен
        token_response = requests.post(
            YANDEX_TOKEN_URL,
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": YANDEX_CLIENT_ID,
                "client_secret": YANDEX_CLIENT_SECRET,
                "redirect_uri": redirect_uri,
            },
            timeout=10,
        )
        token_response.raise_for_status()

        access_token = token_response.json()[
            "access_token"
        ]

        # Получаем данные пользователя
        user_response = requests.get(
            YANDEX_USER_URL,
            headers={
                "Authorization": f"OAuth {access_token}"
            },
            timeout=10,
        )
        user_response.raise_for_status()

        user = user_response.json()

    except (requests.RequestException, ValueError, KeyError):
        app.logger.exception("Ошибка авторизации Яндекса")
        return "Не удалось завершить авторизацию", 502

    user_id = user.get("id")

    if not user_id:
        abort(403)

    viewer_name = (
        user.get("first_name")
        or user.get("display_name")
        or user.get("login")
        or "Таинственный зритель"
    )

    # Сохраняем минимальные данные в сессии
    session.clear()
    session["user_id"] = str(user_id)
    session["viewer_name"] = viewer_name

    return redirect(url_for("magic"))


# Защищённая магическая страница
@app.route("/magic")
def magic():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template(
        "magic.html",
        viewer_name=session["viewer_name"]
    )


# Выход из аккаунта
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
