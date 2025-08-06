from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel
from pydantic_settings import BaseSettings
from authlib.integrations.starlette_client import OAuth
from starlette.middleware.sessions import SessionMiddleware
import secrets


class Settings(BaseSettings):
    google_client_id: str
    google_client_secret: str
    secret_key: str = secrets.token_urlsafe(32)

    class Config:
        env_file = ".env"


class User(BaseModel):
    id: str
    email: str
    name: str
    picture: str | None = None


settings = Settings()
app = FastAPI(title="FastAPI Google OAuth Example")

app.add_middleware(SessionMiddleware, secret_key=settings.secret_key)

oauth = OAuth()
oauth.register(
    "google",
    client_id=settings.google_client_id,
    client_secret=settings.google_client_secret,
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={"scope": "openid email profile"},
)


def get_current_user(request: Request) -> User | None:
    user_data = request.session.get("user")
    if user_data:
        return User(**user_data)
    return None


def require_auth(request: Request) -> User:
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def home(request: Request):
    user = get_current_user(request)
    return HTMLResponse(f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>FastAPI Google OAuth</title>
        <style>
            body {{ font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; }}
            .user-card {{ background: #f5f5f5; padding: 20px; border-radius: 8px; margin: 20px 0; }}
            .btn {{ background: #4285f4; color: white; padding: 10px 20px; text-decoration: none; border-radius: 4px; display: inline-block; }}
            .btn:hover {{ background: #357ae8; }}
            .logout-btn {{ background: #dc3545; }}
            .logout-btn:hover {{ background: #c82333; }}
        </style>
    </head>
    <body>
        <h1>FastAPI Google OAuth Demo</h1>
        {
        f'''
        <div class="user-card">
            <h2>Welcome, {user.name}!</h2>
            <p><strong>Email:</strong> {user.email}</p>
            <p><strong>User ID:</strong> {user.id}</p>
            {f'<img src="{user.picture}" alt="Profile Picture" style="width: 100px; height: 100px; border-radius: 50%;">' if user.picture else ""}
            <br><br>
            <a href="/logout" class="btn logout-btn">Logout</a>
        </div>
        '''
        if user
        else '''
        <p>You are not logged in.</p>
        <a href="/login" class="btn">Login with Google</a>
        '''
    }
    </body>
    </html>
    """)


@app.get("/login", include_in_schema=False)
async def login_via_google(request: Request):
    redirect_uri = request.url_for("auth_via_google")
    return await oauth.google.authorize_redirect(request, redirect_uri)


@app.get("/auth/google", include_in_schema=False)
async def auth_via_google(request: Request):
    token = await oauth.google.authorize_access_token(request)
    user_info = token["userinfo"]

    if user_info:
        user_data = {
            "id": user_info["sub"],
            "email": user_info["email"],
            "name": user_info["name"],
            "picture": user_info.get("picture"),
        }
        request.session["user"] = user_data

    return RedirectResponse(url="/")


@app.get("/logout", include_in_schema=False)
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/")


@app.post("/echo")
async def echo(message: str):
    return message


@app.get("/profile")
async def profile(request: Request, user: User = Depends(require_auth)):
    return user


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
