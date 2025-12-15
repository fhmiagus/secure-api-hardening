from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, constr
from jose import JWTError, jwt
from passlib.context import CryptContext
from datetime import datetime, timedelta
from typing import Optional
from pydantic import BaseModel, StringConstraints
from typing import Annotated
import logging
import time

# =========================
# CONFIG & GLOBALS
# =========================

SECRET_KEY = "super-secret-key-ganti-sendiri"  # di real project seharusnya pakai env var
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# rate limit: 20 request per 60 detik per IP
RATE_LIMIT_REQUESTS = 20
RATE_LIMIT_WINDOW = 60  # seconds

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

# fake user DB (demo saja)
fake_users_db = {
    "fahmi": {
        "username": "fahmi",
        "full_name": "Fahmi Agus Sulistio",
        "hashed_password": pwd_context.hash("Password123!"),
        "disabled": False,
    }
}

# in-memory storage untuk rate limit & failed login
rate_limit_store = {}       # {ip: [(timestamp1), (timestamp2), ...]}
failed_login_store = {}     # {ip: count}


# =========================
# LOGGING SETUP
# =========================

logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

# =========================
# MODELS
# =========================

class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: Optional[str] = None


class User(BaseModel):
    username: str
    full_name: Optional[str] = None
    disabled: Optional[bool] = None


class UserInDB(User):
    hashed_password: str


class SecureInput(BaseModel):
    # contoh input yang divalidasi ketat
    amount: float
    description: Annotated[str, StringConstraints(min_length=3, max_length=200)]

# =========================
# SECURITY UTILS
# =========================

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password):
    return pwd_context.hash(password)


def get_user(db, username: str) -> Optional[UserInDB]:
    if username in db:
        user_dict = db[username]
        return UserInDB(**user_dict)
    return None


def authenticate_user(db, username: str, password: str):
    user = get_user(db, username)
    if not user:
        return False
    if not verify_password(password, user.hashed_password):
        return False
    return user


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


async def get_current_user(token: str = Depends(oauth2_scheme)) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials / token invalid",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except JWTError:
        logging.warning("Invalid JWT token detected")
        raise credentials_exception
    user = get_user(fake_users_db, username=token_data.username)
    if user is None:
        raise credentials_exception
    if user.disabled:
        raise HTTPException(status_code=400, detail="Inactive user")
    return user


# =========================
# APP INIT
# =========================

app = FastAPI(
    title="Secure API Hardening Demo",
    description="Mini project untuk IT Security",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)


# =========================
# MIDDLEWARE: SECURITY HEADERS & RATE LIMIT
# =========================

@app.middleware("http")
async def add_security_headers_and_rate_limit(request: Request, call_next):
    client_ip = request.client.host

    # ---- RATE LIMIT SEDERHANA ----
    now = time.time()
    requests_ts = rate_limit_store.get(client_ip, [])
    # buang timestamp yang sudah lewat window
    requests_ts = [ts for ts in requests_ts if now - ts < RATE_LIMIT_WINDOW]
    if len(requests_ts) >= RATE_LIMIT_REQUESTS:
        logging.warning(f"Rate limit hit by IP {client_ip} on path {request.url.path}")
        raise HTTPException(
            status_code=429,
            detail="Too many requests - rate limit exceeded"
        )
    requests_ts.append(now)
    rate_limit_store[client_ip] = requests_ts

     # eksekusi request
    response = await call_next(request)

    # tambahkan security headers (aman untuk semua path)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"

    # CSP kita aktifkan untuk endpoint biasa, tapi TIDAK untuk /docs dan /openapi.json
    path = request.url.path
    if not (path.startswith("/docs") or path.startswith("/redoc") or path.startswith("/openapi.json")):
        response.headers["Content-Security-Policy"] = "default-src 'self'"

    # log basic access
    logging.info(
        f"IP={client_ip} METHOD={request.method} PATH={request.url.path} STATUS={response.status_code}"
    )

    return response


# =========================
# ROUTES
# =========================

@app.get("/")
def root():
    return {"message": "Secure API Hardening Demo is running"}


@app.post("/login", response_model=Token)
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    client_ip = request.client.host

    # Basic username/password validation
    username = form_data.username.strip()
    password = form_data.password

    if not username or not password:
        raise HTTPException(status_code=400, detail="Username and password required")

    user = authenticate_user(fake_users_db, username, password)
    if not user:
        # failed login tracking
        failed_login_store[client_ip] = failed_login_store.get(client_ip, 0) + 1
        logging.warning(
            f"Failed login from IP={client_ip}, username={username}, count={failed_login_store[client_ip]}"
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # reset failed counter jika berhasil login
    failed_login_store[client_ip] = 0

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    logging.info(f"Successful login from IP={client_ip}, username={username}")
    return {"access_token": access_token, "token_type": "bearer"}


@app.post("/secure-transaction")
async def secure_transaction(
    payload: SecureInput,
    current_user: User = Depends(get_current_user),
):
    """
    Endpoint sensitif yang:
    - hanya bisa diakses dengan Bearer JWT token
    - inputnya tervalidasi (amount, description)
    """
    # contoh simple business logic
    if payload.amount <= 0:
        raise HTTPException(status_code=400, detail="Amount must be positive")

    logging.info(
        f"Secure transaction by user={current_user.username}, amount={payload.amount}, desc={payload.description}"
    )

    return {
        "status": "ok",
        "processed_by": current_user.username,
        "amount": payload.amount,
        "description": payload.description,
    }


@app.get("/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_user)):
    return current_user
