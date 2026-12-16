
import os
import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import (
    create_engine, Column, Integer, String, ForeignKey,
    DateTime, Boolean
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from jose import jwt, JWTError

# ---------------- SETTINGS ----------------

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./game.db")

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_SECRET_BEFORE_DEPLOY")
ALGORITHM = "HS256"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
    if DATABASE_URL.startswith("sqlite") else {}
)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()
app = FastAPI(title="Jahan Ghodrat API")
security = HTTPBearer()

# ---------------- DATABASE ----------------

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(30), unique=True, nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Country(Base):
    __tablename__ = "countries"

    id = Column(Integer, primary_key=True)
    name = Column(String(50), unique=True, nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"), unique=True, nullable=True)
    coins = Column(Integer, default=10000)
    oil = Column(Integer, default=100)
    health = Column(Integer, default=1000)
    max_health = Column(Integer, default=1000)


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------- INITIAL COUNTRIES ----------------

COUNTRIES = [
    "ایران", "آمریکا", "روسیه", "چین", "آلمان",
    "فرانسه", "انگلیس", "ژاپن", "ترکیه", "ایتالیا",
    "برزیل", "هند", "پاکستان", "عربستان", "کره جنوبی",
    "کره شمالی", "اوکراین", "مصر", "عراق", "اسپانیا",
    "کانادا", "استرالیا", "لهستان", "مکزیک", "پرتغال"
]


@app.on_event("startup")
def seed_countries():
    db = SessionLocal()
    try:
        for name in COUNTRIES:
            exists = db.query(Country).filter_by(name=name).first()
            if not exists:
                db.add(Country(name=name))
        db.commit()
    finally:
        db.close()


# ---------------- PASSWORD SECURITY ----------------

def hash_password(password: str) -> str:
    salt = os.urandom(16)
    hashed = hashlib.scrypt(
        password.encode(),
        salt=salt,
        n=2**14,
        r=8,
        p=1
    )
    return salt.hex() + ":" + hashed.hex()


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split(":")
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)

        actual = hashlib.scrypt(
            password.encode(),
            salt=salt,
            n=2**14,
            r=8,
            p=1
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def create_token(user_id: int):
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    payload = {"sub": str(user_id), "exp": expires}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
        user_id = int(payload["sub"])
    except (JWTError, ValueError, KeyError):
        raise HTTPException(status_code=401, detail="ورود نامعتبر است")

    user = db.query(User).filter_by(id=user_id).first()
    if not user:
        raise HTTPException(status_code=401, detail="کاربر پیدا نشد")
    return user


# ---------------- REQUEST MODELS ----------------

class RegisterData(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginData(BaseModel):
    email: EmailStr
    password: str


class ChooseCountryData(BaseModel):
    country_name: str


# ---------------- MAIN ROUTES ----------------

@app.get("/")
def home():
    return {
        "game": "جهان قدرت‌ها",
        "status": "online",
        "message": "سرور بازی فعال است"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------- REGISTER ----------------

@app.post("/register")
def register(data: RegisterData, db: Session = Depends(get_db)):
    username = data.username.strip()
    email = str(data.email).lower()

    if db.query(User).filter_by(username=username).first():
        raise HTTPException(status_code=409, detail="این نام کاربری قبلاً ثبت شده")

    if db.query(User).filter_by(email=email).first():
        raise HTTPException(status_code=409, detail="این ایمیل قبلاً ثبت شده")

    user = User(
        username=username,
        email=email,
        password_hash=hash_password(data.password)
    )

    db.add(user)

    try:
        db.commit()
        db.refresh(user)
    except Exception:
        db.rollback()
        raise HTTPException(status_code=409, detail="ثبت‌نام انجام نشد")

    return {
        "message": "ثبت‌نام موفق بود",
        "user_id": user.id
    }


# ---------------- LOGIN ----------------

@app.post("/login")
def login(data: LoginData, db: Session = Depends(get_db)):
    email = str(data.email).lower()
    user = db.query(User).filter_by(email=email).first()

    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="ایمیل یا رمز اشتباه است")

    return {
        "access_token": create_token(user.id),
        "token_type": "bearer"
    }


# ---------------- PROFILE ----------------

@app.get("/me")
def my_profile(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    country = db.query(Country).filter_by(owner_id=user.id).first()

    return {
        "username": user.username,
        "email": user.email,
        "country": country.name if country else None,
        "coins": country.coins if country else 0,
        "oil": country.oil if country else 0,
        "health": country.health if country else 0
    }


# ---------------- COUNTRIES ----------------

@app.get("/countries")
def get_countries(db: Session = Depends(get_db)):
    countries = db.query(Country).order_by(Country.id).all()

    return [
        {
            "name": c.name,
            "available": c.owner_id is None
        }
        for c in countries
    ]


# ---------------- CHOOSE COUNTRY ----------------

@app.post("/choose-country")
def choose_country(
    data: ChooseCountryData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    existing = db.query(Country).filter_by(owner_id=user.id).first()

    if existing:
        raise HTTPException(
            status_code=409,
            detail="شما قبلاً یک کشور انتخاب کرده‌اید"
        )

    country = db.query(Country).filter_by(
        name=data.country_name,
        owner_id=None
    ).with_for_update().first()

    if not country:
        raise HTTPException(
            status_code=409,
            detail="این کشور قبلاً انتخاب شده یا وجود ندارد"
        )

    country.owner_id = user.id

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=409, detail="انتخاب کشور انجام نشد")

    return {
        "message": "کشور با موفقیت انتخاب شد",
        "country": country.name,
        "coins": country.coins,
        "oil": country.oil,
        "health": country.health
    }
