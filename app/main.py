
import os
import hashlib
import hmac
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import (
    create_engine, Column, Integer, String, ForeignKey,
    DateTime, Boolean, Text
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from jose import jwt, JWTError

# ================ SETTINGS ================

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./game.db")

if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgres://", "postgresql+psycopg://", 1
    )
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgresql://", "postgresql+psycopg://", 1
    )

SECRET_KEY = os.getenv("SECRET_KEY", "CHANGE_THIS_SECRET")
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

app = FastAPI(
    title="World of Powers",
    version="2.0.0",
    description="جهان قدرت‌ها - موتور بازی آنلاین"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

# ================ DATABASE MODELS ================

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(30), unique=True, nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_admin = Column(Boolean, default=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


class Country(Base):
    __tablename__ = "countries"

    id = Column(Integer, primary_key=True)
    name = Column(String(50), unique=True, nullable=False)
    owner_id = Column(
        Integer, ForeignKey("users.id"),
        unique=True, nullable=True
    )

    coins = Column(Integer, default=10000)
    oil = Column(Integer, default=100)
    health = Column(Integer, default=1000)
    max_health = Column(Integer, default=1000)

    population = Column(Integer, default=1000000)
    happiness = Column(Integer, default=70)
    economy_level = Column(Integer, default=1)
    military_power = Column(Integer, default=100)
    technology_level = Column(Integer, default=1)
    buildings = Column(Integer, default=0)

    last_income = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


class Alliance(Base):
    __tablename__ = "alliances"

    id = Column(Integer, primary_key=True)
    sender_id = Column(Integer, ForeignKey("countries.id"))
    receiver_id = Column(Integer, ForeignKey("countries.id"))
    status = Column(String(20), default="pending")
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


class Transfer(Base):
    __tablename__ = "transfers"

    id = Column(Integer, primary_key=True)
    sender_id = Column(Integer, ForeignKey("countries.id"))
    receiver_id = Column(Integer, ForeignKey("countries.id"))
    resource = Column(String(20))
    amount = Column(Integer)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc)
    )


# ================ DATABASE ================

Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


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
            if not db.query(Country).filter_by(name=name).first():
                db.add(Country(name=name))
        db.commit()
    finally:
        db.close()


# ================ SECURITY ================

def hash_password(password):
    salt = os.urandom(16)
    hashed = hashlib.scrypt(
        password.encode(),
        salt=salt,
        n=2**14,
        r=8,
        p=1
    )
    return salt.hex() + ":" + hashed.hex()


def verify_password(password, stored):
    try:
        salt_hex, hash_hex = stored.split(":")
        actual = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=2**14,
            r=8,
            p=1
        )
        return hmac.compare_digest(
            actual, bytes.fromhex(hash_hex)
        )
    except (ValueError, TypeError):
        return False


def create_token(user_id):
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    return jwt.encode(
        {"sub": str(user_id), "exp": expires},
        SECRET_KEY,
        algorithm=ALGORITHM
    )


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
        raise HTTPException(401, "ورود نامعتبر است")

    user = db.query(User).filter_by(id=user_id).first()

    if not user:
        raise HTTPException(401, "کاربر پیدا نشد")

    return user


def get_my_country(user, db):
    country = db.query(Country).filter_by(owner_id=user.id).first()
    if not country:
        raise HTTPException(400, "ابتدا یک کشور انتخاب کنید")
    return country


def require_admin(user):
    if not user.is_admin:
        raise HTTPException(403, "دسترسی مدیر لازم است")


# ================ REQUEST MODELS ================

class RegisterData(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginData(BaseModel):
    email: EmailStr
    password: str


class ChooseCountryData(BaseModel):
    country_name: str


class BuildingData(BaseModel):
    building_type: str = Field(min_length=3, max_length=30)


class TransferData(BaseModel):
    receiver_country: str
    resource: str
    amount: int = Field(gt=0, le=1000000)


class AllianceData(BaseModel):
    receiver_country: str


class AdminData(BaseModel):
    user_id: int
    is_admin: bool


# ================ HOME ================

@app.get("/")
def home():
    return {
        "game": "جهان قدرت‌ها",
        "status": "online",
        "version": "2.0.0",
        "message": "سرور بازی فعال است"
    }


@app.get("/health")
def health():
    return {"status": "ok"}


# ================ REGISTER ================

@app.post("/register")
def register(data: RegisterData, db: Session = Depends(get_db)):
    username = data.username.strip()
    email = str(data.email).lower()

    if db.query(User).filter_by(username=username).first():
        raise HTTPException(409, "نام کاربری قبلاً ثبت شده")

    if db.query(User).filter_by(email=email).first():
        raise HTTPException(409, "ایمیل قبلاً ثبت شده")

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
        raise HTTPException(409, "ثبت‌نام انجام نشد")

    return {"message": "ثبت‌نام موفق", "user_id": user.id}


# ================ LOGIN ================

@app.post("/login")
def login(data: LoginData, db: Session = Depends(get_db)):
    email = str(data.email).lower()
    user = db.query(User).filter_by(email=email).first()

    if not user or not verify_password(
        data.password, user.password_hash
    ):
        raise HTTPException(401, "ایمیل یا رمز اشتباه است")

    return {
        "access_token": create_token(user.id),
        "token_type": "bearer"
    }


# ================ PROFILE ================

@app.get("/me")
def my_profile(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    country = db.query(Country).filter_by(owner_id=user.id).first()

    return {
        "username": user.username,
        "email": user.email,
        "is_admin": user.is_admin,
        "country": country.name if country else None,
        "coins": country.coins if country else 0,
        "oil": country.oil if country else 0,
        "health": country.health if country else 0,
        "population": country.population if country else 0,
        "happiness": country.happiness if country else 0,
        "economy_level": country.economy_level if country else 0,
        "military_power": country.military_power if country else 0,
        "technology_level": country.technology_level if country else 0
    }


# ================ COUNTRIES ================

@app.get("/countries")
def get_countries(db: Session = Depends(get_db)):
    countries = db.query(Country).order_by(Country.id).all()

    return [
        {
            "id": c.id,
            "name": c.name,
            "available": c.owner_id is None,
            "coins": c.coins,
            "health": c.health,
            "population": c.population
        }
        for c in countries
    ]


@app.post("/choose-country")
def choose_country(
    data: ChooseCountryData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    existing = db.query(Country).filter_by(owner_id=user.id).first()

    if existing:
        raise HTTPException(409, "شما قبلاً کشور انتخاب کرده‌اید")

    country = db.query(Country).filter_by(
        name=data.country_name,
        owner_id=None
    ).with_for_update().first()

    if not country:
        raise HTTPException(409, "این کشور آزاد نیست")

    country.owner_id = user.id
    db.commit()

    return {
        "message": "کشور انتخاب شد",
        "country": country.name,
        "coins": country.coins,
        "oil": country.oil,
        "health": country.health
    }


# ================ ECONOMY ================

@app.get("/economy")
def economy(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    c = get_my_country(user, db)

    return {
        "coins": c.coins,
        "oil": c.oil,
        "population": c.population,
        "economy_level": c.economy_level,
        "income_per_hour": c.economy_level * 100
    }


@app.post("/economy/collect")
def collect_income(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    c = get_my_country(user, db)
    now = datetime.now(timezone.utc)

    last = c.last_income
    if last and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)

    elapsed = (now - last).total_seconds() if last else 0
    periods = int(elapsed // 3600)

    if periods < 1:
        raise HTTPException(400, "هنوز زمان دریافت درآمد نرسیده")

    earned = periods * c.economy_level * 100
    c.coins += earned
    c.last_income = now
    db.commit()

    return {"earned": earned, "coins": c.coins}


# ================ DEVELOPMENT ================

@app.post("/development/upgrade")
def upgrade_economy(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    c = get_my_country(user, db)
    cost = c.economy_level * 2000

    if c.coins < cost:
        raise HTTPException(400, "سکه کافی نیست")

    c.coins -= cost
    c.economy_level += 1
    db.commit()

    return {
        "message": "اقتصاد ارتقا یافت",
        "level": c.economy_level,
        "coins": c.coins
    }


@app.post("/development/build")
def build(
    data: BuildingData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    c = get_my_country(user, db)

    allowed = ["factory", "farm", "hospital", "school"]
    if data.building_type not in allowed:
        raise HTTPException(400, "نوع ساختمان معتبر نیست")

    cost = 1500 + c.buildings * 500

    if c.coins < cost:
        raise HTTPException(400, "سکه کافی نیست")

    c.coins -= cost
    c.buildings += 1
    db.commit()

    return {
        "message": "ساختمان ساخته شد",
        "buildings": c.buildings,
        "coins": c.coins
    }


# ================ DIPLOMACY ================

@app.post("/diplomacy/alliance")
def send_alliance(
    data: AllianceData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    sender = get_my_country(user, db)

    receiver = db.query(Country).filter_by(
        name=data.receiver_country
    ).first()

    if not receiver or receiver.owner_id is None:
        raise HTTPException(404, "کشور مقصد بازیکن ندارد")

    if receiver.id == sender.id:
        raise HTTPException(400, "نمی‌توانید با خودتان متحد شوید")

    existing = db.query(Alliance).filter_by(
        sender_id=sender.id,
        receiver_id=receiver.id,
        status="pending"
    ).first()

    if existing:
        raise HTTPException(409, "درخواست قبلاً ارسال شده")

    alliance = Alliance(
        sender_id=sender.id,
        receiver_id=receiver.id
    )

    db.add(alliance)
    db.commit()

    return {"message": "درخواست اتحاد ارسال شد"}


@app.get("/diplomacy/requests")
def alliance_requests(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    c = get_my_country(user, db)

    rows = db.query(Alliance).filter_by(
        receiver_id=c.id,
        status="pending"
    ).all()

    return [
        {
            "id": a.id,
            "from_country": db.query(Country).filter_by(
                id=a.sender_id
            ).first().name
        }
        for a in rows
    ]


@app.post("/diplomacy/accept/{alliance_id}")
def accept_alliance(
    alliance_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    c = get_my_country(user, db)

    alliance = db.query(Alliance).filter_by(
        id=alliance_id,
        receiver_id=c.id,
        status="pending"
    ).first()

    if not alliance:
        raise HTTPException(404, "درخواست پیدا نشد")

    alliance.status = "accepted"
    db.commit()

    return {"message": "اتحاد پذیرفته شد"}


# ================ TRADE ================

@app.post("/trade")
def trade(
    data: TransferData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    sender = get_my_country(user, db)

    receiver = db.query(Country).filter_by(
        name=data.receiver_country
    ).first()

    if not receiver or receiver.owner_id is None:
        raise HTTPException(404, "کشور مقصد بازیکن ندارد")

    if receiver.id == sender.id:
        raise HTTPException(400, "انتقال به خودتان مجاز نیست")

    if data.resource == "coins":
        if sender.coins < data.amount:
            raise HTTPException(400, "سکه کافی نیست")
        sender.coins -= data.amount
        receiver.coins += data.amount

    elif data.resource == "oil":
        if sender.oil < data.amount:
            raise HTTPException(400, "نفت کافی نیست")
        sender.oil -= data.amount
        receiver.oil += data.amount

    else:
        raise HTTPException(400, "منبع نامعتبر است")

    transfer = Transfer(
        sender_id=sender.id,
        receiver_id=receiver.id,
        resource=data.resource,
        amount=data.amount
    )

    db.add(transfer)
    db.commit()

    return {"message": "انتقال انجام شد"}


# ================ LEADERBOARD ================

@app.get("/leaderboard")
def leaderboard(db: Session = Depends(get_db)):
    countries = db.query(Country).filter(
        Country.owner_id.isnot(None)
    ).all()

    countries.sort(
        key=lambda c: (
            c.coins + c.oil * 100 +
            c.economy_level * 1000 +
            c.military_power * 10
        ),
        reverse=True
    )

    return [
        {
            "rank": index + 1,
            "country": c.name,
            "coins": c.coins,
            "economy": c.economy_level,
            "power_score": (
                c.coins + c.oil * 100 +
                c.economy_level * 1000 +
                c.military_power * 10
            )
        }
        for index, c in enumerate(countries)
    ]


# ================ ADMIN ================

@app.get("/admin/users")
def admin_users(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_admin(user)

    users = db.query(User).order_by(User.id).all()

    return [
        {
            "id": u.id,
            "username": u.username,
            "email": u.email,
            "is_admin": u.is_admin
        }
        for u in users
    ]


@app.post("/admin/set-admin")
def set_admin(
    data: AdminData,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_admin(user)

    target = db.query(User).filter_by(id=data.user_id).first()

    if not target:
        raise HTTPException(404, "کاربر پیدا نشد")

    if target.id == user.id and not data.is_admin:
        raise HTTPException(400, "نمی‌توانید دسترسی خودتان را حذف کنید")

    target.is_admin = data.is_admin
    db.commit()

    return {"message": "سطح دسترسی تغییر کرد"}


@app.get("/admin/countries")
def admin_countries(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_admin(user)

    return [
        {
            "id": c.id,
            "name": c.name,
            "owner_id": c.owner_id,
            "coins": c.coins,
            "oil": c.oil
        }
        for c in db.query(Country).all()
    ]
