"""FastAPI RBAC & Multi-Tenant Security Demo (JWT + OAuth2 + IDOR/BOLA protection)."""

from datetime import datetime, timedelta, timezone
import os
from typing import List

import bcrypt
import jwt
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import Boolean, Column, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

# ---------- Config ----------
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-secret-key-change-in-production-32chars")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")

# ---------- Database ----------
SQLALCHEMY_DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./rbac_demo.db")
connect_args = {"check_same_thread": False} if SQLALCHEMY_DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False)  # 'admin', 'manager', 'user'
    tenant_id = Column(Integer, nullable=False, index=True)
    is_active = Column(Boolean, default=True)

    def verify_password(self, password: str) -> bool:
        return bcrypt.checkpw(password.encode("utf-8"), self.hashed_password.encode("utf-8"))


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    content = Column(String, nullable=False)
    tenant_id = Column(Integer, nullable=False, index=True)


Base.metadata.create_all(bind=engine)


# ---------- Schemas ----------
class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: str
    role: str
    tenant_id: int


class UserCreate(BaseModel):
    username: str
    password: str
    role: str
    tenant_id: int


# ---------- Security & DB Helpers ----------
def get_password_hash(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta if expires_delta else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_user(db: Session, username: str) -> User | None:
    return db.query(User).filter(User.username == username).first()


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    user = get_user(db, username)
    if not user or not user.is_active or not user.verify_password(password):
        return None
    return user


# ---------- FastAPI App ----------
app = FastAPI(
    title="FastAPI RBAC & Multi-Tenant Demo",
    description="JWT authentication, Role-Based Access Control (RBAC), and IDOR/BOLA prevention.",
    version="1.0.0",
)


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        role = payload.get("role")
        tenant_id = payload.get("tenant_id")
        if username is None or role is None or tenant_id is None:
            raise credentials_exception
        token_data = TokenData(username=username, role=role, tenant_id=int(tenant_id))
    except (jwt.PyJWTError, ValueError):
        raise credentials_exception

    user = get_user(db, username=token_data.username)
    if user is None or not user.is_active:
        raise credentials_exception
    return user


def require_roles(allowed_roles: List[str]):
    async def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operation not permitted for your role",
            )
        return current_user

    return role_checker


# ---------- Auth Endpoints ----------
@app.post("/token", response_model=Token)
async def login_for_access_token(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    user = authenticate_user(db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role, "tenant_id": user.tenant_id}
    )
    return {"access_token": access_token, "token_type": "bearer"}


# ---------- User Management (Admin Only) ----------
@app.post("/users", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_roles(["admin"]))])
async def create_user(user: UserCreate, db: Session = Depends(get_db)):
    if get_user(db, user.username):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists")
    db_user = User(
        username=user.username,
        hashed_password=get_password_hash(user.password),
        role=user.role,
        tenant_id=user.tenant_id,
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return {"msg": f"User {db_user.username} created", "id": db_user.id}


# ---------- Protected Multi-Tenant Endpoints ----------
@app.get("/reports")
async def list_tenant_reports(
    current_user: User = Depends(require_roles(["admin", "manager"])),
    db: Session = Depends(get_db),
):
    reports = db.query(Report).filter(Report.tenant_id == current_user.tenant_id).all()
    return {
        "tenant_id": current_user.tenant_id,
        "reports": [{"id": r.id, "title": r.title, "content": r.content} for r in reports],
    }


@app.get("/reports/{report_id}")
async def read_single_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Prevent IDOR/BOLA: always enforce tenant_id derived from the authenticated user
    report = (
        db.query(Report)
        .filter(Report.id == report_id, Report.tenant_id == current_user.tenant_id)
        .first()
    )
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found for your tenant",
        )
    return {"id": report.id, "title": report.title, "content": report.content, "tenant_id": report.tenant_id}


@app.get("/profile")
async def read_own_profile(current_user: User = Depends(get_current_user)):
    return {
        "username": current_user.username,
        "role": current_user.role,
        "tenant_id": current_user.tenant_id,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
