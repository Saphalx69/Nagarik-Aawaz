from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy.orm import Session
import bcrypt

import models, schemas
from database import engine, SessionLocal


models.Base.metadata.create_all(bind=engine)

app = FastAPI(+docs_url=None, redoc_url=None)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Hashing
def hash_password(password: str):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def verify_password(password: str, hashed_password: str):
    return bcrypt.checkpw(password.encode(), hashed_password.encode())

DISABLE_LOGIN = True
DISABLE_REGISTER = True

def check_login_enabled():
    if DISABLE_LOGIN:
        raise HTTPException(status_code=403, detail="Login endpoint is disabled")

def check_register_enabled():
    if DISABLE_REGISTER:
        raise HTTPException(status_code=403, detail="Register endpoint is disabled")

# Routes

@app.post("/register", response_model=schemas.UserResponse, dependencies=[Depends(check_register_enabled)])
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    if db.query(models.Users).filter(models.Users.email == user.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    hashed_pwd = hash_password(user.password)
    new_user = models.Users(username=user.username, email=user.email, password=hashed_pwd)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

@app.post("/login", dependencies=[Depends(check_login_enabled)])
def login(user: schemas.UserLogin, db: Session = Depends(get_db)):
    db_user = db.query(models.Users).filter(models.Users.email == user.email).first()
    if not db_user or not verify_password(user.password, db_user.password):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"message": f"Welcome {db_user.username}, login successful!"}

@app.get("/profile", response_model=schemas.UserResponse)
def profile(email: str, password: str, db: Session = Depends(get_db)):
    """
    Simple endpoint protected by email+password check
    """
    db_user = db.query(models.Users).filter(models.Users.email == email).first()
    if not db_user or not verify_password(password, db_user.password):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return db_user

@app.get("/users", response_model=list[schemas.UserResponse])
def list_users(email: str, password: str, db: Session = Depends(get_db)):
    """
    Protected Endpoint
    """
    db_user = db.query(models.Users).filter(models.Users.email == email).first()
    if not db_user or not verify_password(password, db_user.password):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return db.query(models.Users).all()
