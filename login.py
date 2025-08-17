from fastapi import FastAPI, HTTPException, Form
from passlib.context import CryptContext

app = FastAPI()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory user store
users_db = {}

# Helper to hash passwords
def hash_password(password: str) -> str:
    return pwd_context.hash(password)

# Helper to verify passwords
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

# Signup endpoint
@app.post("/signup")
def signup(username: str = Form(...), password: str = Form(...)):
    if username in users_db:
        raise HTTPException(status_code=400, detail="Username already exists")
    users_db[username] = hash_password(password)
    return {"message": "User created successfully"}

# Login endpoint
@app.post("/login")
def login(username: str = Form(...), password: str = Form(...)):
    hashed_password = users_db.get(username)
    if not hashed_password or not verify_password(password, hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"message": "Login successful"}