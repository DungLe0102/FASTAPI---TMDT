from datetime import datetime, timedelta
from jose import jwt
from passlib.context import CryptContext
from config import settings

# LÝ THUYẾT: Thuật toán Bcrypt (Mã hóa một chiều, có độ trễ để chống Brute-force/Rainbow Table)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    # JWT TOKEN: Stateless Auth, không lưu Session dưới DB.
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire}) # Gắn hạn sử dụng để chống Everlasting Token Attack
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)