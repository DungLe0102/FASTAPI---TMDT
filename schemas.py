from pydantic import BaseModel, EmailStr
from typing import Optional, List
from datetime import datetime
from decimal import Decimal
from enum import Enum

# ==========================================
# KHAI BÁO ENUM: Khóa cứng dữ liệu, chống Client gửi linh tinh
# ==========================================
class RoleName(str, Enum):
    USER = "user"
    ADMIN = "admin"

class OrderStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SHIPPING = "SHIPPING"
    DONE = "DONE"

# ==========================================
# CÁC SCHEMA (DTO)
# ==========================================
class Token(BaseModel):
    access_token: str
    token_type: str

class RoleCreate(BaseModel):
    name: RoleName # Ép chỉ được nhập 'user' hoặc 'admin'

class RoleResponse(BaseModel):
    id: str
    name: str
    class Config:
        from_attributes = True

class UserBase(BaseModel):
    email: EmailStr
    full_name: Optional[str] = None
    is_active: Optional[bool] = True

class UserCreate(UserBase):
    password: str

class UserResponse(UserBase):
    id: str
    created_at: datetime
    class Config:
        from_attributes = True

class CategoryCreate(BaseModel):
    name: str
    parent_id: Optional[str] = None

class CategoryResponse(CategoryCreate):
    id: str
    class Config:
        from_attributes = True

class ProductCreate(BaseModel):
    name: str
    description: Optional[str] = None
    price: Decimal
    stock: int
    category_id: str

class ProductResponse(ProductCreate):
    id: str
    is_active: bool
    created_at: datetime
    class Config:
        from_attributes = True

class OrderItemCreate(BaseModel):
    product_id: str
    quantity: int
    # Tuyệt đối không có status hay note ở đây

class OrderItemResponse(OrderItemCreate):
    id: str
    price: Decimal
    class Config:
        from_attributes = True

class OrderCreate(BaseModel):
    items: List[OrderItemCreate]
    # Chống Mass Assignment: Không cho User tự gửi status lên

class OrderStatusUpdate(BaseModel):
    """Schema dành riêng cho ADMIN duyệt đơn"""
    status: OrderStatus

class OrderResponse(BaseModel):
    id: str
    user_id: str
    status: str
    total_price: Decimal
    created_at: datetime
    items: List[OrderItemResponse]
    class Config:
        from_attributes = True

class ReviewCreate(BaseModel):
    product_id: str
    rating: int
    comment: Optional[str] = None

class ReviewResponse(ReviewCreate):
    id: str
    user_id: str
    created_at: datetime
    class Config:
        from_attributes = True

class AuditLogResponse(BaseModel):
    id: str
    user_id: str
    action: str
    table_name: str
    created_at: datetime
    class Config:
        from_attributes = True