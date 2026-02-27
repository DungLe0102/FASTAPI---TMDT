from pydantic import BaseModel, EmailStr
from typing import Optional, List
from datetime import datetime
from decimal import Decimal

# ==========================================
# LÝ THUYẾT DTO (Data Transfer Object) & DATA VALIDATION:
# Thư viện Pydantic đóng vai trò là "Lưới lọc rác". 
# Dữ liệu từ Client gửi lên (Request) phải đi qua đây để ép kiểu (Deserialization).
# Dữ liệu từ DB trả về (Response) cũng phải đi qua đây để định dạng lại thành JSON (Serialization).
# ==========================================

# --- AUTH ---
class Token(BaseModel):
    """Schema này ép kiểu định dạng cái vé thông hành (Token) trả về cho Frontend."""
    access_token: str
    token_type: str


# --- ROLE ---
class RoleCreate(BaseModel):
    name: str

class RoleResponse(RoleCreate):
    id: str
    class Config:
        # LÝ THUYẾT ORM BRIDGE (Cầu nối ORM):
        # 'from_attributes = True' (bản cũ là orm_mode = True) cực kỳ quan trọng!
        # Nó giúp Pydantic tự động bóc tách cái Object phức tạp của SQLAlchemy thành chuỗi JSON đơn giản để ném qua mạng HTTP.
        from_attributes = True


# --- USER (CỤM NÀY FLEX VỀ BẢO MẬT ĐỈNH CAO) ---
class UserBase(BaseModel):
    """Class gốc chứa các thuộc tính chung. Khai báo EmailStr để Pydantic tự động bắt lỗi nếu Client gõ sai định dạng @gmail.com (Regex Validation)."""
    email: EmailStr
    full_name: Optional[str] = None
    is_active: Optional[bool] = True

class UserCreate(UserBase):
    """
    LÝ THUYẾT OVER-POSTING ATTACK PREVENTION:
    Schema này CHỈ dùng khi Client gửi data lên (POST). Nó bắt buộc phải có 'password'.
    Client không thể tự tiện gửi thêm cột 'is_admin=True' vì schema này không có, Pydantic sẽ ném sọt rác ngay.
    """
    password: str

class UserResponse(UserBase):
    """
    LÝ THUYẾT DATA HIDING (Che giấu dữ liệu):
    Schema này dùng để TRẢ DATA VỀ. Nó kế thừa UserBase nhưng TUYỆT ĐỐI KHÔNG kế thừa UserCreate.
    Nhờ vậy, cột 'password' (dù đã băm) sẽ bị cắt bỏ hoàn toàn trước khi biến thành JSON. Chống lộ lọt thông tin nhạy cảm.
    """
    id: str
    created_at: datetime
    roles: List[RoleResponse] = [] # LÝ THUYẾT NESTED SCHEMA: Trả về luôn danh sách quyền của user đó (Mảng lồng Mảng).
    class Config:
        from_attributes = True


# --- CATEGORY ---
class CategoryCreate(BaseModel):
    name: str
    parent_id: Optional[str] = None

class CategoryResponse(CategoryCreate):
    id: str
    class Config:
        from_attributes = True


# --- PRODUCT ---
class ProductCreate(BaseModel):
    name: str
    description: Optional[str] = None
    price: Decimal # LÝ THUYẾT ÉP KIỂU TÀI CHÍNH: Bắt buộc ép về Decimal, không nhận số Float lung tung từ Client.
    stock: int
    category_id: str

class ProductResponse(ProductCreate):
    id: str
    is_active: bool
    created_at: datetime
    class Config:
        from_attributes = True


# --- ORDER (CỤM NGHIỆP VỤ LÕI) ---
class OrderItemCreate(BaseModel):
    product_id: str
    status : str
    quantity: int

class OrderItemResponse(OrderItemCreate):
    id: str
    price: Decimal # Giá snapshot được trả về để Frontend vẽ Bill.
    class Config:
        from_attributes = True

class OrderCreate(BaseModel):
    """
    Client khi mua hàng chỉ cần gửi lên một Mảng (List) các món đồ (Items). 
    Không cho phép Client gửi 'total_price', vì Server phải tự tính tiền để chống gian lận.
    """
    items: List[OrderItemCreate]

class OrderResponse(BaseModel):
    id: str
    user_id: str
    status: str
    total_price: Decimal
    created_at: datetime
    items: List[OrderItemResponse] # NESTED OBJECT: Trả về nguyên cái hóa đơn kèm chi tiết từng món.
    class Config:
        from_attributes = True


# --- REVIEW ---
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


# --- AUDIT LOG ---
class AuditLogResponse(BaseModel):
    """
    LÝ THUYẾT ONE-WAY DATA (Dữ liệu một chiều):
    Để ý kĩ sẽ thấy AuditLog KHÔNG CÓ class 'AuditLogCreate'. 
    Vì Client KHÔNG BAO GIỜ được quyền tạo log giả mạo. Log là do hệ thống (Server-side) tự động sinh ra và chỉ dùng Schema này để đọc (GET).
    """
    id: str
    user_id: str
    action: str
    table_name: str
    created_at: datetime
    class Config:
        from_attributes = True