from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import text
from typing import List
from pydantic import EmailStr

# Import các module nội bộ (Clean Architecture)
import models, schemas, auth, database
from config import settings

# ==========================================
# 1. DATABASE INIT & APP SETUP
# ==========================================
# Tự động quét và khởi tạo 9 bảng xuống Database
models.Base.metadata.create_all(bind=database.engine)

app = FastAPI(title="My Store API - Final Masterpiece")

# Cấu hình Swagger UI bắt Token
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# ==========================================
# 2. DEPENDENCIES & MIDDLEWARES (TẦNG BẢO VỆ)
# ==========================================
def get_db():
    """Quản lý luồng kết nối DB (Connection Pool). Mở ra phải tự đóng lại chống tràn RAM."""
    db = database.SessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    """TẦNG BẢO VỆ 1 (Authentication): Giải mã JWT, xác định danh tính User."""
    try:
        payload = auth.jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=401, detail="Token không hợp lệ hoặc đã hỏng")
    except auth.jwt.JWTError:
        raise HTTPException(status_code=401, detail="Không thể xác thực danh tính")
    
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        raise HTTPException(status_code=401, detail="Không tìm thấy người dùng này trong hệ thống")
    return user

def require_admin(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """
    TẦNG BẢO VỆ 2 (Authorization): Kiểm tra đặc quyền RBAC.
    Chỉ cho phép tài khoản mang role 'admin' bước qua.
    """
    is_admin = db.query(models.UserRole).join(
        models.Role, models.UserRole.role_id == models.Role.id
    ).filter(
        models.UserRole.user_id == current_user.id,
        models.Role.name == "admin" # Check cứng chữ 'admin'
    ).first()
    
    if not is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, 
            detail="Access Denied! Khu vực này chỉ dành cho Admin."
        )
    return current_user

def log_action(db: Session, user_id: str, action: str, table: str, record_id: str):
    """Camera ngầm: Ghi lại mọi hành động nhạy cảm vào bảng AuditLog."""
    log = models.AuditLog(user_id=user_id, action=action, table_name=table, record_id=str(record_id))
    db.add(log)
    db.commit()


# ==========================================
# 3. API ENDPOINTS CHÍNH THỨC
# ==========================================

# --- LUỒNG KHỞI TẠO (SEEDING) ---
@app.post("/setup-first-admin/")
def setup_first_admin(db: Session = Depends(get_db)):
    """
    API CỬA HẬU (Backdoor): Chạy 1 lần duy nhất để gieo mầm hệ thống (Tạo Boss Tổng).
    """
    # 1. Gieo mầm Role cứng (user & admin)
    admin_role = db.query(models.Role).filter(models.Role.name == "admin").first()
    if not admin_role:
        admin_role = models.Role(name="admin")
        db.add(admin_role)

    user_role = db.query(models.Role).filter(models.Role.name == "user").first()
    if not user_role:
        user_role = models.Role(name="user")
        db.add(user_role)
    db.commit()

    # 2. Đúc tài khoản Admin Chúa
    admin_email = "admin@gmail.com"
    admin_user = db.query(models.User).filter(models.User.email == admin_email).first()
    if not admin_user:
        admin_user = models.User(
            email=admin_email,
            hashed_password=auth.get_password_hash("123456"), # Mật khẩu mặc định
            full_name="Boss Tổng",
        )
        db.add(admin_user)
        db.commit()
        db.refresh(admin_user)

    # 3. Gán Role Admin cho Boss Tổng
    existing_assign = db.query(models.UserRole).filter(
        models.UserRole.user_id == admin_user.id, 
        models.UserRole.role_id == admin_role.id
    ).first()
    if not existing_assign:
        new_assign = models.UserRole(user_id=admin_user.id, role_id=admin_role.id)
        db.add(new_assign)
        db.commit()

    return {"message": "Hệ thống đã sẵn sàng! Chào mừng Boss Tổng.", "email": admin_email, "password": "123456"}


# --- AUTH & USERS ---
@app.post("/register", response_model=schemas.UserResponse)
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    if db.query(models.User).filter(models.User.email == user.email).first():
        raise HTTPException(status_code=400, detail="Email này đã được đăng ký")
    
    new_user = models.User(
        email=user.email,
        hashed_password=auth.get_password_hash(user.password),
        full_name=user.full_name,
        is_active=user.is_active
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

@app.post("/token", response_model=schemas.Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == form_data.username).first()
    if not user or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Sai tài khoản hoặc mật khẩu")
    
    access_token = auth.create_access_token(data={"sub": user.email})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/users/me", response_model=schemas.UserResponse)
def read_users_me(current_user: models.User = Depends(get_current_user)):
    return current_user


# --- PHÂN QUYỀN (RBAC) ---
class UserRoleAssign(schemas.BaseModel):
    user_email: EmailStr
    role_name: schemas.RoleName # Enum khóa chặt chỉ cho nhập 'user' hoặc 'admin'

@app.post("/users/assign-role/")
def assign_role_to_user(assignment: UserRoleAssign, db: Session = Depends(get_db), admin_user: models.User = Depends(require_admin)):
    """CHỈ ADMIN: Mới được phong tước (cấp quyền) cho kẻ khác."""
    user = db.query(models.User).filter(models.User.email == assignment.user_email).first()
    if not user: raise HTTPException(status_code=404, detail="Không tìm thấy người dùng này")
    
    # Lấy value từ Enum để truy vấn DB
    role = db.query(models.Role).filter(models.Role.name == assignment.role_name.value).first()
    if not role: raise HTTPException(status_code=404, detail="Không tìm thấy Role này")
    
    existing = db.query(models.UserRole).filter(models.UserRole.user_id == user.id, models.UserRole.role_id == role.id).first()
    if existing: raise HTTPException(status_code=400, detail="Người dùng này đã sở hữu quyền đó rồi")
    
    new_user_role = models.UserRole(user_id=user.id, role_id=role.id)
    db.add(new_user_role)
    db.commit()
    
    # role.name ở đây là chuỗi từ DB lấy lên nên gọi thẳng luôn (Đã fix lỗi 500)
    log_action(db, admin_user.id, "ASSIGN_ROLE", "user_roles", f"{user.email}-{role.name}")
    return {"message": "Gán quyền thành công!"}


# --- KHO HÀNG (CATALOG) ---
@app.post("/categories/", response_model=schemas.CategoryResponse)
def create_category(cat: schemas.CategoryCreate, db: Session = Depends(get_db), admin_user: models.User = Depends(require_admin)):
    """CHỈ ADMIN: Được tạo danh mục hàng hóa"""
    new_cat = models.Category(**cat.dict())
    db.add(new_cat)
    db.commit()
    db.refresh(new_cat)
    log_action(db, admin_user.id, "CREATE", "categories", new_cat.id)
    return new_cat

@app.get("/categories/", response_model=List[schemas.CategoryResponse])
def get_categories(db: Session = Depends(get_db)):
    """MỞ CỬA TỰ DO: Ai cũng được xem danh mục"""
    return db.query(models.Category).all()

@app.post("/products/", response_model=schemas.ProductResponse)
def create_product(prod: schemas.ProductCreate, db: Session = Depends(get_db), admin_user: models.User = Depends(require_admin)):
    """CHỈ ADMIN: Được phép đăng bán sản phẩm mới."""
    new_prod = models.Product(**prod.dict())
    db.add(new_prod)
    db.commit()
    db.refresh(new_prod)
    log_action(db, admin_user.id, "CREATE", "products", new_prod.id)
    return new_prod

@app.get("/products/", response_model=List[schemas.ProductResponse])
def get_products(db: Session = Depends(get_db)):
    """MỞ CỬA TỰ DO: Lấy danh sách sản phẩm đang bán"""
    return db.query(models.Product).filter(models.Product.is_active == True).all()


# --- NGHIỆP VỤ MUA BÁN CỐT LÕI (CORE BUSINESS) ---
@app.post("/orders/", response_model=schemas.OrderResponse)
def create_order(order_data: schemas.OrderCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    """
    USER TẠO ĐƠN: 
    - Check tồn kho khắt khe (Transaction an toàn).
    - Status luôn bị khóa cứng ở PENDING.
    - Không lộ ID sản phẩm ra ngoài.
    """
    new_order = models.Order(user_id=current_user.id, status="PENDING", total_price=0)
    db.add(new_order)
    db.flush()

    total = 0
    try:
        for item in order_data.items:
            product = db.query(models.Product).filter(models.Product.id == item.product_id).first()
            
            # Bảo mật UX: Giấu ID đi khi báo lỗi
            if not product:
                raise HTTPException(status_code=404, detail="Có sản phẩm không tồn tại hoặc đã ngừng kinh doanh trong giỏ hàng.")
            
            # Báo tồn kho chính xác để khách tự chỉnh sửa số lượng
            if product.stock < item.quantity:
                raise HTTPException(status_code=400, detail=f"Rất tiếc, sản phẩm '{product.name}' hiện chỉ còn {product.stock} chiếc.")
            
            product.stock -= item.quantity # Cập nhật kho
            
            # Chốt giá (Price Snapshot)
            order_item = models.OrderItem(
                order_id=new_order.id, product_id=product.id,
                quantity=item.quantity, price=product.price
            )
            total += product.price * item.quantity
            db.add(order_item)

        new_order.total_price = total
        db.commit() # Chốt sổ an toàn xuống DB
        db.refresh(new_order)
        log_action(db, current_user.id, "CREATE", "orders", new_order.id)
        return new_order
        
    except Exception as e:
        db.rollback() # Nhả kho nếu quá trình tạo bill gặp lỗi
        raise e

@app.get("/my-orders/", response_model=List[schemas.OrderResponse])
def get_my_orders(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    """USER: Khách hàng tự xem hóa đơn của riêng mình."""
    return db.query(models.Order).filter(models.Order.user_id == current_user.id).all()

@app.get("/orders/", response_model=List[schemas.OrderResponse])
def get_all_orders(db: Session = Depends(get_db), admin_user: models.User = Depends(require_admin)):
    """ADMIN: Nhìn thấu toàn bộ hóa đơn của thiên hạ để kiểm soát."""
    return db.query(models.Order).all()

@app.put("/orders/{order_id}/status", response_model=schemas.OrderResponse)
def update_order_status(
    order_id: str, 
    status_update: schemas.OrderStatusUpdate, 
    db: Session = Depends(get_db), 
    admin_user: models.User = Depends(require_admin) # CHỈ ADMIN
):
    """ADMIN DUYỆT ĐƠN: Cập nhật trạng thái PENDING -> APPROVED -> SHIPPING -> DONE"""
    order = db.query(models.Order).filter(models.Order.id == order_id).first()
    if not order:
        raise HTTPException(status_code=404, detail="Không tìm thấy đơn hàng này.")
    
    # Trích xuất giá trị Enum
    order.status = status_update.status.value 
    
    db.commit()
    db.refresh(order)
    log_action(db, admin_user.id, f"CHANGE_STATUS_TO_{order.status}", "orders", order.id)
    
    return order


# --- TƯƠNG TÁC & GIÁM SÁT ---
@app.post("/reviews/", response_model=schemas.ReviewResponse)
def create_review(review: schemas.ReviewCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    """USER: Đánh giá sản phẩm sau khi mua"""
    new_review = models.Review(**review.dict(), user_id=current_user.id)
    db.add(new_review)
    db.commit()
    db.refresh(new_review)
    log_action(db, current_user.id, "CREATE", "reviews", new_review.id)
    return new_review

@app.get("/audit-logs/", response_model=List[schemas.AuditLogResponse])
def view_audit_logs(db: Session = Depends(get_db), admin_user: models.User = Depends(require_admin)):
    """CHỈ ADMIN: Được phép xem camera an ninh (Audit Trail) của toàn bộ hệ thống."""
    return db.query(models.AuditLog).all()