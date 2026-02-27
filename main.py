from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import text
from typing import List
from pydantic import EmailStr

# Import các module nội bộ (chia để trị - Clean Architecture)
import models, schemas, auth, database
from config import settings

# ==========================================
# 1. DATABASE INIT & APP SETUP
# ==========================================

# LÝ THUYẾT ORM (Object-Relational Mapping): 
# Thay vì viết mã SQL thô (CREATE TABLE...), SQLAlchemy sẽ tự động đọc các Class trong file models.py.
# Nếu DB chưa có bảng, nó tự động build 9 bảng chuẩn chỉ. Tính năng này gọi là "Code-First Migration".
models.Base.metadata.create_all(bind=database.engine)

# Khởi tạo core ứng dụng. FastAPI dùng chuẩn ASGI (Asynchronous) chạy đa luồng cực nhanh.
app = FastAPI(title="My Store API")

# LÝ THUYẾT BẢO MẬT: Khai báo luồng xác thực OAuth2.
# Thằng này đóng vai trò cấu hình giao diện Swagger UI (tạo cái nút 🔒 Authorize góc phải).
# 'tokenUrl="token"' chỉ định cho Swagger biết: "Ê, mún lấy thẻ VIP thì gọi vào API /token nhé".
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")


# ==========================================
# 2. DEPENDENCIES & HELPERS (Tái sử dụng)
# ==========================================

# LÝ THUYẾT DEPENDENCY INJECTION (Tiêm phụ thuộc) & CONNECTION POOL:
def get_db():
    """Hàm này lo hậu cần cung cấp đường ống kết nối DB cho các API."""
    db = database.SessionLocal() # Lấy 1 kết nối (Session) có sẵn từ trong Pool (Hồ chứa).
    try:
        yield db # 'yield' đưa kết nối cho API dùng tạm (API chạy xong sẽ quay lại đây).
    finally:
        db.close() # CỰC KỲ QUAN TRỌNG: API chạy xong (dù lỗi hay không) đều BẮT BUỘC phải đóng kết nối. Nếu không sẽ bị tràn RAM (Memory Leak).

# LÝ THUYẾT STATELESS AUTHENTICATION (Xác thực phi trạng thái):
def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    """Middleware: Thằng bảo vệ đứng chặn cửa các API nhạy cảm. Không lưu Session ở DB, chỉ kiểm tra Token."""
    try:
        # Bóc cái JWT token ra, dùng khóa bí mật (SECRET_KEY) để xem có bị hacker giả mạo không.
        payload = auth.jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        email: str = payload.get("sub") # Lấy cái email giấu trong thẻ (Payload).
        if email is None:
            raise HTTPException(status_code=401, detail="Invalid token payload")
    except auth.jwt.JWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials") # Sai khóa hoặc Token hết hạn -> Đuổi cổ.
    
    # Check đúp: Email giải mã ra có thực sự tồn tại trong DB không? (Phòng trường hợp user đã bị xóa).
    user = db.query(models.User).filter(models.User.email == email).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user # Trả về toàn bộ object user cho API sử dụng.

def log_action(db: Session, user_id: str, action: str, table: str, record_id: str):
    """LÝ THUYẾT DRY: Tách code ghi lịch sử hệ thống (Audit Trail) ra 1 hàm riêng để gọi lại nhiều lần."""
    log = models.AuditLog(
        user_id=user_id, action=action, table_name=table, record_id=record_id
    )
    db.add(log)
    db.commit()


# ==========================================
# 3. CONTROLLERS / API ENDPOINTS
# ==========================================

# --- AUTHENTICATION ---

# response_model=schemas.UserResponse: Dùng Pydantic để ÉP KIỂU đầu ra. Che giấu cột password không cho lọt ra ngoài JSON.
@app.post("/register", response_model=schemas.UserResponse)
def register(user: schemas.UserCreate, db: Session = Depends(get_db)):
    """API Đăng ký: Băm (Hash) mật khẩu bằng Bcrypt trước khi lưu DB để bảo mật."""
    # Check Validation: Email trùng thì chửi luôn (Lỗi 400 Bad Request)
    if db.query(models.User).filter(models.User.email == user.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    
    new_user = models.User(
        email=user.email,
        # HASHING ONE-WAY: Biến pass "123" thành cục rác "$2b$12...". Dù lộ DB cũng không ai biết pass gốc.
        hashed_password=auth.get_password_hash(user.password),
        full_name=user.full_name,
        is_active=user.is_active
    )
    db.add(new_user) # Đưa vào hàng đợi lưu trữ của RAM.
    db.commit()      # Bóp cò: Bắn lệnh INSERT thẳng xuống ổ đĩa PostgreSQL.
    db.refresh(new_user) # Load lại object từ DB lên để lấy cái "id" (được sinh tự động).
    return new_user

# Depends(): Inject form đăng nhập của chuẩn OAuth2 vào API này.
@app.post("/token", response_model=schemas.Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    """API Login: Trả về JWT Token."""
    user = db.query(models.User).filter(models.User.email == form_data.username).first()
    # verify_password: So sánh pass khách nhập với pass đã băm trong DB.
    if not user or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    
    # Sinh ra thẻ JWT (chứa thông tin là cái email).
    access_token = auth.create_access_token(data={"sub": user.email})
    return {"access_token": access_token, "token_type": "bearer"}

# Bắt buộc phải có token (current_user = Depends(...)) mới được gọi API này.
@app.get("/users/me", response_model=schemas.UserResponse)
def read_users_me(current_user: models.User = Depends(get_current_user)):
    return current_user


# --- RBAC (ROLE-BASED ACCESS CONTROL) ---

@app.post("/roles/", response_model=schemas.RoleResponse)
def create_role(role: schemas.RoleCreate, db: Session = Depends(get_db)):
    """Tạo quyền mới (VD: Admin, User)."""
    if db.query(models.Role).filter(models.Role.name == role.name).first():
        raise HTTPException(status_code=400, detail="Role name already exists")
    
    new_role = models.Role(name=role.name)
    db.add(new_role)
    db.commit()
    db.refresh(new_role)
    return new_role

# Khai báo schema nhanh (inline) để bắt dữ liệu Body gửi lên.
class UserRoleAssign(schemas.BaseModel):
    user_email: EmailStr
    role_name: str

@app.post("/users/assign-role/")
def assign_role_to_user(
    assignment: UserRoleAssign, 
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    """LÝ THUYẾT DB RELATIONS: Giải quyết quan hệ N-N (Nhiều-Nhiều) bằng cách INSERT khóa ngoại vào bảng trung gian (user_roles)."""
    user = db.query(models.User).filter(models.User.email == assignment.user_email).first()
    if not user: raise HTTPException(status_code=404, detail="User not found")
    
    role = db.query(models.Role).filter(models.Role.name == assignment.role_name).first()
    if not role: raise HTTPException(status_code=404, detail="Role not found")
    
    # Check xem thằng này đã được cấp quyền này chưa.
    existing = db.query(models.UserRole).filter(
        models.UserRole.user_id == user.id, models.UserRole.role_id == role.id
    ).first()
    if existing: raise HTTPException(status_code=400, detail="User already has this role")
    
    # Tạo bản ghi nối ID của User và ID của Role.
    new_user_role = models.UserRole(user_id=user.id, role_id=role.id)
    db.add(new_user_role)
    db.commit()
    log_action(db, current_user.id, "ASSIGN_ROLE", "user_roles", f"{user.email}-{role.name}")
    return {"message": "Role assigned successfully"}


# --- CATALOG (DANH MỤC & SẢN PHẨM) ---

@app.post("/categories/", response_model=schemas.CategoryResponse)
def create_category(cat: schemas.CategoryCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    # **cat.dict(): Kỹ thuật Unpacking Python. Bóc toàn bộ data từ JSON đổ ụp vào Object Category cho nhanh.
    new_cat = models.Category(**cat.dict())
    db.add(new_cat)
    db.commit()
    db.refresh(new_cat)
    log_action(db, current_user.id, "CREATE", "categories", new_cat.id)
    return new_cat

@app.get("/categories/", response_model=List[schemas.CategoryResponse])
def get_categories(db: Session = Depends(get_db)):
    return db.query(models.Category).all()

@app.post("/products/", response_model=schemas.ProductResponse)
def create_product(prod: schemas.ProductCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    new_prod = models.Product(**prod.dict())
    db.add(new_prod)
    db.commit()
    db.refresh(new_prod)
    log_action(db, current_user.id, "CREATE", "products", new_prod.id)
    return new_prod

@app.get("/products/", response_model=List[schemas.ProductResponse])
def get_products(db: Session = Depends(get_db)):
    return db.query(models.Product).filter(models.Product.is_active == True).all()


# --- CORE BUSINESS: TRANSACTIONS (ĐƠN HÀNG) ---

@app.post("/orders/", response_model=schemas.OrderResponse)
def create_order(order_data: schemas.OrderCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    """
    [CỰC KỲ QUAN TRỌNG] LÝ THUYẾT TRANSACTION & ACID:
    Tính Nguyên tử (Atomicity): Chuỗi hành động Mua hàng này phải thành công TẤT CẢ, hoặc thất bại TẤT CẢ.
    Không có chuyện tiền bị trừ mà hàng không giao. Lỗi ở đâu là db.rollback() ngay ở đó.
    """
    new_order = models.Order(user_id=current_user.id, status="PENDING", total_price=0)
    db.add(new_order)
    
    # LÝ THUYẾT DB FLUSH: Đẩy nháp xuống DB để lấy cái order.id (DB tự sinh), nhưng CHƯA CHỐT (chưa commit).
    # Khác hệ thống ngầm vẫn có thể Hủy (Rollback) được.
    db.flush() 

    total = 0
    try:
        # Lặp qua từng món hàng khách bỏ vào giỏ
        for item in order_data.items:
            product = db.query(models.Product).filter(models.Product.id == item.product_id).first()
            if not product:
                raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
            
            # KIỂM TRA TỒN KHO (Business Validation)
            if product.stock < item.quantity:
                raise HTTPException(status_code=400, detail=f"Not enough stock for {product.name}")
            
            # TRỪ KHO (Gây ra Write Penalty vì DB phải update lại Index cây B-Tree)
            product.stock -= item.quantity
            
            # LÝ THUYẾT PRICE SNAPSHOT (Chụp ảnh giá):
            # Lưu CỨNG cái giá (product.price) vào bảng order_item lúc này. Để sau này Product có đổi giá thì Bill cũ vẫn đúng.
            order_item = models.OrderItem(
                order_id=new_order.id, product_id=product.id,
                quantity=item.quantity, price=product.price
            )
            total += product.price * item.quantity # Server tự tính tiền, không tin tưởng Client tính.
            db.add(order_item)

        new_order.total_price = total
        
        # Mọi khâu trừ kho, tính tiền đã êm xuôi -> Bóp cò CHỐT GIAO DỊCH xuống đĩa.
        db.commit()
        db.refresh(new_order)
        log_action(db, current_user.id, "CREATE", "orders", new_order.id)
        return new_order
        
    except Exception as e:
        # LÝ THUYẾT ROLLBACK: Đang lặp món thứ 2 mà phát hiện lỗi -> Lệnh này sẽ thu hồi toàn bộ số kho đã trừ của món thứ 1.
        # DB trở lại nguyên vẹn như trước khi gọi API.
        db.rollback()
        raise e

@app.get("/my-orders/", response_model=List[schemas.OrderResponse])
def get_my_orders(current_user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    # Phân lập dữ liệu: Truy vấn dựa trên token ID của user (current_user.id), thằng nào chỉ thấy đơn thằng đó.
    return db.query(models.Order).filter(models.Order.user_id == current_user.id).all()


# --- REVIEWS & AUDIT ---

@app.post("/reviews/", response_model=schemas.ReviewResponse)
def create_review(review: schemas.ReviewCreate, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    new_review = models.Review(**review.dict(), user_id=current_user.id)
    db.add(new_review)
    db.commit()
    db.refresh(new_review)
    log_action(db, current_user.id, "CREATE", "reviews", new_review.id)
    return new_review

@app.get("/audit-logs/", response_model=List[schemas.AuditLogResponse])
def view_audit_logs(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    # Camera an ninh của hệ thống. Bất cứ hành động db.commit() ở các hàm trên đều được Helper log_action lưu về đây.
    return db.query(models.AuditLog).all()