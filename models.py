import uuid
from sqlalchemy import Column, String, Boolean, Integer, DECIMAL, TIMESTAMP, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from database import Base

# LÝ THUYẾT UUID (Universally Unique Identifier):
# Thay vì dùng ID tự tăng (1, 2, 3...) dễ bị hacker đoán được số lượng đơn hàng/user (ID Guessing Attack),
# hệ thống dùng UUID mã hóa ngẫu nhiên chuẩn phân tán. Rất an toàn khi sau này scale (mở rộng) hệ thống.
def generate_uuid():
    return str(uuid.uuid4())

# ==========================================
# 1. CỤM PHÂN QUYỀN & NGƯỜI DÙNG (RBAC)
# ==========================================

class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=generate_uuid)
    # LÝ THUYẾT INDEXING (B-Tree): Cột email có 'index=True' vì nó được dùng liên tục trong mệnh đề WHERE khi Login.
    # unique=True: DB tự động chặn không cho 2 user đăng ký cùng 1 email ở mức vật lý (kể cả code backend có lỗi lọt qua).
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String)
    # LÝ THUYẾT SOFT DELETE (Xóa mềm): Không bao giờ xóa hẳn dữ liệu (DELETE FROM), chỉ cập nhật is_active = False.
    is_active = Column(Boolean, default=True)
    
    # LÝ THUYẾT SERVER DEFAULT: Đẩy việc lấy thời gian cho Engine của DB (func.now()) xử lý thay vì Python. 
    # Đảm bảo đồng bộ thời gian tuyệt đối kể cả khi chạy nhiều server API.
    created_at = Column(TIMESTAMP, server_default=func.now())
    updated_at = Column(TIMESTAMP, server_default=func.now(), onupdate=func.now())

    # LÝ THUYẾT ORM RELATIONSHIP: back_populates tạo quan hệ 2 chiều (Bidirectional).
    # Khai báo cái này để Python tự động viết lệnh JOIN ngầm khi cần lấy dữ liệu liên quan.
    roles = relationship("UserRole", back_populates="user")
    orders = relationship("Order", back_populates="user")
    reviews = relationship("Review", back_populates="user")
    audit_logs = relationship("AuditLog", back_populates="user")

class Role(Base):
    __tablename__ = "roles"
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, unique=True, index=True) 

    user_roles = relationship("UserRole", back_populates="role")

class UserRole(Base):
    """LÝ THUYẾT JUNCTION TABLE (Bảng trung gian): Bẻ gãy quan hệ N-N (Nhiều-Nhiều) giữa User và Role thành hai quan hệ 1-N."""
    __tablename__ = "user_roles"
    # COMPOSITE PRIMARY KEY (Khóa chính tổ hợp): Một cặp user_id + role_id gộp lại làm Khóa chính để không bị cấp trùng 1 quyền 2 lần.
    user_id = Column(String, ForeignKey("users.id"), primary_key=True, index=True)
    role_id = Column(String, ForeignKey("roles.id"), primary_key=True, index=True)

    user = relationship("User", back_populates="roles")
    role = relationship("Role", back_populates="user_roles")


# ==========================================
# 2. CỤM KHO HÀNG (CATALOG)
# ==========================================

class Category(Base):
    __tablename__ = "categories"
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, index=True)
    # LÝ THUYẾT SELF-REFERENCING (Khóa ngoại tự trỏ): 
    # Trỏ thẳng vào chính bảng categories (parent_id) để tạo cấu trúc Cây (Tree/Hierarchical) nhiều tầng (VD: Điện tử -> Laptop -> Macbook).
    parent_id = Column(String, ForeignKey("categories.id"), nullable=True, index=True)

    products = relationship("Product", back_populates="category")
    children = relationship("Category")

class Product(Base):
    __tablename__ = "products"
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, index=True)
    description = Column(String)
    
    # LÝ THUYẾT KIỂU DỮ LIỆU TÀI CHÍNH (DECIMAL vs FLOAT):
    # TIỀN BẠC bắt buộc phải dùng DECIMAL(10, 2) - tối đa 10 chữ số, 2 số sau dấu phẩy. 
    # TUYỆT ĐỐI không dùng Float vì Float lưu số dạng xấp xỉ, cộng trừ nhiều sẽ bị lệch tiền (Floating Point Error).
    price = Column(DECIMAL(10, 2), nullable=False)
    
    # [GIẢI THÍCH DEFAULT]: Là "giá trị mặc định". 
    # Nếu lúc thêm mới sản phẩm mà khách quên không nhập số lượng kho, 
    # Database sẽ tự động điền số 0 vào đây để dữ liệu không bị lỗi bỏ trống (Null).
    stock = Column(Integer, default=0) 
    is_active = Column(Boolean, default=True)
    category_id = Column(String, ForeignKey("categories.id"), index=True)
    created_at = Column(TIMESTAMP, server_default=func.now())

    category = relationship("Category", back_populates="products")
    order_items = relationship("OrderItem", back_populates="product")
    reviews = relationship("Review", back_populates="product")


# ==========================================
# 3. CỤM NGHIỆP VỤ MUA BÁN (TRANSACTIONS)
# ==========================================

class Order(Base):
    __tablename__ = "orders"
    
    # [GIẢI THÍCH PRIMARY KEY] (Khóa chính): Giống như "Số CCCD" của dữ liệu. 
    # Bắt buộc CÓ và DUY NHẤT. Dùng để định danh tuyệt đối 1 dòng dữ liệu (1 đơn hàng). 
    # Không bao giờ có chuyện 2 đơn hàng trùng id nhau.
    id = Column(String, primary_key=True, default=generate_uuid)
    
    # [GIẢI THÍCH FOREIGN KEY] (Khóa ngoại): Là cái "Dây thừng" móc nối 2 bảng với nhau.
    # ForeignKey("users.id") nghĩa là: Cột user_id ở bảng Đơn hàng này phải chui sang bảng Users để đối chiếu. 
    # Tác dụng: Để biết chính xác Đơn hàng này do Thằng User nào mua. Đồng thời chặn luôn việc gõ lụi ID của một User không hề tồn tại.
    user_id = Column(String, ForeignKey("users.id"), index=True)
    
    status = Column(String, default="PENDING", index=True)
    total_price = Column(DECIMAL(12, 2), default=0)
    created_at = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="orders")
    items = relationship("OrderItem", back_populates="order")

class OrderItem(Base):
    """Bảng trung gian nối Đơn Hàng (Order) và Sản Phẩm (Product)."""
    __tablename__ = "order_items"
    id = Column(String, primary_key=True, default=generate_uuid)
    
    # Ở bảng trung gian này có tận 2 cái Khóa ngoại (Foreign Key) 
    # Một cái nối về Đơn hàng mẹ (orders.id), một cái nối về Sản phẩm (products.id)
    order_id = Column(String, ForeignKey("orders.id"), index=True)
    product_id = Column(String, ForeignKey("products.id"), index=True)
    quantity = Column(Integer, nullable=False)
    
    #  - LÝ THUYẾT PRICE SNAPSHOT (Lưu vết giá):
    # Cột này cố tình lặp lại giá của Product. Mục đích: Chốt cứng giá tiền tại đúng thời điểm khách ấn nút Mua. 
    # Nếu sau này kho tăng/giảm giá sản phẩm, thì hóa đơn cũ của khách cũng không bị nhảy giá sai lệch doanh thu.
    price = Column(DECIMAL(10, 2), nullable=False)

    order = relationship("Order", back_populates="items")
    product = relationship("Product", back_populates="order_items")


# ==========================================
# 4. CỤM TƯƠNG TÁC & GIÁM SÁT
# ==========================================

class Review(Base):
    __tablename__ = "reviews"
    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, ForeignKey("users.id"), index=True)
    product_id = Column(String, ForeignKey("products.id"), index=True)
    rating = Column(Integer)
    comment = Column(String)
    created_at = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="reviews")
    product = relationship("Product", back_populates="reviews")

class AuditLog(Base):
    """LÝ THUYẾT AUDIT TRAIL: Bảng này như Camera giám sát. Thằng user nào làm trò gì (CREATE, UPDATE, ASSIGN) đều bị ghi lại vào đây để làm bằng chứng ."""
    __tablename__ = "audit_logs"
    id = Column(String, primary_key=True, default=generate_uuid)
    user_id = Column(String, ForeignKey("users.id"), index=True) # Ai làm?
    action = Column(String) # Làm hành động gì?
    table_name = Column(String, index=True) # Làm ở bảng nào?
    record_id = Column(String) # Mã dòng dữ liệu bị tác động?
    created_at = Column(TIMESTAMP, server_default=func.now()) # Làm lúc mấy giờ?

    user = relationship("User", back_populates="audit_logs")