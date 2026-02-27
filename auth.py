from datetime import datetime, timedelta
from jose import jwt
from passlib.context import CryptContext
from config import settings

# ==========================================
# LÝ THUYẾT MẬT MÃ HỌC (CRYPTOGRAPHY):
# Khởi tạo thuật toán mã hóa Bcrypt. 
# Tại sao lại là Bcrypt mà không phải MD5 hay SHA-256? 
# Vì Bcrypt được thiết kế CỐ TÌNH CHẠY CHẬM (Key Stretching) và tự động sinh ra "Muối" (Salt) ngẫu nhiên trộn vào mật khẩu. 
# Điều này giúp chống lại kỹ thuật dò mật khẩu bằng Rainbow Table (Bảng băm có sẵn) cực kỳ hiệu quả.
# ==========================================
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def verify_password(plain_password, hashed_password):
    """
    LÝ THUYẾT XÁC THỰC MỘT CHIỀU:
    Khi khách đăng nhập, hệ thống KHÔNG THỂ giải mã cái 'hashed_password' trong DB ra thành chữ thường được.
    Thay vào đó, nó lấy cái 'plain_password' khách vừa gõ, băm nó ra bằng đúng công thức Bcrypt, rồi lấy 2 cục rác băm đó so sánh với nhau. 
    Khớp nhau = Đúng pass!
    """
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password):
    """
    Hàm này dùng lúc Đăng ký. Mật khẩu khách gõ vào (VD: "123456") qua hàm này sẽ thành 
    chuỗi lằng nhằng dạng "$2b$12$..." rồi mới lưu xuống Database.
    """
    return pwd_context.hash(password)


def create_access_token(data: dict):
    """
    [ĐIỂM ĂN TIỀN] LÝ THUYẾT JWT (JSON WEB TOKEN) VÀ STATELESS AUTH:
    Hàm này chính là cái "Máy in vé VIP". 
    Nó tạo ra 1 chuỗi JWT gồm 3 phần: Header (Chứa tên thuật toán) - Payload (Chứa thông tin User) - Signature (Chữ ký điện tử).
    """
    # to_encode chính là cái Payload (Phần thân của vé VIP). Ở dự án này, nó chứa cái Email của khách.
    to_encode = data.copy()
    
    # LÝ THUYẾT THỜI GIAN SỐNG (EXPIRATION CLAIM):
    # Một Token an toàn bắt buộc phải có hạn sử dụng ('exp'). 
    # Nếu không có hạn, lỡ hacker ăn trộm được Token này thì nó sẽ dùng được vĩnh viễn (Everlasting Token Attack).
    # Ở đây em set thời gian sống theo biến môi trường (Thường là 30 phút).
    expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    
    # Nhét cái hạn sử dụng vào phần thân (Payload) của vé.
    to_encode.update({"exp": expire})
    
    # LÝ THUYẾT CHỮ KÝ ĐIỆN TỬ (SIGNATURE):
    # jwt.encode sẽ lấy Header + Payload, sau đó dùng cái khóa vạn năng SECRET_KEY (chỉ Server mới biết) để "niêm phong" lại.
    # Hacker có thể bóc Token ra đọc nội dung, nhưng nếu nó sửa đổi nội dung (VD: đổi email thành của Admin) 
    # thì khi gửi lên, Server kiểm tra chữ ký không khớp với SECRET_KEY sẽ ném sọt rác ngay!
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)