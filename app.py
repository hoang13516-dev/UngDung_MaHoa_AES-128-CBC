import os
import json
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# Tên file cơ sở dữ liệu để lưu trữ cục bộ
JSON_FILE = "database.json"

def save_to_json(plain_text, password, encrypted_data):
    """
    Hàm lưu lịch sử mã hóa vào file JSON.
    LƯU Ý BẢO MẬT: Trong thực tế, không bao giờ lưu mật khẩu dạng thuần (plain text) 
    cùng với dữ liệu mã hóa. Ở đây chỉ dùng cho mục đích học tập và thử nghiệm.
    """
    # 1. Đọc dữ liệu cũ từ file (nếu file đã tồn tại)
    if os.path.exists(JSON_FILE):
        with open(JSON_FILE, 'r', encoding='utf-8') as f:
            try:
                data_list = json.load(f)
            except json.JSONDecodeError:
                # Nếu file tồn tại nhưng bị lỗi/rỗng thì khởi tạo danh sách mới
                data_list = [] 
    else:
        # Nếu file chưa tồn tại thì khởi tạo danh sách mới
        data_list = []

    # 2. Tạo bản ghi mới chứa thông tin của lần mã hóa hiện tại
    new_record = {
        "van_ban_goc": plain_text,
        "mat_khau_da_dung": password,
        "chuoi_ma_hoa": encrypted_data
    }
    
    # 3. Thêm bản ghi mới vào danh sách
    data_list.append(new_record)

    # 4. Ghi đè toàn bộ danh sách cập nhật vào file JSON (indent=4 để dễ đọc)
    with open(JSON_FILE, 'w', encoding='utf-8') as f:
        json.dump(data_list, f, ensure_ascii=False, indent=4)


def encrypt_text(plain_text, password):
    """Hàm mã hóa văn bản thuần túy sử dụng tiêu chuẩn AES-128-CBC"""
    
    # BƯỚC 1: Tạo Khóa từ Mật khẩu (Key Derivation)
    # Vì mật khẩu người dùng nhập thường ngắn, ta dùng hàm băm PBKDF2HMAC 
    # kết hợp với 'Salt' (muối ngẫu nhiên) để tạo ra một khóa dài đúng 16 bytes (128-bit)
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=16,          # AES-128 cần khóa đúng 16 bytes
        salt=salt,
        iterations=100000,  # Lặp 100,000 lần để làm chậm nỗ lực dò mật khẩu của hacker
    )
    key = kdf.derive(password.encode('utf-8'))

    # BƯỚC 2: Chuẩn bị Dữ liệu (Padding)
    # AES-CBC mã hóa theo từng khối (block) 16 bytes. Nếu văn bản không chia hết cho 16,
    # thuật toán PKCS7 sẽ tự động đệm thêm các byte còn thiếu vào cuối.
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plain_text.encode('utf-8')) + padder.finalize()

    # BƯỚC 3: Sinh Vector Khởi tạo (IV - Initialization Vector)
    # IV giúp xáo trộn khối dữ liệu đầu tiên, đảm bảo mã hóa cùng 1 văn bản 
    # nhiều lần sẽ ra các kết quả hoàn toàn khác nhau.
    iv = os.urandom(16)

    # BƯỚC 4 & 5: Khởi tạo Chế độ CBC và chạy Lõi Mã hóa (AES Core)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # BƯỚC 6: Đóng gói Kết quả
    # Để giải mã được, ta cần lưu lại cả Salt và IV. Ta sẽ ghép chúng lại:
    # [16 bytes Salt] + [16 bytes IV] + [Ciphertext]
    package = salt + iv + ciphertext
    
    # Chuyển chuỗi nhị phân (bytes) thành chuỗi ký tự Base64 để hiển thị được trên màn hình
    encrypted_base64 = base64.b64encode(package).decode('utf-8')
    
    return encrypted_base64


import binascii # Thêm dòng này vào đầu file cùng với các import khác

def decrypt_text(encrypted_base64, password):
    """Hàm giải mã phục hồi lại văn bản gốc từ chuỗi Base64"""
    try:
        # BƯỚC 1: Giải mã Base64
        package = base64.b64decode(encrypted_base64)
        
        # BƯỚC 2: Kiểm tra độ dài gói dữ liệu (Phải chứa ít nhất 16 bytes Salt + 16 bytes IV)
        if len(package) < 32:
            return "LỖI ĐỊNH DẠNG: Dữ liệu quá ngắn, chuỗi mã hóa đã bị cắt xén hoặc hỏng!"

        salt = package[:16]
        iv = package[16:32]
        ciphertext = package[32:]

        # BƯỚC 3 & 4: Tái tạo khóa và Giải mã
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=16,
            salt=salt,
            iterations=100000,
        )
        key = kdf.derive(password.encode('utf-8'))

        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        decryptor = cipher.decryptor()
        padded_data = decryptor.update(ciphertext) + decryptor.finalize()

        # BƯỚC 5: Gỡ Padding
        unpadder = padding.PKCS7(128).unpadder()
        plain_text = unpadder.update(padded_data) + unpadder.finalize()

        return plain_text.decode('utf-8')
        
    except binascii.Error:
        # Bắt chẩn xác lỗi nếu người dùng nhập linh tinh không phải Base64
        return "LỖI ĐỊNH DẠNG: Chuỗi bạn nhập không phải là Base64 hợp lệ!"
    except ValueError as e:
        # Lỗi ValueError của thư viện cryptography thường ném ra khi sai padding (do sai mật khẩu)
        if "Invalid padding bytes" in str(e):
            return "LỖI BẢO MẬT: Sai mật khẩu giải mã hoặc dữ liệu đã bị thay đổi!"
        return f"LỖI KHÔNG XÁC ĐỊNH: {e}"
    except Exception as e:
        return f"LỖI HỆ THỐNG: {e}"

# --- GIAO DIỆN TERMINAL CHÍNH ---
def main():
    while True:
        print("\n=== ỨNG DỤNG MÃ HÓA AES-128-CBC ===")
        print("1. Mã hóa văn bản (Có lưu JSON)")
        print("2. Giải mã văn bản")
        print("3. Thoát")
        
        choice = input("Chọn chức năng (1/2/3): ")
        
        if choice == '1':
            text = input("\nNhập văn bản cần mã hóa: ")
            pwd = input("Nhập mật khẩu của bạn: ")
            
            # Thực thi hàm mã hóa
            encrypted = encrypt_text(text, pwd)
            
            # Ghi vào cơ sở dữ liệu JSON dùng để học tập
            save_to_json(text, pwd, encrypted)
            
            print("\n[+] KẾT QUẢ MÃ HÓA:")
            print(f"--> {encrypted}")
            print(f"[i] Dữ liệu và mật khẩu đã được lưu vào file '{JSON_FILE}' để bạn tham khảo sau.")
            
        elif choice == '2':
            enc_text = input("\nNhập chuỗi mã hóa (Base64): ")
            pwd = input("Nhập mật khẩu giải mã: ")
            
            # Thực thi hàm giải mã
            decrypted = decrypt_text(enc_text, pwd)
            
            print("\n[+] KẾT QUẢ GIẢI MÃ:")
            print(f"--> {decrypted}")
            
        elif choice == '3':
            print("Đang thoát ứng dụng. Tạm biệt!")
            break
        else:
            print("Lựa chọn không hợp lệ, vui lòng thử lại.")

if __name__ == "__main__":
    main()