-- 1. Tạo và Sử dụng Database
IF NOT EXISTS (SELECT * FROM sys.databases WHERE name = 'EHR_DB')
BEGIN
    CREATE DATABASE EHR_DB;
END
GO
USE EHR_DB;
GO

-- 2. Xóa các bảng cũ (Nếu có)
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS lab_orders;
DROP TABLE IF EXISTS medical_records;
DROP TABLE IF EXISTS appointments;
DROP TABLE IF EXISTS patients;
DROP TABLE IF EXISTS users;
GO

-- ==========================================
-- PHẦN 1: BẢNG QUẢN LÝ TÀI KHOẢN & PHÂN QUYỀN
-- ==========================================
CREATE TABLE users (
    id INT IDENTITY(1,1) PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL, 
    role VARCHAR(20) NOT NULL,           -- admin, doctor, nurse, orderly, receptionist, patient
    abac_scope NVARCHAR(MAX),            -- Phạm vi truy cập (VD: ["ALL"] hoặc ["EHR-BN01"])
    is_2fa_enabled BIT DEFAULT 0,        
    avatar_url VARCHAR(MAX),
    two_fa_secret VARCHAR(50),
    email VARCHAR(255),
    otp_code VARCHAR(10),
    otp_expire DATETIME,
    status VARCHAR(20) DEFAULT 'active', -- active, blocked
    created_at DATETIME DEFAULT GETDATE()
);
GO

-- Khởi tạo nhân viên y tế & tài khoản bệnh nhân mẫu (Mật khẩu mặc định: 123456)
INSERT INTO users (username, password_hash, role, abac_scope, is_2fa_enabled, status, email)
VALUES 
    ('admin_01', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'admin', '["ALL"]', 0, 'active', 'dangvu392@gmail.com'),
    ('doctor_01', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'doctor', '["ALL"]', 0, 'active', NULL),
    ('nurse_01', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'nurse', '["ALL"]', 0, 'active', NULL),
    ('orderly_01', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'orderly', '["ALL"]', 0, 'active', NULL),
    ('reception_01', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'receptionist', '["ALL"]', 0, 'active', NULL),
    
    -- Các tài khoản bệnh nhân ứng với mã hồ sơ (username viết thường)
    ('ehr-bn01', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'patient', '["EHR-BN01"]', 0, 'active', NULL),
    ('ehr-bn02', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'patient', '["EHR-BN02"]', 0, 'active', NULL),
    ('ehr-bn03', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'patient', '["EHR-BN03"]', 0, 'active', NULL),
    ('ehr-bn04', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'patient', '["EHR-BN04"]', 0, 'active', NULL),
    ('ehr-bn05', '$2a$10$.5Elh8fgxypNUWhpUUr/xOa2sZm0VIaE0qWuGGl9otUfobb46T1Pq', 'patient', '["EHR-BN05"]', 0, 'active', NULL);
GO

-- ==========================================
-- PHẦN 2: BẢNG HỒ SƠ HÀNH CHÍNH BỆNH NHÂN
-- ==========================================
CREATE TABLE patients (
    id VARCHAR(20) PRIMARY KEY,            -- Mã hồ sơ (VD: EHR-BN01)
    full_name NVARCHAR(100) NOT NULL,
    date_of_birth DATE,
    gender NVARCHAR(10),
    phone VARCHAR(20),
    address NVARCHAR(255),
    department NVARCHAR(50),
    assigned_doctor VARCHAR(50)            -- Bác sĩ phụ trách chính
);
GO

-- Khởi tạo đầy đủ bản ghi hành chính tương ứng với tài khoản trong users
INSERT INTO patients (id, full_name, date_of_birth, gender, phone, address, department, assigned_doctor)
VALUES 
    ('EHR-BN01', N'Nguyễn Văn A', '1985-10-20', N'Nam', '0901234567', N'Hà Nội', N'Khoa Nội tổng hợp', 'doctor_01'),
    ('EHR-BN02', N'Trần Thị B', '1992-05-15', N'Nữ', '0912345678', N'TP.HCM', N'Khoa Tiêu hóa', 'doctor_01'),
    ('EHR-BN03', N'Nguyễn Văn Nam', '2026-04-20', N'Nam', '0923456789', N'Đà Nẵng', N'Khoa Thận - Tiết niệu', 'doctor_01'),
    ('EHR-BN04', N'Nguyễn Hải Triều', '2026-10-10', N'Nam', '0934567890', N'Cần Thơ', N'Khoa Nhi', 'doctor_01'),
    ('EHR-BN05', N'Lê Văn Tú', '1998-12-01', N'Nam', '0945678901', N'Hải Phòng', N'Khoa Tim mạch', 'doctor_01');
GO
UPDATE users 
SET abac_scope = '["EHR-BN01", "EHR-BN03"]' 
WHERE username = 'doctor_01';
-- ==========================================
-- PHẦN 3: BẢNG QUẢN LÝ LỊCH HẸN & ĐÓN TIẾP
-- ==========================================
CREATE TABLE appointments (
    id INT IDENTITY(1,1) PRIMARY KEY,
    patient_username VARCHAR(50) NOT NULL, 
    doctor_username VARCHAR(50),           
    department NVARCHAR(50),               
    appointment_date DATE NOT NULL,
    appointment_time VARCHAR(10) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',  -- pending, checked_in, completed, cancelled
    is_walk_in BIT DEFAULT 0,              
    created_at DATETIME DEFAULT GETDATE()
);
GO

-- ==========================================
-- PHẦN 4: BẢNG HỒ SƠ KHÁM LÂM SÀNG
-- ==========================================
CREATE TABLE medical_records (
    id INT IDENTITY(1,1) PRIMARY KEY,
    patient_id VARCHAR(20) NOT NULL,       
    orderly_username VARCHAR(50),          
    doctor_username VARCHAR(50),           
    visit_date DATETIME DEFAULT GETDATE(), 
    blood_pressure VARCHAR(20),            
    pulse INT,                             
    temperature FLOAT,                     
    spo2 INT,                              
    weight FLOAT,                          
    height FLOAT,                          
    bmi FLOAT,                             
    encrypted_clinical_data NVARCHAR(MAX), 
    status VARCHAR(20) DEFAULT 'triage'    
);
GO

CREATE TABLE lab_orders (
    id INT IDENTITY(1,1) PRIMARY KEY,
    record_id INT NOT NULL,                
    doctor_username VARCHAR(50) NOT NULL,  
    lab_tests NVARCHAR(MAX) NOT NULL,      
    notes NVARCHAR(MAX),                   
    order_time DATETIME DEFAULT GETDATE(),
    status VARCHAR(20) DEFAULT 'pending'   
);
GO

CREATE TABLE audit_logs (
    id INT IDENTITY(1,1) PRIMARY KEY,
    username VARCHAR(50),
    action_type VARCHAR(100) NOT NULL,
    resource_accessed NVARCHAR(255),
    ip_address VARCHAR(45),
    timestamp DATETIME DEFAULT GETDATE()
);
GO

INSERT INTO medical_records (
    patient_id, orderly_username, doctor_username, visit_date,
    blood_pressure, pulse, temperature, spo2, weight, height, bmi, 
    encrypted_clinical_data, status
)
VALUES (
    'EHR-BN01', 'orderly_01', 'doctor_01', GETDATE(),
    '120/80', 75, 37.0, 98, 65, 170, 22.5, 
    N'ENC_AES256(Lý do: Sốt cao rát họng | Tiền sử: Dị ứng Penicillin | Khám TT: Amidan sưng đỏ | Cận LS: Bạch cầu tăng | ICD-10: J03.9 | Đơn thuốc: Paracetamol 500mg, Oresol)', 
    'completed'
);
GO
