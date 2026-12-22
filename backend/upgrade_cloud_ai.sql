USE EHR_DB;
GO

-- 1. Bảng lưu sự kiện rủi ro AI, lý do XAI & nhãn phản hồi (Retrain)
IF OBJECT_ID('dbo.ai_risk_events', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ai_risk_events (
        id INT IDENTITY(1,1) PRIMARY KEY,
        username VARCHAR(50) NULL,
        action_type VARCHAR(100) NULL,
        ip_address VARCHAR(45) NULL,
        decision_raw FLOAT NULL,
        risk_score FLOAT NOT NULL,
        risk_level VARCHAR(20) NOT NULL,        -- LOW, MEDIUM, HIGH
        action_taken VARCHAR(30) NOT NULL,      -- allow, warn, auto_block
        features_json NVARCHAR(MAX) NULL,
        reasons_json NVARCHAR(MAX) NULL,
        model_version VARCHAR(50) NULL,
        feedback_label VARCHAR(30) NULL,        -- true_positive, false_positive
        feedback_by VARCHAR(50) NULL,
        feedback_at DATETIME NULL,
        created_at DATETIME DEFAULT GETDATE()
    );
    CREATE INDEX IX_ai_risk_events_created_at ON dbo.ai_risk_events(created_at DESC);
    CREATE INDEX IX_ai_risk_events_risk_level ON dbo.ai_risk_events(risk_level);
END
GO

-- 2. Bảng chuỗi băm SHA-256 chống sửa xóa nhật ký
IF OBJECT_ID('dbo.audit_hash_chain', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.audit_hash_chain (
        id INT IDENTITY(1,1) PRIMARY KEY,
        audit_log_id INT NULL,
        username VARCHAR(50) NULL,
        action_type VARCHAR(100) NOT NULL,
        resource_accessed NVARCHAR(255) NULL,
        ip_address VARCHAR(45) NULL,
        event_timestamp VARCHAR(40) NOT NULL,
        prev_hash VARCHAR(64) NOT NULL,
        curr_hash VARCHAR(64) NOT NULL,
        created_at DATETIME DEFAULT GETDATE()
    );
END
GO

-- 3. Bảng metadata các bản sao lưu đám mây mã hóa
IF OBJECT_ID('dbo.cloud_backups', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.cloud_backups (
        id INT IDENTITY(1,1) PRIMARY KEY,
        filename VARCHAR(255) NOT NULL,
        storage_mode VARCHAR(50) NOT NULL DEFAULT 'local_bucket',
        bucket_name VARCHAR(100) NULL,
        sha256_checksum VARCHAR(64) NOT NULL,
        record_counts_json NVARCHAR(MAX) NULL,
        file_size_bytes BIGINT NULL,
        created_by VARCHAR(50) NULL,
        created_at DATETIME DEFAULT GETDATE()
    );
END
GO