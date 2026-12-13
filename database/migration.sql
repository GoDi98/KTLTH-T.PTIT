-- Script nâng cấp CSDL SQL Server PasswordManager (an toàn, chạy lại không lỗi).
-- Giữ nguyên dữ liệu các bảng hiện có (users, vault_entries) và bổ sung 3 cột cho tính năng MFA.
USE PasswordManager;
GO

IF COL_LENGTH('dbo.users', 'mfa_enabled') IS NULL
    ALTER TABLE dbo.users
        ADD mfa_enabled BIT NOT NULL CONSTRAINT DF_users_mfa_enabled DEFAULT 0;

IF COL_LENGTH('dbo.users', 'mfa_secret') IS NULL
    ALTER TABLE dbo.users
        ADD mfa_secret NVARCHAR(128) NULL;

IF COL_LENGTH('dbo.users', 'mfa_recovery_hashes') IS NULL
    ALTER TABLE dbo.users
        ADD mfa_recovery_hashes NVARCHAR(4000) NULL;
GO
-- Hibernate (spring.jpa.hibernate.ddl-auto=update) sẽ tự tạo/cập nhật bảng ánh xạ khi ứng dụng khởi động.
