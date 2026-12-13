-- Script đồng bộ lược đồ SQL Server cho database PasswordManager.
-- Bảo toàn toàn bộ bảng hiện có (users, vault_entries) và thêm các cột MFA nếu chưa tồn tại.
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
