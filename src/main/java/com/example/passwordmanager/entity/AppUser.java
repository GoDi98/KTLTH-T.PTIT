package com.example.passwordmanager.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.LocalDateTime;

/**
 * Lớp thực thể (Entity) đại diện cho tài khoản người dùng trong hệ thống,
 * ánh xạ trực tiếp tới bảng {@code dbo.users} trong cơ sở dữ liệu SQL Server.
 * Bao gồm thông tin định danh, mật khẩu băm BCrypt, vai trò, trạng thái hoạt động
 * và dữ liệu phục vụ xác thực đa yếu tố (MFA TOTP).
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Entity
@Table(name = "users")
public class AppUser {

    /** Khóa chính tự động tăng (IDENTITY). */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Tên đăng nhập duy nhất của người dùng (tối đa 100 ký tự). */
    @Column(nullable = false, unique = true, length = 100)
    private String username;

    /** Chuỗi băm mật khẩu một chiều bằng thuật toán BCrypt (strength 12). */
    @Column(nullable = false, length = 255)
    private String passwordHash;

    /** Vai trò phân quyền của tài khoản (mặc định là {@link Role#USER}). */
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Role role = Role.USER;

    /** Trạng thái kích hoạt tài khoản ({@code false} nếu bị quản trị viên khóa). */
    @Column(nullable = false)
    private boolean enabled = true;

    /** Thời điểm khởi tạo tài khoản. */
    @Column(nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    /** Cờ đánh dấu tài khoản có đang bật xác thực đa yếu tố (MFA) hay không. */
    @Column(name = "mfa_enabled", nullable = false)
    private boolean mfaEnabled = false;

    /** Khóa bí mật TOTP Base32 đã được mã hóa đối xứng bằng AES-256-GCM trước khi lưu CSDL. */
    @Column(name = "mfa_secret", length = 128)
    private String mfaSecret;

    /** Danh sách các mã khôi phục MFA đã băm bằng BCrypt, nối với nhau bằng ký tự {@code |}. */
    @Column(name = "mfa_recovery_hashes", length = 4000)
    private String mfaRecoveryHashes;

    /** @return mã định danh duy nhất của người dùng */
    public Long getId() {
        return id;
    }

    /** @return tên đăng nhập của người dùng */
    public String getUsername() {
        return username;
    }

    /** @return chuỗi mật khẩu đã băm BCrypt */
    public String getPasswordHash() {
        return passwordHash;
    }

    /** @return vai trò phân quyền ({@code USER} hoặc {@code ADMIN}) */
    public Role getRole() {
        return role;
    }

    /** @return {@code true} nếu tài khoản đang hoạt động, {@code false} nếu đã bị khóa */
    public boolean isEnabled() {
        return enabled;
    }

    /** @return thời điểm tạo tài khoản */
    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    /** @return {@code true} nếu tài khoản đã kích hoạt MFA */
    public boolean isMfaEnabled() {
        return mfaEnabled;
    }

    /** @return chuỗi khóa TOTP đã mã hóa AES-256-GCM (hoặc {@code null} nếu chưa bật MFA) */
    public String getMfaSecret() {
        return mfaSecret;
    }

    /** @return chuỗi các mã băm khôi phục ngăn cách bởi dấu {@code |} */
    public String getMfaRecoveryHashes() {
        return mfaRecoveryHashes;
    }

    /** @param username tên đăng nhập cần gán */
    public void setUsername(String username) {
        this.username = username;
    }

    /** @param passwordHash chuỗi mật khẩu đã băm BCrypt */
    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    /** @param role vai trò phân quyền cần gán */
    public void setRole(Role role) {
        this.role = role;
    }

    /** @param enabled trạng thái hoạt động ({@code true}: mở khóa, {@code false}: khóa) */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /** @param mfaEnabled trạng thái bật/tắt MFA */
    public void setMfaEnabled(boolean mfaEnabled) {
        this.mfaEnabled = mfaEnabled;
    }

    /** @param mfaSecret khóa bí mật TOTP đã mã hóa AES-256-GCM */
    public void setMfaSecret(String mfaSecret) {
        this.mfaSecret = mfaSecret;
    }

    /** @param mfaRecoveryHashes chuỗi các hash BCrypt của mã khôi phục nối bằng {@code |} */
    public void setMfaRecoveryHashes(String mfaRecoveryHashes) {
        this.mfaRecoveryHashes = mfaRecoveryHashes;
    }
}
