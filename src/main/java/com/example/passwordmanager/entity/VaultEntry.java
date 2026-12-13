package com.example.passwordmanager.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

import java.time.LocalDateTime;

/**
 * Lớp thực thể (Entity) đại diện cho một bản ghi thông tin đăng nhập lưu trong Kho mật khẩu (Vault),
 * ánh xạ tới bảng {@code dbo.vault_entries} trong SQL Server.
 * Các trường nhạy cảm ({@code encryptedPassword}, {@code encryptedNote}) luôn được mã hóa
 * bằng AES-256-GCM trước khi ghi xuống cơ sở dữ liệu.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Entity
@Table(name = "vault_entries")
public class VaultEntry {

    /** Khóa chính tự động tăng (IDENTITY). */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Chủ sở hữu bản ghi (quan hệ N–1 với bảng {@code users} qua khóa ngoại {@code user_id}). */
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private AppUser user;

    /** Tên website hoặc dịch vụ (tối đa 200 ký tự). */
    @Column(nullable = false, length = 200)
    private String serviceName;

    /** Tên đăng nhập hoặc địa chỉ email tại dịch vụ tương ứng. */
    @Column(nullable = false, length = 200)
    private String loginUsername;

    /** Mật khẩu của dịch vụ đã được mã hóa bằng AES-256-GCM (dạng Base64). */
    @Column(nullable = false, columnDefinition = "TEXT")
    private String encryptedPassword;

    /** Ghi chú đi kèm đã được mã hóa bằng AES-256-GCM (dạng Base64). */
    @Column(columnDefinition = "TEXT")
    private String encryptedNote;

    /** Thời điểm tạo mới bản ghi. */
    @Column(nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    /** Thời điểm cập nhật bản ghi gần nhất (dùng để sắp xếp danh sách Vault). */
    @Column(nullable = false)
    private LocalDateTime updatedAt = LocalDateTime.now();

    /** @return mã định danh bản ghi */
    public Long getId() {
        return id;
    }

    /** @return người dùng sở hữu bản ghi */
    public AppUser getUser() {
        return user;
    }

    /** @return tên website/dịch vụ */
    public String getServiceName() {
        return serviceName;
    }

    /** @return tên đăng nhập tại dịch vụ */
    public String getLoginUsername() {
        return loginUsername;
    }

    /** @return chuỗi mật khẩu đã mã hóa AES-256-GCM */
    public String getEncryptedPassword() {
        return encryptedPassword;
    }

    /** @return chuỗi ghi chú đã mã hóa AES-256-GCM */
    public String getEncryptedNote() {
        return encryptedNote;
    }

    /** @return thời điểm tạo bản ghi */
    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    /** @return thời điểm chỉnh sửa gần nhất */
    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }

    /** @param user chủ sở hữu bản ghi */
    public void setUser(AppUser user) {
        this.user = user;
    }

    /** @param serviceName tên website/dịch vụ */
    public void setServiceName(String serviceName) {
        this.serviceName = serviceName;
    }

    /** @param loginUsername tên đăng nhập tại dịch vụ */
    public void setLoginUsername(String loginUsername) {
        this.loginUsername = loginUsername;
    }

    /** @param encryptedPassword chuỗi mật khẩu đã mã hóa AES-256-GCM */
    public void setEncryptedPassword(String encryptedPassword) {
        this.encryptedPassword = encryptedPassword;
    }

    /** @param encryptedNote chuỗi ghi chú đã mã hóa AES-256-GCM */
    public void setEncryptedNote(String encryptedNote) {
        this.encryptedNote = encryptedNote;
    }

    /** @param updatedAt thời điểm cập nhật gần nhất */
    public void setUpdatedAt(LocalDateTime updatedAt) {
        this.updatedAt = updatedAt;
    }
}
