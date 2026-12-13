package com.example.passwordmanager.entity;

/**
 * Enum định nghĩa các vai trò phân quyền (RBAC) trong hệ thống SecureVault.
 * <ul>
 *     <li>{@link #USER}: Người dùng cá nhân có quyền quản lý kho mật khẩu, công cụ bảo mật, MFA và sao lưu.</li>
 *     <li>{@link #ADMIN}: Quản trị viên có quyền xem thống kê tổng quan và khóa/mở khóa tài khoản người dùng.</li>
 * </ul>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
public enum Role {
    USER,
    ADMIN
}
