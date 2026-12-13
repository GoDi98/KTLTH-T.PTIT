package com.example.passwordmanager.repository;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.entity.Role;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Giao diện tầng Truy cập dữ liệu (Repository) cho thực thể {@link AppUser}.
 * Kế thừa {@link JpaRepository} để cung cấp sẵn các thao tác CRUD cơ bản
 * và các truy vấn sinh tự động theo tên phương thức trên bảng {@code users}.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
public interface AppUserRepository extends JpaRepository<AppUser, Long> {

    /**
     * Tìm kiếm tài khoản người dùng theo tên đăng nhập chính xác.
     *
     * @param username tên đăng nhập cần tìm
     * @return {@link Optional} chứa {@link AppUser} nếu tồn tại
     */
    Optional<AppUser> findByUsername(String username);

    /**
     * Kiểm tra tên đăng nhập đã tồn tại trong cơ sở dữ liệu hay chưa.
     *
     * @param username tên đăng nhập cần kiểm tra
     * @return {@code true} nếu đã có tài khoản sử dụng tên này
     */
    boolean existsByUsername(String username);

    /**
     * Đếm tổng số tài khoản theo vai trò cụ thể (phục vụ thống kê quản trị).
     *
     * @param role vai trò cần thống kê ({@link Role#USER} hoặc {@link Role#ADMIN})
     * @return số lượng tài khoản khớp vai trò
     */
    long countByRole(Role role);
}
