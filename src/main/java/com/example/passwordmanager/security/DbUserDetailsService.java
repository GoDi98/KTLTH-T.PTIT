package com.example.passwordmanager.security;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.repository.AppUserRepository;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Dịch vụ nạp thông tin xác thực người dùng từ cơ sở dữ liệu cho Spring Security.
 * Triển khai giao diện {@link UserDetailsService} để kết nối bảng {@code users}
 * vào cơ chế Form Login và phân quyền RBAC.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class DbUserDetailsService implements UserDetailsService {

    private final AppUserRepository repo;

    /**
     * Khởi tạo dịch vụ với {@link AppUserRepository} qua Constructor Injection.
     *
     * @param repo kho truy vấn người dùng
     */
    public DbUserDetailsService(AppUserRepository repo) {
        this.repo = repo;
    }

    /**
     * Tải thông tin tài khoản theo tên đăng nhập để Spring Security kiểm tra mật khẩu BCrypt,
     * vai trò ({@code ROLE_USER} / {@code ROLE_ADMIN}) và trạng thái khóa tài khoản.
     *
     * @param username tên đăng nhập người dùng nhập vào form
     * @return đối tượng {@link UserDetails} chuẩn Spring Security
     * @throws UsernameNotFoundException nếu không tìm thấy tài khoản trong CSDL
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        AppUser user = repo.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("Không tìm thấy người dùng: " + username));

        return User.withUsername(user.getUsername())
                .password(user.getPasswordHash())
                .roles(user.getRole().name())
                .disabled(!user.isEnabled())
                .build();
    }
}
