package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.entity.Role;
import com.example.passwordmanager.repository.AppUserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.NoSuchElementException;

/**
 * Dịch vụ nghiệp vụ quản lý tài khoản người dùng ({@link AppUser}).
 * Đảm nhận chức năng đăng ký, tra cứu người dùng, thống kê và quản trị trạng thái
 * khóa/mở khóa tài khoản, đảm bảo các Controller không truy cập trực tiếp Repository.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class UserService {

    /** Độ dài tối thiểu bắt buộc của mật khẩu đăng ký tài khoản. */
    private static final int MIN_PASSWORD_LENGTH = 8;

    private final AppUserRepository repo;
    private final PasswordEncoder encoder;

    /**
     * Khởi tạo dịch vụ người dùng với kho dữ liệu và bộ băm mật khẩu BCrypt.
     *
     * @param repo    kho truy vấn {@link AppUserRepository}
     * @param encoder bộ băm mật khẩu {@link PasswordEncoder}
     */
    public UserService(AppUserRepository repo, PasswordEncoder encoder) {
        this.repo = repo;
        this.encoder = encoder;
    }

    /**
     * Đăng ký tài khoản mới với vai trò mặc định {@link Role#USER}.
     * Kiểm tra hợp lệ tên đăng nhập, độ dài mật khẩu tối thiểu 8 ký tự và băm BCrypt trước khi lưu.
     *
     * @param username tên đăng nhập mong muốn
     * @param password mật khẩu văn bản rõ do người dùng nhập
     * @return đối tượng {@link AppUser} vừa được lưu vào CSDL
     * @throws IllegalArgumentException nếu tên đăng nhập rỗng/đã tồn tại hoặc mật khẩu ngắn hơn 8 ký tự
     */
    @Transactional
    public AppUser register(String username, String password) {
        String normalizedUsername = (username == null) ? "" : username.trim();
        if (normalizedUsername.isBlank()) {
            throw new IllegalArgumentException("Tên đăng nhập không được để trống");
        }
        if (password == null || password.length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("Mật khẩu phải có ít nhất " + MIN_PASSWORD_LENGTH + " ký tự");
        }
        if (repo.existsByUsername(normalizedUsername)) {
            throw new IllegalArgumentException("Tên đăng nhập đã tồn tại");
        }

        AppUser user = new AppUser();
        user.setUsername(normalizedUsername);
        user.setPasswordHash(encoder.encode(password));
        user.setRole(Role.USER);
        user.setEnabled(true);
        return repo.save(user);
    }

    /**
     * Tìm kiếm người dùng theo tên đăng nhập chính xác.
     *
     * @param username tên đăng nhập cần tìm
     * @return thực thể {@link AppUser} tìm thấy
     * @throws NoSuchElementException nếu không tìm thấy người dùng
     */
    public AppUser find(String username) {
        return repo.findByUsername(username)
                .orElseThrow(() -> new NoSuchElementException("Không tìm thấy tài khoản: " + username));
    }

    /**
     * Lấy danh sách toàn bộ tài khoản trong hệ thống (phục vụ trang Quản trị).
     *
     * @return danh sách tất cả {@link AppUser}
     */
    public List<AppUser> findAll() {
        return repo.findAll();
    }

    /**
     * Đếm số lượng tài khoản theo vai trò cụ thể.
     *
     * @param role vai trò cần đếm ({@link Role#USER} hoặc {@link Role#ADMIN})
     * @return tổng số tài khoản có vai trò tương ứng
     */
    public long countByRole(Role role) {
        return repo.countByRole(role);
    }

    /**
     * Đảo trạng thái kích hoạt (khóa/mở khóa) của một tài khoản người dùng.
     * Bảo vệ an toàn: không cho phép khóa tài khoản có vai trò {@link Role#ADMIN}.
     *
     * @param userId mã định danh của tài khoản cần thay đổi trạng thái
     * @throws NoSuchElementException nếu không tồn tại tài khoản với {@code userId}
     */
    @Transactional
    public void toggleEnabled(Long userId) {
        AppUser user = repo.findById(userId)
                .orElseThrow(() -> new NoSuchElementException("Không tìm thấy người dùng ID: " + userId));

        // Chỉ cho phép khóa/mở khóa tài khoản USER, bảo vệ tài khoản quản trị ADMIN
        if (user.getRole() != Role.ADMIN) {
            user.setEnabled(!user.isEnabled());
            repo.save(user);
        }
    }
}
