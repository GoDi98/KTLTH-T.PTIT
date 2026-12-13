package com.example.passwordmanager.controller;

import com.example.passwordmanager.service.UserService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Lớp điều khiển luồng xác thực cơ bản: hiển thị trang đăng nhập và xử lý đăng ký tài khoản mới.
 * (Quá trình xác thực POST {@code /login} và {@code /logout} do Spring Security đảm nhận trực tiếp.)
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
public class AuthController {

    private final UserService users;

    /**
     * Khởi tạo bộ điều khiển xác thực.
     *
     * @param users dịch vụ quản lý tài khoản người dùng
     */
    public AuthController(UserService users) {
        this.users = users;
    }

    /**
     * Hiển thị biểu mẫu đăng nhập hệ thống.
     *
     * @return tên mẫu Thymeleaf {@code auth/login}
     */
    @GetMapping("/login")
    public String login() {
        return "auth/login";
    }

    /**
     * Hiển thị biểu mẫu đăng ký tài khoản mới.
     *
     * @return tên mẫu Thymeleaf {@code auth/register}
     */
    @GetMapping("/register")
    public String registerPage() {
        return "auth/register";
    }

    /**
     * Xử lý yêu cầu đăng ký tài khoản mới: kiểm tra khớp mật khẩu xác nhận,
     * độ dài tối thiểu 8 ký tự và gọi {@link UserService#register(String, String)}.
     *
     * @param username tên đăng nhập người dùng nhập
     * @param password mật khẩu chính
     * @param confirm  mật khẩu nhập lại để xác nhận
     * @param model    đối tượng truyền thông báo lỗi sang giao diện nếu thất bại
     * @return chuyển hướng về {@code /login?registered} khi thành công hoặc mở lại {@code auth/register}
     */
    @PostMapping("/register")
    public String register(@RequestParam String username,
                           @RequestParam String password,
                           @RequestParam String confirm,
                           Model model) {
        if (!password.equals(confirm)) {
            model.addAttribute("error", "Mật khẩu xác nhận không khớp");
            return "auth/register";
        }
        if (password.length() < 8) {
            model.addAttribute("error", "Mật khẩu phải có ít nhất 8 ký tự");
            return "auth/register";
        }
        try {
            users.register(username, password);
            return "redirect:/login?registered";
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", e.getMessage());
            return "auth/register";
        }
    }
}
