package com.example.passwordmanager.controller;

import com.example.passwordmanager.entity.Role;
import com.example.passwordmanager.service.UserService;
import com.example.passwordmanager.service.VaultService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Lớp điều khiển khu vực Quản trị hệ thống ({@code ROLE_ADMIN}).
 * Cung cấp thống kê tổng quan và chức năng khóa/mở khóa tài khoản người dùng,
 * tuân thủ kiến trúc phân tầng bằng cách gọi qua {@link UserService} thay vì Repository trực tiếp.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
@RequestMapping("/admin")
public class AdminController {

    private final UserService users;
    private final VaultService vault;

    /**
     * Khởi tạo bộ điều khiển quản trị.
     *
     * @param users dịch vụ quản lý tài khoản người dùng
     * @param vault dịch vụ thống kê tổng số bản ghi kho mật khẩu
     */
    public AdminController(UserService users, VaultService vault) {
        this.users = users;
        this.vault = vault;
    }

    /**
     * Hiển thị bảng điều khiển quản trị: danh sách tài khoản, số người dùng {@code USER}
     * và tổng số bản ghi Vault được lưu (không hiển thị nội dung mật khẩu của người dùng).
     *
     * @param model dữ liệu thống kê truyền ra giao diện
     * @return mẫu Thymeleaf {@code admin/dashboard}
     */
    @GetMapping
    public String dashboard(Model model) {
        model.addAttribute("users", users.findAll());
        model.addAttribute("userCount", users.countByRole(Role.USER));
        model.addAttribute("entryCount", vault.count());
        return "admin/dashboard";
    }

    /**
     * Bật/tắt trạng thái hoạt động (khóa hoặc mở khóa) của một tài khoản người dùng.
     * Tài khoản có vai trò {@code ADMIN} được bảo vệ không thể bị khóa tại tầng Service.
     *
     * @param id mã định danh tài khoản cần thay đổi trạng thái
     * @return chuyển hướng về {@code /admin}
     */
    @PostMapping("/users/{id}/toggle")
    public String toggle(@PathVariable Long id) {
        users.toggleEnabled(id);
        return "redirect:/admin";
    }
}
