package com.example.passwordmanager.controller;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Lớp điều khiển điều hướng trang chủ ({@code /}) theo trạng thái đăng nhập và vai trò (RBAC).
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
public class HomeController {

    /**
     * Điều hướng người dùng khi truy cập đường dẫn gốc {@code /}:
     * chưa đăng nhập chuyển tới {@code /login}, vai trò {@code ADMIN} chuyển tới {@code /admin},
     * vai trò {@code USER} chuyển tới {@code /user/dashboard}.
     *
     * @param authentication thông tin phiên đăng nhập hiện tại (có thể {@code null})
     * @return lệnh chuyển hướng Spring MVC phù hợp với vai trò
     */
    @GetMapping("/")
    public String home(Authentication authentication) {
        if (authentication == null) {
            return "redirect:/login";
        }
        boolean isAdmin = authentication.getAuthorities().stream()
                .anyMatch(authority -> authority.getAuthority().equals("ROLE_ADMIN"));
        return isAdmin ? "redirect:/admin" : "redirect:/user/dashboard";
    }
}
