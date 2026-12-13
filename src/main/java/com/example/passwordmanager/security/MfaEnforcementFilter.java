package com.example.passwordmanager.security;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.repository.AppUserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Bộ lọc bảo mật tùy biến kế thừa {@link OncePerRequestFilter} nhằm cưỡng chế bước xác minh
 * đa yếu tố (MFA) ngay sau khi người dùng đăng nhập thành công bằng tên đăng nhập và mật khẩu.
 * <p>
 * Tối ưu hiệu năng: Kiểm tra sớm đường dẫn ngoại lệ và cờ {@code MFA_VERIFIED_USER} trong
 * {@link HttpSession} trước khi truy vấn cơ sở dữ liệu, tránh truy vấn dư thừa trên mỗi
 * tài nguyên tĩnh và các phiên đã xác minh MFA.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Component
public class MfaEnforcementFilter extends OncePerRequestFilter {

    /** Khóa lưu trong HttpSession đánh dấu tên người dùng đã hoàn tất xác minh MFA. */
    public static final String SESSION_MFA_VERIFIED_USER = "MFA_VERIFIED_USER";

    private final AppUserRepository users;

    /**
     * Khởi tạo bộ lọc MFA với kho truy vấn người dùng.
     *
     * @param users kho truy vấn {@link AppUserRepository}
     */
    public MfaEnforcementFilter(AppUserRepository users) {
        this.users = users;
    }

    /**
     * Kiểm tra mỗi HTTP request đi qua chuỗi Spring Security: nếu tài khoản đang đăng nhập
     * đã bật MFA nhưng phiên hiện tại chưa hoàn tất xác minh OTP/mã dự phòng thì chuyển hướng
     * bắt buộc tới trang {@code /mfa/verify}.
     *
     * @param req   yêu cầu HTTP đến
     * @param res   phản hồi HTTP trả về
     * @param chain chuỗi bộ lọc tiếp theo
     * @throws ServletException nếu lỗi xử lý Servlet
     * @throws IOException      nếu lỗi vào/ra khi chuyển hướng
     */
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        if (auth != null && auth.isAuthenticated() && auth.getPrincipal() instanceof User) {
            String path = req.getRequestURI();

            // 1. Bỏ qua các đường dẫn ngoại lệ (xác minh MFA, đăng xuất, tài nguyên tĩnh)
            boolean allowed = path.equals("/mfa/verify")
                    || path.equals("/logout")
                    || path.startsWith("/css/")
                    || path.startsWith("/js/")
                    || path.startsWith("/images/");

            if (!allowed) {
                // 2. Nếu phiên hiện tại đã xác minh MFA cho chính tài khoản này, đi tiếp không cần gọi DB
                HttpSession session = req.getSession(false);
                Object verifiedUser = (session != null) ? session.getAttribute(SESSION_MFA_VERIFIED_USER) : null;

                if (!auth.getName().equals(verifiedUser)) {
                    // 3. Chỉ truy vấn CSDL khi phiên chưa được đánh dấu đã xác minh MFA
                    AppUser user = users.findByUsername(auth.getName()).orElse(null);
                    if (user != null && user.isMfaEnabled()) {
                        res.sendRedirect("/mfa/verify");
                        return;
                    }
                }
            }
        }

        chain.doFilter(req, res);
    }
}
