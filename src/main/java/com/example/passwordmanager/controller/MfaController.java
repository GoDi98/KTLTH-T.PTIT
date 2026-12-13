package com.example.passwordmanager.controller;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.security.MfaEnforcementFilter;
import com.example.passwordmanager.service.MfaService;
import com.example.passwordmanager.service.TotpService;
import com.example.passwordmanager.service.UserService;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;

import java.util.List;
import java.util.Optional;

/**
 * Lớp điều khiển luồng Xác thực đa yếu tố (MFA – TOTP) cho cả vai trò {@code USER} và {@code ADMIN}.
 * <p>
 * Đã được tái cấu trúc theo nguyên tắc tách lớp: Controller chỉ chịu trách nhiệm điều phối
 * HTTP/Session/View, còn toàn bộ nghiệp vụ mật mã, mã dự phòng và tạo mã QR ZXing được
 * ủy thác sang {@link MfaService}.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
public class MfaController {

    /** Khóa lưu trong HttpSession giữ tạm khóa bí mật TOTP trong quá trình người dùng quét QR. */
    private static final String SESSION_MFA_SETUP_SECRET = "MFA_SETUP_SECRET";

    private final UserService users;
    private final TotpService totp;
    private final MfaService mfaService;

    /**
     * Khởi tạo bộ điều khiển MFA.
     *
     * @param users      dịch vụ tra cứu tài khoản người dùng
     * @param totp       dịch vụ sinh khóa TOTP tạm
     * @param mfaService dịch vụ nghiệp vụ bật/tắt/xác minh MFA và sinh ảnh QR
     */
    public MfaController(UserService users, TotpService totp, MfaService mfaService) {
        this.users = users;
        this.totp = totp;
        this.mfaService = mfaService;
    }

    /**
     * Hiển thị trang cài đặt bảo mật MFA. Nếu tài khoản chưa bật MFA, khởi tạo hoặc tái sử dụng
     * khóa thiết lập tạm trong {@link HttpSession} để hiển thị cùng ảnh mã QR.
     *
     * @param auth    thông tin người dùng hiện tại
     * @param model   dữ liệu truyền ra giao diện
     * @param session phiên làm việc hiện tại
     * @return mẫu Thymeleaf {@code user/security}
     */
    @GetMapping("/user/security")
    public String settings(Authentication auth, Model model, HttpSession session) {
        AppUser user = users.find(auth.getName());
        model.addAttribute("enabled", user.isMfaEnabled());

        if (!user.isMfaEnabled()) {
            String secret = (String) session.getAttribute(SESSION_MFA_SETUP_SECRET);
            if (secret == null) {
                secret = totp.newSecret();
                session.setAttribute(SESSION_MFA_SETUP_SECRET, secret);
            }
            model.addAttribute("secret", secret);
        }
        return "user/security";
    }

    /**
     * Trả về ảnh mã QR PNG (260x260 px) của khóa thiết lập MFA đang lưu trong phiên.
     *
     * @param auth    thông tin người dùng hiện tại
     * @param session phiên làm việc chứa khóa tạm {@code MFA_SETUP_SECRET}
     * @return {@link ResponseEntity} chứa ảnh {@code image/png} hoặc HTTP 400 nếu chưa khởi tạo
     * @throws Exception nếu quá trình sinh ảnh QR bằng thư viện ZXing gặp lỗi
     */
    @GetMapping("/user/security/mfa/qr")
    @ResponseBody
    public ResponseEntity<byte[]> qr(Authentication auth, HttpSession session) throws Exception {
        String secret = (String) session.getAttribute(SESSION_MFA_SETUP_SECRET);
        if (secret == null) {
            return ResponseEntity.badRequest().build();
        }
        byte[] pngBytes = mfaService.generateQrPng(auth.getName(), secret);
        return ResponseEntity.ok()
                .contentType(MediaType.IMAGE_PNG)
                .body(pngBytes);
    }

    /**
     * Kích hoạt MFA sau khi xác minh thành công mã OTP 6 chữ số từ ứng dụng Authenticator.
     * Hiển thị danh sách 8 mã dự phòng dùng một lần duy nhất ngay sau khi bật thành công.
     *
     * @param code    mã OTP 6 chữ số xác nhận
     * @param auth    thông tin phiên xác thực
     * @param session phiên làm việc hiện tại
     * @param model   đối tượng truyền danh sách mã dự phòng hoặc thông báo lỗi
     * @return mẫu Thymeleaf {@code user/security}
     */
    @PostMapping("/user/security/mfa/enable")
    public String enable(@RequestParam String code,
                         Authentication auth,
                         HttpSession session,
                         Model model) {
        AppUser user = users.find(auth.getName());
        String setupSecret = (String) session.getAttribute(SESSION_MFA_SETUP_SECRET);

        Optional<List<String>> recoveryCodes = mfaService.enableMfa(user, setupSecret, code);
        if (recoveryCodes.isEmpty()) {
            model.addAttribute("error", "Mã OTP không chính xác hoặc phiên thiết lập đã hết hạn.");
            model.addAttribute("enabled", false);
            model.addAttribute("secret", setupSecret);
            return "user/security";
        }

        // Đánh dấu phiên hiện tại đã qua MFA và xóa khóa thiết lập tạm khỏi session
        session.setAttribute(MfaEnforcementFilter.SESSION_MFA_VERIFIED_USER, user.getUsername());
        session.removeAttribute(SESSION_MFA_SETUP_SECRET);

        model.addAttribute("recoveryCodes", recoveryCodes.get());
        model.addAttribute("enabled", true);
        return "user/security";
    }

    /**
     * Tắt MFA cho tài khoản sau khi người dùng nhập đúng mã OTP 6 chữ số hiện tại.
     *
     * @param code    mã OTP xác nhận tắt MFA
     * @param auth    thông tin phiên xác thực
     * @param model   đối tượng truyền thông báo lỗi nếu sai OTP
     * @param session phiên làm việc hiện tại
     * @return chuyển hướng {@code /user/security?disabled} nếu thành công
     */
    @PostMapping("/user/security/mfa/disable")
    public String disable(@RequestParam String code,
                          Authentication auth,
                          Model model,
                          HttpSession session) {
        AppUser user = users.find(auth.getName());
        if (!mfaService.disableMfa(user, code)) {
            model.addAttribute("error", "Mã OTP không đúng.");
            model.addAttribute("enabled", true);
            return "user/security";
        }
        session.removeAttribute(MfaEnforcementFilter.SESSION_MFA_VERIFIED_USER);
        return "redirect:/user/security?disabled";
    }

    /**
     * Hiển thị màn hình xác minh MFA bắt buộc sau đăng nhập.
     *
     * @return mẫu Thymeleaf {@code auth/mfa-verify}
     */
    @GetMapping("/mfa/verify")
    public String verifyPage() {
        return "auth/mfa-verify";
    }

    /**
     * Kiểm tra mã OTP 6 chữ số hoặc mã dự phòng dùng một lần tại bước xác minh đăng nhập.
     *
     * @param code    mã xác thực người dùng nhập
     * @param auth    thông tin phiên đăng nhập
     * @param session phiên làm việc hiện tại
     * @param model   đối tượng truyền thông báo lỗi nếu mã không hợp lệ
     * @return chuyển hướng về {@code /} khi xác minh thành công hoặc quay lại {@code auth/mfa-verify}
     */
    @PostMapping("/mfa/verify")
    public String verify(@RequestParam String code,
                         Authentication auth,
                         HttpSession session,
                         Model model) {
        if (auth == null || !auth.isAuthenticated()) {
            return "redirect:/login";
        }
        AppUser user = users.find(auth.getName());
        if (!user.isMfaEnabled()) {
            return "redirect:/";
        }
        if (mfaService.verifyMfaOrRecovery(user, code)) {
            session.setAttribute(MfaEnforcementFilter.SESSION_MFA_VERIFIED_USER, user.getUsername());
            return "redirect:/";
        }

        model.addAttribute("error", "Mã xác thực không hợp lệ.");
        return "auth/mfa-verify";
    }
}
