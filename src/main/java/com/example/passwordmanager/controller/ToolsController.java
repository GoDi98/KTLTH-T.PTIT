package com.example.passwordmanager.controller;

import com.example.passwordmanager.service.PasswordGeneratorService;
import com.example.passwordmanager.service.PasswordStrengthService;
import com.example.passwordmanager.service.SecurityAuditService;
import com.example.passwordmanager.service.UserService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Lớp điều khiển bộ 3 công cụ hỗ trợ bảo mật cho người dùng ({@code ROLE_USER}):
 * tạo mật khẩu ngẫu nhiên, đánh giá độ mạnh mật khẩu và kiểm tra an toàn kho mật khẩu (Security Audit).
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
public class ToolsController {

    private final PasswordGeneratorService generator;
    private final PasswordStrengthService strength;
    private final SecurityAuditService audit;
    private final UserService users;

    /**
     * Khởi tạo bộ điều khiển công cụ bảo mật.
     *
     * @param generator dịch vụ sinh mật khẩu ngẫu nhiên
     * @param strength  dịch vụ chấm điểm độ mạnh mật khẩu
     * @param audit     dịch vụ kiểm tra an toàn Vault
     * @param users     dịch vụ tra cứu người dùng
     */
    public ToolsController(PasswordGeneratorService generator,
                           PasswordStrengthService strength,
                           SecurityAuditService audit,
                           UserService users) {
        this.generator = generator;
        this.strength = strength;
        this.audit = audit;
        this.users = users;
    }

    /**
     * Hiển thị giao diện công cụ tạo mật khẩu ngẫu nhiên với thiết lập mặc định.
     *
     * @return mẫu Thymeleaf {@code tools/generator}
     */
    @GetMapping("/tools/generator")
    public String generatorPage() {
        return "tools/generator";
    }

    /**
     * Xử lý yêu cầu sinh mật khẩu ngẫu nhiên theo độ dài và nhóm ký tự người dùng chọn,
     * đồng thời giữ lại trạng thái các tùy chọn trên giao diện sau khi gửi form.
     *
     * @param length  độ dài mật khẩu mong muốn (mặc định 20, phạm vi 12–64)
     * @param upper   chọn nhóm chữ hoa A–Z
     * @param lower   chọn nhóm chữ thường a–z
     * @param digits  chọn nhóm chữ số 0–9
     * @param symbols chọn nhóm ký tự đặc biệt
     * @param model   đối tượng chứa mật khẩu vừa sinh hoặc thông báo lỗi
     * @return mẫu Thymeleaf {@code tools/generator}
     */
    @PostMapping("/tools/generator")
    public String generate(@RequestParam(defaultValue = "20") int length,
                           @RequestParam(required = false) Boolean upper,
                           @RequestParam(required = false) Boolean lower,
                           @RequestParam(required = false) Boolean digits,
                           @RequestParam(required = false) Boolean symbols,
                           Model model) {
        boolean useUpper = Boolean.TRUE.equals(upper);
        boolean useLower = Boolean.TRUE.equals(lower);
        boolean useDigits = Boolean.TRUE.equals(digits);
        boolean useSymbols = Boolean.TRUE.equals(symbols);

        try {
            String generated = generator.generate(length, useUpper, useLower, useDigits, useSymbols);
            model.addAttribute("generated", generated);
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", e.getMessage());
        }

        model.addAttribute("length", length);
        model.addAttribute("upper", useUpper);
        model.addAttribute("lower", useLower);
        model.addAttribute("digits", useDigits);
        model.addAttribute("symbols", useSymbols);
        return "tools/generator";
    }

    /**
     * Hiển thị trang kiểm tra độ mạnh mật khẩu.
     *
     * @return mẫu Thymeleaf {@code tools/strength}
     */
    @GetMapping("/tools/strength")
    public String strengthPage() {
        return "tools/strength";
    }

    /**
     * Đánh giá độ mạnh của mật khẩu người dùng nhập và trả về điểm, mức độ cùng lời khuyên.
     *
     * @param password chuỗi mật khẩu cần đánh giá
     * @param model    đối tượng truyền kết quả {@link PasswordStrengthService.Result} ra giao diện
     * @return mẫu Thymeleaf {@code tools/strength}
     */
    @PostMapping("/tools/strength")
    public String evaluate(@RequestParam String password, Model model) {
        model.addAttribute("password", password);
        model.addAttribute("result", strength.evaluate(password));
        return "tools/strength";
    }

    /**
     * Thực hiện quét Security Audit toàn bộ kho mật khẩu của người dùng hiện tại.
     *
     * @param auth  thông tin phiên đăng nhập hiện tại
     * @param model đối tượng truyền báo cáo {@link SecurityAuditService.Report}
     * @return mẫu Thymeleaf {@code tools/audit}
     */
    @GetMapping("/tools/audit")
    public String audit(Authentication auth, Model model) {
        SecurityAuditService.Report report = audit.audit(users.find(auth.getName()).getId());
        model.addAttribute("report", report);
        return "tools/audit";
    }
}
