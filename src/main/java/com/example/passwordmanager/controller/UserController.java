package com.example.passwordmanager.controller;

import com.example.passwordmanager.entity.VaultEntry;
import com.example.passwordmanager.service.SecurityAuditService;
import com.example.passwordmanager.service.UserService;
import com.example.passwordmanager.service.VaultService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Lớp điều khiển không gian làm việc của người dùng thường ({@code ROLE_USER}):
 * trang tổng quan (Dashboard) và đầy đủ thao tác CRUD đối với Kho mật khẩu cá nhân (Vault).
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
@RequestMapping("/user")
public class UserController {

    private final UserService users;
    private final VaultService vault;
    private final SecurityAuditService audit;

    /**
     * Khởi tạo bộ điều khiển người dùng.
     *
     * @param users dịch vụ quản lý tài khoản
     * @param vault dịch vụ quản lý kho mật khẩu
     * @param audit dịch vụ kiểm tra an toàn kho mật khẩu
     */
    public UserController(UserService users, VaultService vault, SecurityAuditService audit) {
        this.users = users;
        this.vault = vault;
        this.audit = audit;
    }

    /**
     * Hàm tiện ích lấy mã định danh {@code id} của người dùng đang đăng nhập.
     *
     * @param auth thông tin phiên xác thực hiện tại
     * @return mã định danh {@code Long} của người dùng
     */
    private Long currentUserId(Authentication auth) {
        return users.find(auth.getName()).getId();
    }

    /**
     * Hiển thị trang tổng quan cá nhân kèm thống kê tức thời từ {@link SecurityAuditService}.
     *
     * @param auth  thông tin người dùng đang đăng nhập
     * @param model dữ liệu truyền ra giao diện
     * @return mẫu Thymeleaf {@code user/dashboard}
     */
    @GetMapping("/dashboard")
    public String dashboard(Authentication auth, Model model) {
        SecurityAuditService.Report report = audit.audit(currentUserId(auth));
        model.addAttribute("total", report.total());
        model.addAttribute("weak", report.weak().size());
        model.addAttribute("duplicates", report.duplicates().size());
        model.addAttribute("score", report.score());
        model.addAttribute("username", auth.getName());
        return "user/dashboard";
    }

    /**
     * Hiển thị danh sách bản ghi trong kho mật khẩu của người dùng hiện tại, hỗ trợ tìm kiếm theo dịch vụ.
     *
     * @param q     từ khóa tìm kiếm tùy chọn
     * @param auth  thông tin phiên xác thực
     * @param model dữ liệu danh sách bản ghi và từ khóa hiện tại
     * @return mẫu Thymeleaf {@code user/vault}
     */
    @GetMapping("/vault")
    public String vault(@RequestParam(required = false) String q, Authentication auth, Model model) {
        model.addAttribute("entries", vault.list(currentUserId(auth), q));
        model.addAttribute("q", q == null ? "" : q);
        return "user/vault";
    }

    /**
     * Mở biểu mẫu thêm mới bản ghi vào kho mật khẩu.
     *
     * @param model truyền đối tượng {@link VaultEntry} rỗng và chế độ {@code add}
     * @return mẫu Thymeleaf {@code user/form}
     */
    @GetMapping("/vault/new")
    public String newEntryForm(Model model) {
        model.addAttribute("entry", new VaultEntry());
        model.addAttribute("mode", "add");
        return "user/form";
    }

    /**
     * Lưu bản ghi mới vào kho mật khẩu (mật khẩu và ghi chú được mã hóa tự động trong {@link VaultService}).
     *
     * @param service  tên website/dịch vụ
     * @param login    tên đăng nhập tại dịch vụ
     * @param password mật khẩu dịch vụ
     * @param note     ghi chú tùy chọn
     * @param auth     thông tin phiên xác thực
     * @return chuyển hướng về danh sách {@code /user/vault}
     */
    @PostMapping("/vault")
    public String add(@RequestParam String service,
                      @RequestParam String login,
                      @RequestParam String password,
                      @RequestParam(required = false) String note,
                      Authentication auth) {
        vault.add(users.find(auth.getName()), service, login, password, note);
        return "redirect:/user/vault";
    }

    /**
     * Mở biểu mẫu xem chi tiết/chỉnh sửa một bản ghi Vault sau khi xác minh quyền sở hữu.
     *
     * @param id    mã định danh bản ghi cần chỉnh sửa
     * @param auth  thông tin phiên xác thực
     * @param model truyền thông tin bản ghi kèm mật khẩu/ghi chú đã giải mã
     * @return mẫu Thymeleaf {@code user/form} ở chế độ {@code edit}
     */
    @GetMapping("/vault/{id}/edit")
    public String editForm(@PathVariable Long id, Authentication auth, Model model) {
        VaultEntry entry = vault.getOwned(id, currentUserId(auth));
        model.addAttribute("entry", entry);
        model.addAttribute("decryptedPassword", vault.password(entry));
        model.addAttribute("decryptedNote", vault.note(entry));
        model.addAttribute("mode", "edit");
        return "user/form";
    }

    /**
     * Cập nhật thông tin một bản ghi Vault sau khi xác minh quyền sở hữu.
     *
     * @param id       mã định danh bản ghi
     * @param service  tên dịch vụ mới
     * @param login    tên đăng nhập mới
     * @param password mật khẩu mới
     * @param note     ghi chú mới
     * @param auth     thông tin phiên xác thực
     * @return chuyển hướng về {@code /user/vault}
     */
    @PostMapping("/vault/{id}")
    public String update(@PathVariable Long id,
                         @RequestParam String service,
                         @RequestParam String login,
                         @RequestParam String password,
                         @RequestParam(required = false) String note,
                         Authentication auth) {
        VaultEntry entry = vault.getOwned(id, currentUserId(auth));
        vault.update(entry, service, login, password, note);
        return "redirect:/user/vault";
    }

    /**
     * Xóa một bản ghi Vault sau khi xác minh quyền sở hữu.
     *
     * @param id   mã định danh bản ghi cần xóa
     * @param auth thông tin phiên xác thực
     * @return chuyển hướng về {@code /user/vault}
     */
    @PostMapping("/vault/{id}/delete")
    public String delete(@PathVariable Long id, Authentication auth) {
        VaultEntry entry = vault.getOwned(id, currentUserId(auth));
        vault.delete(entry);
        return "redirect:/user/vault";
    }
}
