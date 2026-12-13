package com.example.passwordmanager.controller;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.service.BackupService;
import com.example.passwordmanager.service.UserService;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;

/**
 * Lớp điều khiển chức năng Sao lưu (Export) và Khôi phục (Restore) kho mật khẩu cá nhân
 * dưới định dạng tệp mã hóa {@code .svault}.
 * <p>
 * Tối ưu hóa: Loại bỏ các import thừa và tránh truy vấn trùng lặp {@code users.find()}
 * trong phương thức {@link #restore(MultipartFile, Authentication, Model)}.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Controller
@RequestMapping("/backup")
public class BackupController {

    private final BackupService backup;
    private final UserService users;

    /**
     * Khởi tạo bộ điều khiển sao lưu và khôi phục.
     *
     * @param backup dịch vụ xuất/nhập bản sao lưu mã hóa
     * @param users  dịch vụ tra cứu người dùng
     */
    public BackupController(BackupService backup, UserService users) {
        this.backup = backup;
        this.users = users;
    }

    /**
     * Hiển thị giao diện trung tâm Sao lưu và Khôi phục dữ liệu.
     *
     * @return mẫu Thymeleaf {@code backup/index}
     */
    @GetMapping
    public String page() {
        return "backup/index";
    }

    /**
     * Tải xuống tệp bản sao lưu {@code securevault-backup.svault} đã được mã hóa AES-256-GCM.
     *
     * @param auth     thông tin người dùng hiện tại
     * @param response phản hồi HTTP ghi trực tiếp luồng nhị phân tệp đính kèm
     * @throws Exception nếu quá trình trích xuất hoặc ghi luồng xảy ra lỗi
     */
    @GetMapping("/download")
    public void download(Authentication auth, HttpServletResponse response) throws Exception {
        AppUser currentUser = users.find(auth.getName());
        byte[] data = backup.exportVault(currentUser.getId());

        response.setContentType("application/octet-stream");
        response.setHeader("Content-Disposition", "attachment; filename=securevault-backup.svault");
        response.setContentLength(data.length);
        response.getOutputStream().write(data);
    }

    /**
     * Tiếp nhận tệp {@code .svault} tải lên từ trình duyệt và khôi phục theo chế độ gộp (merge).
     *
     * @param file  tệp sao lưu tải lên qua biểu mẫu multipart (tối đa 10 MB)
     * @param auth  thông tin người dùng hiện tại
     * @param model đối tượng truyền thông báo kết quả hoặc thông báo lỗi
     * @return mẫu Thymeleaf {@code backup/index}
     */
    @PostMapping("/restore")
    public String restore(@RequestParam("file") MultipartFile file,
                          Authentication auth,
                          Model model) {
        try {
            if (file.isEmpty()) {
                throw new IllegalArgumentException("Vui lòng chọn file sao lưu.");
            }
            // Chỉ truy vấn tài khoản hiện tại đúng 1 lần thay vì gọi lặp lại
            AppUser currentUser = users.find(auth.getName());
            int addedCount = backup.restore(currentUser.getId(), currentUser, file.getBytes());
            model.addAttribute("message",
                    "Khôi phục thành công " + addedCount + " bản ghi mới. Bản ghi trùng đã được bỏ qua.");
        } catch (Exception e) {
            model.addAttribute("error",
                    "Không thể khôi phục. File không hợp lệ hoặc không cùng khóa mã hóa.");
        }
        return "backup/index";
    }
}
