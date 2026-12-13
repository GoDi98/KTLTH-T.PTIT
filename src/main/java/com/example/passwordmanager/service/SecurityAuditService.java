package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.VaultEntry;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Dịch vụ kiểm tra an toàn kho mật khẩu cá nhân (Security Audit).
 * Thực hiện phân tích hoàn toàn cục bộ trên máy chủ mà không gửi mật khẩu ra dịch vụ ngoài:
 * phát hiện mật khẩu yếu ({@code score < 65}), phát hiện các tài khoản dùng trùng mật khẩu
 * và tính toán điểm an toàn tổng quan trên thang 100.
 * <p>
 * Tối ưu hóa: Chỉ truy vấn {@code vault.list(userId, null)} đúng 1 lần mỗi lượt kiểm tra
 * và giữ lại mã {@code id} cho cả các mục trùng lặp để người dùng chuyển nhanh sang trang sửa.
 * </p>
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class SecurityAuditService {

    /** Ngưỡng điểm tối thiểu để một mật khẩu được coi là đạt chuẩn an toàn (Mạnh). */
    private static final int WEAK_SCORE_THRESHOLD = 65;

    private final VaultService vault;
    private final PasswordStrengthService strength;

    /**
     * Khởi tạo dịch vụ kiểm tra an toàn.
     *
     * @param vault    dịch vụ truy xuất và giải mã kho mật khẩu
     * @param strength dịch vụ chấm điểm độ mạnh mật khẩu
     */
    public SecurityAuditService(VaultService vault, PasswordStrengthService strength) {
        this.vault = vault;
        this.strength = strength;
    }

    /**
     * Quét toàn bộ bản ghi trong kho mật khẩu của người dùng và tổng hợp báo cáo an toàn.
     *
     * @param userId mã định danh người dùng cần kiểm tra
     * @return báo cáo {@link Report} gồm tổng số bản ghi, điểm an toàn, danh sách yếu và trùng lặp
     */
    public Report audit(Long userId) {
        // Chỉ truy vấn danh sách bản ghi Vault đúng 1 lần để tối ưu hiệu năng CSDL
        List<VaultEntry> entries = vault.list(userId, null);
        List<Item> weak = new ArrayList<>();
        List<Item> duplicates = new ArrayList<>();

        // Gom nhóm các bản ghi theo giá trị mật khẩu giải mã để phát hiện tái sử dụng mật khẩu
        Map<String, List<VaultEntry>> seenByPassword = new HashMap<>();

        for (VaultEntry entry : entries) {
            String plainPassword = vault.password(entry);
            PasswordStrengthService.Result result = strength.evaluate(plainPassword);

            if (result.score() < WEAK_SCORE_THRESHOLD) {
                weak.add(new Item(entry.getId(), entry.getServiceName(), result.score(), result.level()));
            }
            seenByPassword.computeIfAbsent(plainPassword, k -> new ArrayList<>()).add(entry);
        }

        // Lọc ra tất cả bản ghi có từ 2 dịch vụ trở lên dùng chung một mật khẩu
        for (List<VaultEntry> group : seenByPassword.values()) {
            if (group.size() > 1) {
                for (VaultEntry entry : group) {
                    duplicates.add(new Item(entry.getId(), entry.getServiceName(), 0, "Trùng lặp"));
                }
            }
        }

        int total = entries.size();
        int issues = weak.size() + duplicates.size();
        int overallScore = (total == 0)
                ? 100
                : Math.max(0, 100 - (int) Math.round(100.0 * issues / (total * 2.0)));

        return new Report(total, overallScore, weak, duplicates);
    }

    /**
     * Một mục cảnh báo bảo mật gắn với bản ghi cụ thể trong Vault.
     *
     * @param id      mã định danh bản ghi Vault (dùng để tạo liên kết cập nhật nhanh)
     * @param service tên dịch vụ
     * @param score   điểm độ mạnh của mật khẩu
     * @param level   nhãn mức độ cảnh báo
     */
    public record Item(Long id, String service, int score, String level) {
    }

    /**
     * Báo cáo tổng hợp kết quả Security Audit của một tài khoản.
     *
     * @param total      tổng số bản ghi trong Vault
     * @param score      điểm an toàn tổng quan (0–100)
     * @param weak       danh sách các mục có mật khẩu yếu
     * @param duplicates danh sách các mục sử dụng trùng mật khẩu
     */
    public record Report(int total, int score, List<Item> weak, List<Item> duplicates) {
    }
}
