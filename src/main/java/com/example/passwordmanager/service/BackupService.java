package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.entity.VaultEntry;
import com.example.passwordmanager.repository.VaultEntryRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Dịch vụ Sao lưu (Export) và Khôi phục (Restore) kho mật khẩu cá nhân dưới định dạng {@code .svault}.
 * Toàn bộ nội dung bản sao lưu JSON chuẩn {@code SECUREVAULT_BACKUP_V1} được mã hóa bằng
 * AES-256-GCM trước khi xuất xuống trình duyệt; khi khôi phục áp dụng chế độ gộp (merge)
 * an toàn: chỉ thêm bản ghi chưa có, bỏ qua bản ghi trùng và không ghi đè dữ liệu hiện tại.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class BackupService {

    /** Nhãn định danh phiên bản định dạng tệp sao lưu hợp lệ. */
    public static final String BACKUP_FORMAT = "SECUREVAULT_BACKUP_V1";

    /** Ngưỡng tối đa số bản ghi cho phép khôi phục trong một lần nhằm chống quá tải bộ nhớ. */
    public static final int MAX_RESTORE_ENTRIES = 5000;

    private final VaultEntryRepository repo;
    private final VaultService vault;
    private final CryptoService crypto;
    private final ObjectMapper mapper;

    /**
     * Khởi tạo dịch vụ sao lưu và khôi phục.
     *
     * @param repo   kho truy vấn bản ghi Vault
     * @param vault  dịch vụ nghiệp vụ Vault
     * @param crypto dịch vụ mã hóa AES-256-GCM
     * @param mapper bộ chuyển đổi JSON Jackson ({@link ObjectMapper})
     */
    public BackupService(VaultEntryRepository repo, VaultService vault, CryptoService crypto, ObjectMapper mapper) {
        this.repo = repo;
        this.vault = vault;
        this.crypto = crypto;
        this.mapper = mapper;
    }

    /**
     * Xuất toàn bộ kho mật khẩu của người dùng thành mảng byte tệp {@code .svault} đã mã hóa AES-256-GCM.
     *
     * @param userId mã định danh chủ sở hữu kho mật khẩu
     * @return mảng byte UTF-8 chứa bản mã Base64 của JSON sao lưu
     * @throws Exception nếu quá trình tuần tự hóa JSON hoặc mã hóa xảy ra lỗi
     */
    public byte[] exportVault(Long userId) throws Exception {
        List<BackupEntry> rows = new ArrayList<>();
        for (VaultEntry entry : vault.list(userId, null)) {
            rows.add(new BackupEntry(
                    entry.getServiceName(),
                    entry.getLoginUsername(),
                    vault.password(entry),
                    vault.note(entry)));
        }

        BackupPayload payload = new BackupPayload(BACKUP_FORMAT, rows);
        String json = mapper.writeValueAsString(payload);
        String encrypted = crypto.encrypt(json);
        return encrypted.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Khôi phục kho mật khẩu từ nội dung tệp {@code .svault} theo chế độ gộp (không ghi đè).
     * Bản ghi có cùng cặp {@code (serviceName, loginUsername)} với dữ liệu đã có sẽ tự động bị bỏ qua.
     *
     * @param userId mã định danh người dùng đang thực hiện khôi phục
     * @param user   thực thể {@link AppUser} chủ sở hữu
     * @param file   mảng byte nội dung tệp {@code .svault} tải lên
     * @return số lượng bản ghi mới đã được thêm vào kho mật khẩu
     * @throws Exception nếu giải mã thất bại, sai khóa chủ, sai định dạng hoặc vượt quá 5.000 bản ghi
     */
    @Transactional
    public int restore(Long userId, AppUser user, byte[] file) throws Exception {
        String encrypted = new String(file, StandardCharsets.UTF_8).trim();
        String json = crypto.decrypt(encrypted);
        BackupPayload payload = mapper.readValue(json, BackupPayload.class);

        if (!BACKUP_FORMAT.equals(payload.format())) {
            throw new IllegalArgumentException("Định dạng bản sao lưu không hợp lệ.");
        }
        if (payload.entries() == null || payload.entries().size() > MAX_RESTORE_ENTRIES) {
            throw new IllegalArgumentException("Số lượng bản ghi không hợp lệ.");
        }

        // Xây dựng tập khóa nhận diện các bản ghi hiện có để kiểm tra trùng O(1)
        Set<String> existingKeys = new HashSet<>();
        for (VaultEntry entry : repo.findByUserIdOrderByUpdatedAtDesc(userId)) {
            existingKeys.add(buildDedupKey(entry.getServiceName(), entry.getLoginUsername()));
        }

        int addedCount = 0;
        for (BackupEntry backupEntry : payload.entries()) {
            if (backupEntry.service() == null
                    || backupEntry.login() == null
                    || backupEntry.password() == null) {
                continue;
            }
            if (existingKeys.add(buildDedupKey(backupEntry.service(), backupEntry.login()))) {
                vault.add(user, backupEntry.service(), backupEntry.login(),
                        backupEntry.password(), backupEntry.note());
                addedCount++;
            }
        }
        return addedCount;
    }

    /**
     * Tạo khóa chống trùng lặp có tiền tố độ dài ({@code length:service+login})
     * giúp tránh xung đột biên chuỗi giữa tên dịch vụ và tên đăng nhập.
     *
     * @param service tên dịch vụ
     * @param login   tên đăng nhập tại dịch vụ
     * @return chuỗi khóa duy nhất cho cặp dịch vụ – tên đăng nhập
     */
    private String buildDedupKey(String service, String login) {
        return service.length() + ":" + service + login;
    }

    /**
     * Cấu trúc gói dữ liệu JSON của tệp sao lưu SecureVault.
     *
     * @param format  nhãn phiên bản định dạng ({@code SECUREVAULT_BACKUP_V1})
     * @param entries danh sách bản ghi tài khoản sao lưu
     */
    public record BackupPayload(String format, List<BackupEntry> entries) {
    }

    /**
     * Cấu trúc một bản ghi tài khoản trong tệp sao lưu JSON.
     *
     * @param service  tên website/dịch vụ
     * @param login    tên đăng nhập
     * @param password mật khẩu gốc (được bảo vệ bởi lớp mã hóa AES-GCM bao ngoài toàn bộ JSON)
     * @param note     ghi chú kèm theo
     */
    public record BackupEntry(String service, String login, String password, String note) {
    }
}
