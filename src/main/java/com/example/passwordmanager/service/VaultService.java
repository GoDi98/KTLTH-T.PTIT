package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.AppUser;
import com.example.passwordmanager.entity.VaultEntry;
import com.example.passwordmanager.repository.VaultEntryRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Dịch vụ nghiệp vụ quản lý Kho mật khẩu cá nhân (Vault CRUD).
 * Đóng gói chặt chẽ quy trình tự động mã hóa/giải mã thông qua {@link CryptoService}
 * và cơ chế xác minh quyền sở hữu ({@link #getOwned(Long, Long)}) nhằm ngăn chặn lỗ hổng IDOR.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
@Service
public class VaultService {

    private final VaultEntryRepository repo;
    private final CryptoService crypto;

    /**
     * Khởi tạo dịch vụ kho mật khẩu.
     *
     * @param repo   kho truy vấn {@link VaultEntryRepository}
     * @param crypto dịch vụ mã hóa AES-256-GCM {@link CryptoService}
     */
    public VaultService(VaultEntryRepository repo, CryptoService crypto) {
        this.repo = repo;
        this.crypto = crypto;
    }

    /**
     * Liệt kê danh sách bản ghi Vault của người dùng, hỗ trợ tìm kiếm không phân biệt hoa/thường
     * theo tên dịch vụ và sắp xếp theo thời điểm cập nhật mới nhất.
     *
     * @param userId mã định danh chủ sở hữu
     * @param q      từ khóa lọc theo tên dịch vụ (nếu rỗng hoặc {@code null} sẽ lấy toàn bộ)
     * @return danh sách bản ghi {@link VaultEntry}
     */
    public List<VaultEntry> list(Long userId, String q) {
        if (q == null || q.isBlank()) {
            return repo.findByUserIdOrderByUpdatedAtDesc(userId);
        }
        return repo.findByUserIdAndServiceNameContainingIgnoreCaseOrderByUpdatedAtDesc(userId, q.trim());
    }

    /**
     * Thêm mới một bản ghi vào kho mật khẩu; tự động mã hóa AES-256-GCM cho cả mật khẩu lẫn ghi chú.
     *
     * @param user     chủ sở hữu bản ghi
     * @param service  tên website/dịch vụ
     * @param login    tên đăng nhập tại dịch vụ
     * @param password mật khẩu văn bản rõ cần mã hóa
     * @param note     ghi chú kèm theo (có thể {@code null})
     * @return thực thể {@link VaultEntry} đã lưu
     */
    @Transactional
    public VaultEntry add(AppUser user, String service, String login, String password, String note) {
        VaultEntry entry = new VaultEntry();
        entry.setUser(user);
        entry.setServiceName(service);
        entry.setLoginUsername(login);
        entry.setEncryptedPassword(crypto.encrypt(password));
        entry.setEncryptedNote(crypto.encrypt(note == null ? "" : note));
        return repo.save(entry);
    }

    /**
     * Giải mã trường mật khẩu của một bản ghi Vault.
     *
     * @param entry bản ghi cần giải mã mật khẩu
     * @return chuỗi mật khẩu gốc (văn bản rõ)
     */
    public String password(VaultEntry entry) {
        return crypto.decrypt(entry.getEncryptedPassword());
    }

    /**
     * Giải mã trường ghi chú của một bản ghi Vault.
     *
     * @param entry bản ghi cần giải mã ghi chú
     * @return chuỗi ghi chú gốc (hoặc chuỗi rỗng nếu chưa có dữ liệu)
     */
    public String note(VaultEntry entry) {
        if (entry.getEncryptedNote() == null || entry.getEncryptedNote().isBlank()) {
            return "";
        }
        return crypto.decrypt(entry.getEncryptedNote());
    }

    /**
     * Truy xuất bản ghi theo {@code id} đồng thời kiểm tra quyền sở hữu thuộc về {@code userId}.
     * Ngăn chặn người dùng sửa hoặc xóa dữ liệu Vault của tài khoản khác (chống IDOR).
     *
     * @param id     mã định danh bản ghi
     * @param userId mã định danh người dùng đang đăng nhập
     * @return bản ghi {@link VaultEntry} hợp lệ thuộc quyền sở hữu của người dùng
     * @throws NoSuchElementException nếu bản ghi không tồn tại
     * @throws SecurityException      nếu bản ghi không thuộc quyền sở hữu của {@code userId}
     */
    public VaultEntry getOwned(Long id, Long userId) {
        VaultEntry entry = repo.findById(id)
                .orElseThrow(() -> new NoSuchElementException("Không tìm thấy bản ghi Vault ID: " + id));
        if (!entry.getUser().getId().equals(userId)) {
            throw new SecurityException("Bạn không có quyền truy cập bản ghi này.");
        }
        return entry;
    }

    /**
     * Cập nhật thông tin bản ghi Vault, mã hóa lại mật khẩu/ghi chú với IV ngẫu nhiên mới
     * và ghi nhận thời điểm cập nhật hiện tại.
     *
     * @param entry    bản ghi đã qua kiểm tra quyền sở hữu
     * @param service  tên website/dịch vụ mới
     * @param login    tên đăng nhập mới
     * @param password mật khẩu mới (sẽ được mã hóa lại)
     * @param note     ghi chú mới (sẽ được mã hóa lại)
     */
    @Transactional
    public void update(VaultEntry entry, String service, String login, String password, String note) {
        entry.setServiceName(service);
        entry.setLoginUsername(login);
        entry.setEncryptedPassword(crypto.encrypt(password));
        entry.setEncryptedNote(crypto.encrypt(note == null ? "" : note));
        entry.setUpdatedAt(LocalDateTime.now());
        repo.save(entry);
    }

    /**
     * Xóa vĩnh viễn một bản ghi khỏi kho mật khẩu.
     *
     * @param entry bản ghi đã qua kiểm tra quyền sở hữu cần xóa
     */
    @Transactional
    public void delete(VaultEntry entry) {
        repo.delete(entry);
    }

    /**
     * Đếm tổng số bản ghi Vault hiện có trên toàn hệ thống (phục vụ thống kê trang quản trị).
     *
     * @return tổng số bản ghi trong bảng {@code vault_entries}
     */
    public long count() {
        return repo.count();
    }
}
