package com.example.passwordmanager.repository;

import com.example.passwordmanager.entity.VaultEntry;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

/**
 * Giao diện tầng Truy cập dữ liệu (Repository) cho thực thể {@link VaultEntry}.
 * Hỗ trợ truy xuất, tìm kiếm và đếm các bản ghi kho mật khẩu theo từng chủ sở hữu.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
public interface VaultEntryRepository extends JpaRepository<VaultEntry, Long> {

    /**
     * Lấy toàn bộ bản ghi trong kho mật khẩu của một người dùng,
     * sắp xếp giảm dần theo thời gian cập nhật gần nhất.
     *
     * @param userId mã định danh chủ sở hữu
     * @return danh sách {@link VaultEntry} của người dùng
     */
    List<VaultEntry> findByUserIdOrderByUpdatedAtDesc(Long userId);

    /**
     * Tìm kiếm các bản ghi thuộc một người dùng có tên dịch vụ chứa chuỗi từ khóa
     * (không phân biệt chữ hoa/chữ thường), sắp xếp theo thời gian cập nhật giảm dần.
     *
     * @param userId mã định danh chủ sở hữu
     * @param q      từ khóa tìm kiếm tên dịch vụ
     * @return danh sách bản ghi phù hợp
     */
    List<VaultEntry> findByUserIdAndServiceNameContainingIgnoreCaseOrderByUpdatedAtDesc(Long userId, String q);

    /**
     * Đếm số lượng bản ghi Vault thuộc một người dùng cụ thể.
     *
     * @param userId mã định danh chủ sở hữu
     * @return tổng số bản ghi của người dùng
     */
    long countByUserId(Long userId);
}
