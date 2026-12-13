package com.example.passwordmanager.service;

import com.example.passwordmanager.entity.VaultEntry;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * Bộ kiểm thử đơn vị (JUnit 5 + Mockito) cho {@link SecurityAuditService}:
 * xác minh phát hiện mật khẩu yếu, phát hiện trùng lặp có giữ ID bản ghi
 * và đảm bảo chỉ truy vấn {@code vault.list()} đúng 1 lần mỗi lượt quét.
 *
 * @author Đoàn Ngọc Dinh - B23DTCN117
 */
class SecurityAuditServiceTest {

    @Test
    void auditDetectsWeakAndDuplicatePasswordsWithSingleDbFetch() throws Exception {
        VaultService vault = mock(VaultService.class);
        PasswordStrengthService strength = new PasswordStrengthService();
        SecurityAuditService auditService = new SecurityAuditService(vault, strength);

        VaultEntry e1 = entryWithId(1L, "Gmail");
        VaultEntry e2 = entryWithId(2L, "Facebook");
        VaultEntry e3 = entryWithId(3L, "GitHub");

        when(vault.list(10L, null)).thenReturn(List.of(e1, e2, e3));
        when(vault.password(e1)).thenReturn("123456");                // Yếu & Trùng
        when(vault.password(e2)).thenReturn("123456");                // Yếu & Trùng
        when(vault.password(e3)).thenReturn("K9#mP4!vQ7@xR2$wZ8");    // Rất mạnh

        SecurityAuditService.Report report = auditService.audit(10L);

        assertEquals(3, report.total());
        assertEquals(2, report.weak().size());
        assertEquals(2, report.duplicates().size());
        assertTrue(report.duplicates().stream().allMatch(item -> item.id() != null),
                "Các bản ghi trùng lặp phải giữ ID để người dùng bấm cập nhật nhanh");
        assertTrue(report.score() < 100);

        // Xác minh tối ưu hiệu năng: chỉ gọi vault.list() đúng 1 lần
        verify(vault, times(1)).list(10L, null);
    }

    private VaultEntry entryWithId(Long id, String service) throws Exception {
        VaultEntry entry = new VaultEntry();
        Field idField = VaultEntry.class.getDeclaredField("id");
        idField.setAccessible(true);
        idField.set(entry, id);
        entry.setServiceName(service);
        return entry;
    }
}
